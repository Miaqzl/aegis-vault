export interface Env {
  DB: D1Database;
  /** Set via `wrangler secret put SESSION_SIGNING_SECRET` (minimum 32 random chars) */
  SESSION_SIGNING_SECRET: string;
  /** Optional comma-separated allowed origins for CORS */
  ALLOWED_ORIGIN?: string;
}

interface UserRow {
  id: string;
  email: string;
  salt_b64: string;
  kdf_params_json: string;
  auth_pubkey: string;
  wrapped_vault_key_json: string;
  session_version?: number;
  login_locked?: number;
  auth_locked_at?: number | null;
  created_at: number;
}

interface ChallengeRow {
  email: string;
  challenge: string;
  expires_at: number;
}

interface VaultItemRow {
  user_id: string;
  item_id: string;
  envelope_json: string;
  revision: number;
  deleted: number;
  updated_at: number;
}

interface ApprovalRow {
  id: string;
  user_id: string;
  device_name: string;
  action_envelope_json: string;
  challenge_nonce: string;
  status: string;
  approver_signature: string | null;
  approver_payload: string | null;
  created_at: number;
  expires_at: number;
}

interface SecurityEventRow {
  id: string;
  user_id: string;
  event_type: string;
  device_name: string;
  ip_country: string;
  ip_city: string;
  detail: string;
  created_at: number;
}

interface SessionPayload {
  uid: string;
  email: string;
  sv: number;
  exp: number;
}

const MAX_BODY_BYTES = 1024 * 1024 * 2; // 2 MiB hard cap per sync request
const REPLAY_WINDOW_MS = 60_000; // +-60s anti-replay timestamp tolerance

const enc = new TextEncoder();

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array | null {
  try {
    const clean = b64.trim();
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    if (toBase64(out) !== clean) return null;
    return out;
  } catch {
    return null;
  }
}

function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function constantTimeEqualStr(a: string, b: string): boolean {
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

function isUserLoginLocked(
  user: Pick<UserRow, 'login_locked' | 'auth_locked_at'> | null | undefined,
): boolean {
  if (!user) return false;
  return (
    Boolean(user.login_locked) ||
    (typeof user.auth_locked_at === 'number' && user.auth_locked_at > 0)
  );
}

function securityHeaders(origin: string): HeadersInit {
  return {
    'Content-Type': 'application/json; charset=utf-8',
    'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    'Referrer-Policy': 'no-referrer',
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers':
      'Content-Type, Authorization, X-Aegis-Timestamp, X-Aegis-Nonce, X-Aegis-Signature',
  };
}

function jsonResp(data: unknown, status: number, origin: string): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: securityHeaders(origin),
  });
}

function randomBase64Url(byteLen = 32): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

async function hmacSha256B64(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return toBase64(new Uint8Array(sig));
}

async function hmacSha256B64Url(secret: string, message: string): Promise<string> {
  const b64 = await hmacSha256B64(secret, message);
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256B64(data: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(data));
  return toBase64(new Uint8Array(digest));
}

async function createSessionToken(payload: SessionPayload, secret: string): Promise<string> {
  const body = toBase64Url(enc.encode(JSON.stringify(payload)));
  const sig = await hmacSha256B64Url(secret, `aegis-session-v2:${body}`);
  return `${body}.${sig}`;
}

async function verifySessionToken(
  authHeader: string | null,
  secret: string,
): Promise<SessionPayload | null> {
  if (!authHeader?.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  const dot = token.indexOf('.');
  if (dot <= 0) return null;

  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = await hmacSha256B64Url(secret, `aegis-session-v2:${body}`);
  if (!constantTimeEqualStr(expectedSig, sig)) {
    return null;
  }

  try {
    const pad = body.length % 4 === 0 ? '' : '='.repeat(4 - (body.length % 4));
    const b64 = body.replace(/-/g, '+').replace(/_/g, '/') + pad;
    const parsed = JSON.parse(atob(b64)) as SessionPayload;
    if (!parsed.uid || !parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Verifies zero-knowledge asymmetric Ed25519 login challenge signature:
 * Ed25519.Verify(pubKey = raw32(auth_pubkey), msg = utf8("aegis-auth-v2|" + email + "|" + challenge), sig = raw64)
 * Even a complete D1 database leak exposes ONLY the public key and cannot forge login!
 */
async function verifyEd25519Challenge(
  authPubKeyB64: string,
  email: string,
  challenge: string,
  signatureB64: string,
): Promise<boolean> {
  const pubBytes = fromBase64(authPubKeyB64);
  const sigBytes = fromBase64(signatureB64);
  if (pubBytes?.length !== 32 || sigBytes?.length !== 64) {
    return false;
  }
  try {
    const key = await crypto.subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, false, [
      'verify',
    ]);
    const msg = enc.encode(`aegis-auth-v2|${email.trim().toLowerCase()}|${challenge}`);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, sigBytes, msg);
  } catch {
    return false;
  }
}

function isValidWrappedVaultKey(wvk: unknown): boolean {
  if (!wvk || typeof wvk !== 'object') return false;
  const o = wvk as Record<string, unknown>;
  if (o.v !== 2 || o.alg !== 'XCHACHA20P1305') return false;
  if (typeof o.nonce !== 'string' || typeof o.ciphertext !== 'string') return false;
  const nonce = fromBase64(o.nonce);
  const ct = fromBase64(o.ciphertext);
  return nonce !== null && nonce.length === 24 && ct !== null && ct.length === 48;
}

/** Validates AegisVault v2 pure-standard dual-AEAD envelope shape */
function isValidEncryptedEnvelope(env: unknown): boolean {
  if (!env || typeof env !== 'object') return false;
  const e = env as Record<string, unknown>;
  if (
    e.v !== 2 ||
    e.alg !== 'XCHACHA20P1305+AES256GCMSIV' ||
    typeof e.itemId !== 'string' ||
    e.itemId.length === 0 ||
    typeof e.innerNonce !== 'string' ||
    typeof e.outerNonce !== 'string' ||
    typeof e.ciphertext !== 'string'
  ) {
    return false;
  }
  const innerNonce = fromBase64(e.innerNonce);
  const outerNonce = fromBase64(e.outerNonce);
  const ct = fromBase64(e.ciphertext);
  return (
    innerNonce !== null &&
    innerNonce.length === 24 &&
    outerNonce !== null &&
    outerNonce.length === 12 &&
    ct !== null &&
    ct.length >= 32
  );
}

/** Validates either a v2 dual-AEAD approval envelope OR an X25519 v2 remote login envelope */
function isValidActionEnvelope(env: unknown): boolean {
  if (isValidEncryptedEnvelope(env)) return true;
  if (!env || typeof env !== 'object') return false;
  const e = env as Record<string, unknown>;
  if (e.v !== 2 || e.alg !== 'X25519-REMOTE-LOGIN-V2') return false;
  if (typeof e.winPubKeyB64 !== 'string' || typeof e.hmacSig !== 'string') return false;
  const pub = fromBase64(e.winPubKeyB64);
  const sig = fromBase64(e.hmacSig);
  return pub !== null && pub.length === 32 && sig !== null && sig.length === 32;
}

async function verifyAntiReplay(
  request: Request,
  rawBody: string,
  authToken: string,
  db: D1Database,
): Promise<boolean> {
  const tsHeader = request.headers.get('X-Aegis-Timestamp');
  const nonce = request.headers.get('X-Aegis-Nonce');
  const sig = request.headers.get('X-Aegis-Signature');

  if (!tsHeader || !nonce || !sig) {
    return false;
  }

  const ts = Number(tsHeader);
  const now = Date.now();
  if (!Number.isFinite(ts) || Math.abs(now - ts) > REPLAY_WINDOW_MS) {
    return false;
  }
  if (nonce.length < 16 || nonce.length > 128) {
    return false;
  }

  const existing = await db
    .prepare('SELECT nonce FROM replay_nonces WHERE nonce = ?')
    .bind(nonce)
    .first();
  if (existing) {
    return false;
  }

  const url = new URL(request.url);
  const bodyHash = await sha256B64(rawBody);
  const expectedSig = await hmacSha256B64(
    `aegis-req-key:${authToken}`,
    `${request.method.toUpperCase()}|${url.pathname}|${tsHeader}|${nonce}|${bodyHash}`,
  );

  if (!constantTimeEqualStr(expectedSig, sig.trim())) {
    return false;
  }

  await db.batch([
    db
      .prepare('INSERT INTO replay_nonces (nonce, expires_at) VALUES (?, ?)')
      .bind(nonce, now + REPLAY_WINDOW_MS * 2),
    db.prepare('DELETE FROM replay_nonces WHERE expires_at < ?').bind(now),
  ]);

  return true;
}

async function recordSecurityEvent(
  db: D1Database,
  request: Request,
  userId: string,
  eventType: string,
  deviceName: string,
  detail: string,
): Promise<void> {
  try {
    const cf = (request as Request & { cf?: { country?: string; city?: string } }).cf;
    const country = typeof cf?.country === 'string' && cf.country ? cf.country : 'Unknown';
    const city = typeof cf?.city === 'string' ? cf.city : '';
    const now = Date.now();
    await db.batch([
      db
        .prepare(
          'INSERT INTO security_events (id, user_id, event_type, device_name, ip_country, ip_city, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        )
        .bind(
          crypto.randomUUID(),
          userId,
          eventType,
          deviceName.slice(0, 80),
          country,
          city.slice(0, 60),
          detail.slice(0, 240),
          now,
        ),
      db
        .prepare(
          'DELETE FROM security_events WHERE user_id = ? AND id NOT IN (SELECT id FROM security_events WHERE user_id = ? ORDER BY created_at DESC LIMIT 60)',
        )
        .bind(userId, userId),
    ]);
  } catch {
    // Non-fatal
  }
}

export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    const reqOrigin = request.headers.get('Origin') ?? '*';
    const allowedOrigin =
      env.ALLOWED_ORIGIN && env.ALLOWED_ORIGIN !== '*'
        ? env.ALLOWED_ORIGIN.split(',')
            .map((s) => s.trim())
            .includes(reqOrigin)
          ? reqOrigin
          : env.ALLOWED_ORIGIN.split(',')[0].trim()
        : '*';

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: securityHeaders(allowedOrigin) });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'GET' && path === '/api/health') {
      return jsonResp(
        {
          ok: true,
          protocolVersion: 2,
          runtime: 'cloudflare-workers-d1',
          zeroKnowledge: true,
          authScheme: 'Ed25519-Challenge-V2',
          cipherSuite: 'XCHACHA20P1305+AES256GCMSIV',
          envelopeEncryption: 'VaultKey-DEK-V2',
          approvals: true,
          remoteLogin: 'X25519-REMOTE-LOGIN-V2',
          activeDefense: true,
        },
        200,
        allowedOrigin,
      );
    }

    if (request.method !== 'POST') {
      return jsonResp({ error: 'Method not allowed' }, 405, allowedOrigin);
    }

    const rawBody = await request.text();
    if (enc.encode(rawBody).byteLength > MAX_BODY_BYTES) {
      return jsonResp({ error: 'Payload too large' }, 413, allowedOrigin);
    }

    let body: Record<string, unknown>;
    try {
      body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};
    } catch {
      return jsonResp({ error: 'Invalid JSON payload' }, 400, allowedOrigin);
    }

    // 1. Zero-Knowledge v2 Registration (Ed25519 Public Key + Wrapped VaultKey)
    if (path === '/api/auth/register') {
      const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
      const saltB64 = typeof body.saltB64 === 'string' ? body.saltB64 : '';
      const authPubKey = typeof body.authPubKey === 'string' ? body.authPubKey.trim() : '';
      const wrappedVaultKey = body.wrappedVaultKey;
      const kdfParams = body.kdfParams ?? { m: 65536, t: 3, p: 4 };

      const saltBytes = fromBase64(saltB64);
      const pubBytes = fromBase64(authPubKey);
      if (
        !email ||
        !saltBytes ||
        saltBytes.length < 16 ||
        !pubBytes ||
        pubBytes.length !== 32 ||
        !isValidWrappedVaultKey(wrappedVaultKey)
      ) {
        return jsonResp({ error: 'Invalid v2 registration parameters' }, 400, allowedOrigin);
      }

      const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ?')
        .bind(email)
        .first();
      if (existing) {
        return jsonResp({ error: 'Account already exists' }, 409, allowedOrigin);
      }

      const userId = crypto.randomUUID();
      await env.DB.prepare(
        'INSERT INTO users (id, email, salt_b64, kdf_params_json, auth_pubkey, wrapped_vault_key_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      )
        .bind(
          userId,
          email,
          saltB64,
          JSON.stringify(kdfParams),
          authPubKey,
          JSON.stringify(wrappedVaultKey),
          Date.now(),
        )
        .run();

      const token = await createSessionToken(
        { uid: userId, email, sv: 1, exp: Date.now() + 1000 * 60 * 60 * 12 },
        env.SESSION_SIGNING_SECRET,
      );
      return jsonResp({ userId, email, token }, 201, allowedOrigin);
    }

    // 2. Request Login Challenge (single-use, 2-minute TTL)
    if (path === '/api/auth/challenge') {
      const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
      if (!email) return jsonResp({ error: 'Email required' }, 400, allowedOrigin);

      const user = await env.DB.prepare('SELECT * FROM users WHERE email = ?')
        .bind(email)
        .first<UserRow>();
      if (!user) return jsonResp({ error: 'Account not found' }, 404, allowedOrigin);
      if (isUserLoginLocked(user)) {
        let trustedSurvivingSession = false;
        const chAuthHeader = request.headers.get('Authorization');
        const chSess = await verifySessionToken(chAuthHeader, env.SESSION_SIGNING_SECRET);
        if (chAuthHeader && chSess && chSess.uid === user.id) {
          const curSv = typeof user.session_version === 'number' ? user.session_version : 1;
          const tokSv = typeof chSess.sv === 'number' ? chSess.sv : 1;
          if (tokSv >= curSv) {
            const rawTok = chAuthHeader.slice(7).trim();
            trustedSurvivingSession = await verifyAntiReplay(request, rawBody, rawTok, env.DB);
          }
        }
        if (!trustedSurvivingSession) {
          return jsonResp(
            {
              error:
                'Account login is locked after security revocation. Rotate credentials via rekey or unlock from a trusted session.',
              locked: true,
              lockedAt: user.auth_locked_at ?? null,
            },
            423,
            allowedOrigin,
          );
        }
      }

      const challenge = randomBase64Url(32);
      const expiresAt = Date.now() + 120_000;
      await env.DB.prepare(
        'INSERT INTO auth_challenges (email, challenge, expires_at) VALUES (?, ?, ?) ON CONFLICT(email) DO UPDATE SET challenge = excluded.challenge, expires_at = excluded.expires_at',
      )
        .bind(email, challenge, expiresAt)
        .run();

      return jsonResp(
        {
          challenge,
          saltB64: user.salt_b64,
          kdfParams: JSON.parse(user.kdf_params_json),
          wrappedVaultKey: JSON.parse(user.wrapped_vault_key_json),
        },
        200,
        allowedOrigin,
      );
    }

    // 3. Verify Asymmetric Ed25519 Challenge Signature
    if (path === '/api/auth/verify') {
      const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
      const signature = typeof body.signature === 'string' ? body.signature : '';
      if (!email || !signature)
        return jsonResp({ error: 'Missing credentials' }, 400, allowedOrigin);

      const user = await env.DB.prepare('SELECT * FROM users WHERE email = ?')
        .bind(email)
        .first<UserRow>();
      if (user && isUserLoginLocked(user)) {
        return jsonResp(
          {
            error:
              'Account login is locked after security revocation. Rotate credentials via rekey or unlock from a trusted session.',
            locked: true,
            lockedAt: user.auth_locked_at ?? null,
          },
          423,
          allowedOrigin,
        );
      }
      const ch = await env.DB.prepare('SELECT * FROM auth_challenges WHERE email = ?')
        .bind(email)
        .first<ChallengeRow>();

      if (!user || !ch || ch.expires_at < Date.now()) {
        return jsonResp({ error: 'Challenge expired or invalid' }, 401, allowedOrigin);
      }

      const valid = await verifyEd25519Challenge(user.auth_pubkey, email, ch.challenge, signature);
      const ua = request.headers.get('User-Agent') ?? 'Unknown Client';
      const devLabel = ua.includes('Android')
        ? 'Android 客户端'
        : ua.includes('Native')
          ? 'Windows 电脑端'
          : '未知客户端';
      if (!valid) {
        await recordSecurityEvent(
          env.DB,
          request,
          user.id,
          'login_fail',
          devLabel,
          'Ed25519 零知识挑战验签失败（疑似主密码或 Secret Key 错误）',
        );
        return jsonResp({ error: 'Invalid authentication signature' }, 401, allowedOrigin);
      }

      await env.DB.prepare('DELETE FROM auth_challenges WHERE email = ?').bind(email).run();
      await recordSecurityEvent(
        env.DB,
        request,
        user.id,
        'login_ok',
        devLabel,
        'Ed25519 零知识身份校验通过',
      );

      const sv = typeof user.session_version === 'number' ? user.session_version : 1;
      const token = await createSessionToken(
        { uid: user.id, email: user.email, sv, exp: Date.now() + 1000 * 60 * 60 * 12 },
        env.SESSION_SIGNING_SECRET,
      );
      return jsonResp(
        {
          token,
          userId: user.id,
          email: user.email,
          sessionVersion: sv,
          wrappedVaultKey: JSON.parse(user.wrapped_vault_key_json),
        },
        200,
        allowedOrigin,
      );
    }

    // ===== Authenticated + Anti-Replay + Active Kill-Switch Protected Routes =====
    const authHeader = request.headers.get('Authorization');
    const sess = await verifySessionToken(authHeader, env.SESSION_SIGNING_SECRET);
    if (!authHeader || !sess) {
      return jsonResp({ error: 'Unauthorized' }, 401, allowedOrigin);
    }
    const userSvRow = await env.DB.prepare(
      'SELECT session_version, login_locked, auth_locked_at FROM users WHERE id = ?',
    )
      .bind(sess.uid)
      .first<{ session_version?: number; login_locked?: number; auth_locked_at?: number | null }>();
    const currentSv =
      typeof userSvRow?.session_version === 'number' ? userSvRow.session_version : 1;
    const tokenSv = typeof sess.sv === 'number' ? sess.sv : 1;
    if (tokenSv < currentSv) {
      return jsonResp(
        { error: 'Session revoked by remote kill-switch', revoked: true },
        401,
        allowedOrigin,
      );
    }

    const rawToken = authHeader.slice(7).trim();
    const replayOk = await verifyAntiReplay(request, rawBody, rawToken, env.DB);
    if (!replayOk) {
      return jsonResp({ error: 'Anti-replay signature verification failed' }, 403, allowedOrigin);
    }

    // 4. Atomic Zero-Knowledge Re-Key (instant VaultKey re-wrap via D1 batch transaction!)
    if (path === '/api/auth/rekey') {
      const ua = request.headers.get('User-Agent') ?? 'Unknown Client';
      const defaultDevLabel = ua.includes('Android')
        ? 'Android 客户端'
        : ua.includes('Native')
          ? 'Windows 电脑端'
          : '未知客户端';
      const deviceName =
        typeof body.deviceName === 'string' && body.deviceName.trim()
          ? body.deviceName.trim()
          : defaultDevLabel;

      const currentSignature =
        typeof body.currentSignature === 'string' ? body.currentSignature : '';
      if (!currentSignature) {
        await recordSecurityEvent(
          env.DB,
          request,
          sess.uid,
          'rekey_fail',
          deviceName,
          '缺少当前 Ed25519 挑战签名',
        );
        return jsonResp(
          { error: 'Current credential re-authentication required' },
          401,
          allowedOrigin,
        );
      }

      const normalizedEmail = sess.email.trim().toLowerCase();
      const user = await env.DB.prepare('SELECT auth_pubkey FROM users WHERE id = ?')
        .bind(sess.uid)
        .first<{ auth_pubkey: string }>();
      const ch = await env.DB.prepare('SELECT * FROM auth_challenges WHERE email = ?')
        .bind(normalizedEmail)
        .first<ChallengeRow>();

      if (!user || !ch || ch.expires_at < Date.now()) {
        await recordSecurityEvent(
          env.DB,
          request,
          sess.uid,
          'rekey_fail',
          deviceName,
          '重认证挑战不存在或已过期',
        );
        return jsonResp({ error: 'Rekey challenge expired or invalid' }, 401, allowedOrigin);
      }

      const validCurrentSig = await verifyEd25519Challenge(
        user.auth_pubkey,
        normalizedEmail,
        ch.challenge,
        currentSignature,
      );
      if (!validCurrentSig) {
        await recordSecurityEvent(
          env.DB,
          request,
          sess.uid,
          'rekey_fail',
          deviceName,
          '当前 Ed25519 挑战签名校验失败',
        );
        return jsonResp({ error: 'Invalid current authentication signature' }, 401, allowedOrigin);
      }

      const newSaltB64 = typeof body.newSaltB64 === 'string' ? body.newSaltB64 : '';
      const newAuthPubKey = typeof body.newAuthPubKey === 'string' ? body.newAuthPubKey.trim() : '';
      const newWrappedVaultKey = body.newWrappedVaultKey;
      const replaceItems = Array.isArray(body.items);
      const items = replaceItems ? (body.items as unknown[]) : [];

      const saltBytes = fromBase64(newSaltB64);
      const pubBytes = fromBase64(newAuthPubKey);
      if (
        !saltBytes ||
        saltBytes.length < 16 ||
        !pubBytes ||
        pubBytes.length !== 32 ||
        !isValidWrappedVaultKey(newWrappedVaultKey)
      ) {
        return jsonResp({ error: 'Invalid v2 rekey payload' }, 400, allowedOrigin);
      }

      if (replaceItems) {
        for (const it of items) {
          const item = it as { itemId?: unknown; envelope?: { itemId?: unknown } };
          if (
            typeof item.itemId !== 'string' ||
            !isValidEncryptedEnvelope(item.envelope) ||
            item.envelope?.itemId !== item.itemId
          ) {
            return jsonResp({ error: 'Invalid rekey encrypted envelope' }, 400, allowedOrigin);
          }
        }
      }

      const now = Date.now();
      const nextSv = currentSv + 1;
      const wasLocked = isUserLoginLocked(userSvRow);

      // Atomic D1 batch transaction: never leaves partial rekey or wiped vault_items!
      const statements: D1PreparedStatement[] = [
        env.DB.prepare('DELETE FROM auth_challenges WHERE email = ?').bind(normalizedEmail),
        env.DB.prepare(
          'UPDATE users SET salt_b64 = ?, auth_pubkey = ?, wrapped_vault_key_json = ?, session_version = ?, login_locked = 0, auth_locked_at = NULL WHERE id = ?',
        ).bind(newSaltB64, newAuthPubKey, JSON.stringify(newWrappedVaultKey), nextSv, sess.uid),
        env.DB.prepare(
          "UPDATE approval_requests SET status = 'denied' WHERE user_id = ? AND status = 'pending'",
        ).bind(sess.uid),
      ];

      if (replaceItems) {
        statements.push(env.DB.prepare('DELETE FROM vault_items WHERE user_id = ?').bind(sess.uid));
        for (const it of items) {
          const item = it as {
            itemId: string;
            envelope: Record<string, unknown>;
            deleted?: boolean;
          };
          statements.push(
            env.DB.prepare(
              'INSERT INTO vault_items (user_id, item_id, envelope_json, revision, deleted, updated_at) VALUES (?, ?, ?, 1, ?, ?)',
            ).bind(sess.uid, item.itemId, JSON.stringify(item.envelope), item.deleted ? 1 : 0, now),
          );
        }
      }

      await env.DB.batch(statements);

      await recordSecurityEvent(
        env.DB,
        request,
        sess.uid,
        'rekey',
        deviceName,
        wasLocked
          ? `主密码原子改密并解除锁定（会话版本 v${nextSv}），历史会话已失效`
          : `主密码原子改密完成（会话版本 v${nextSv}），历史会话已失效`,
      );

      const freshToken = await createSessionToken(
        { uid: sess.uid, email: sess.email, sv: nextSv, exp: now + 1000 * 60 * 60 * 12 },
        env.SESSION_SIGNING_SECRET,
      );
      return jsonResp(
        {
          ok: true,
          count: replaceItems ? items.length : 0,
          instantRewrap: !replaceItems,
          serverTime: now,
          sessionVersion: nextSv,
          loginLocked: false,
          token: freshToken,
        },
        200,
        allowedOrigin,
      );
    }

    // 5. Push Encrypted Envelopes (strictly v2 dual-AEAD, batched atomically)
    if (path === '/api/sync/push') {
      const items = Array.isArray(body.items) ? body.items : [];
      const accepted: Array<{ itemId: string; revision: number; updatedAt: number }> = [];
      const conflicts: Array<{ itemId: string; serverRevision: number }> = [];
      const writeStmts: D1PreparedStatement[] = [];
      const now = Date.now();

      for (const raw of items) {
        const item = raw as {
          itemId?: unknown;
          envelope?: Record<string, unknown>;
          baseRevision?: unknown;
          deleted?: unknown;
        };
        if (
          typeof item.itemId !== 'string' ||
          !isValidEncryptedEnvelope(item.envelope) ||
          item.envelope?.itemId !== item.itemId
        ) {
          return jsonResp(
            { error: 'Rejected non-compliant v2 or mismatched envelope' },
            400,
            allowedOrigin,
          );
        }
        const baseRev = typeof item.baseRevision === 'number' ? item.baseRevision : 0;
        const del = item.deleted ? 1 : 0;

        const existing = await env.DB.prepare(
          'SELECT revision FROM vault_items WHERE user_id = ? AND item_id = ?',
        )
          .bind(sess.uid, item.itemId)
          .first<{ revision: number }>();

        if (existing && baseRev < existing.revision) {
          conflicts.push({ itemId: item.itemId, serverRevision: existing.revision });
          continue;
        }

        const nextRev = existing ? existing.revision + 1 : 1;
        const envJson = JSON.stringify(item.envelope);

        if (existing) {
          writeStmts.push(
            env.DB.prepare(
              'UPDATE vault_items SET envelope_json = ?, revision = ?, deleted = ?, updated_at = ? WHERE user_id = ? AND item_id = ?',
            ).bind(envJson, nextRev, del, now, sess.uid, item.itemId),
          );
        } else {
          writeStmts.push(
            env.DB.prepare(
              'INSERT INTO vault_items (user_id, item_id, envelope_json, revision, deleted, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
            ).bind(sess.uid, item.itemId, envJson, nextRev, del, now),
          );
        }

        accepted.push({ itemId: item.itemId, revision: nextRev, updatedAt: now });
      }

      if (writeStmts.length > 0) {
        await env.DB.batch(writeStmts);
      }

      return jsonResp({ accepted, conflicts, serverTime: now }, 200, allowedOrigin);
    }

    // 6. Pull Encrypted Envelopes
    if (path === '/api/sync/pull') {
      const since = typeof body.since === 'number' ? body.since : 0;
      const result = await env.DB.prepare(
        'SELECT * FROM vault_items WHERE user_id = ? AND updated_at > ? ORDER BY updated_at ASC',
      )
        .bind(sess.uid, since)
        .all<VaultItemRow>();

      return jsonResp(
        {
          items: (result.results ?? []).map((r) => ({
            itemId: r.item_id,
            envelope: JSON.parse(r.envelope_json),
            revision: r.revision,
            deleted: r.deleted === 1,
            updatedAt: r.updated_at,
          })),
          serverTime: Date.now(),
        },
        200,
        allowedOrigin,
      );
    }

    // 7. Purge Shredded Tombstones
    if (path === '/api/sync/purge') {
      const countRow = await env.DB.prepare(
        'SELECT COUNT(*) as cnt FROM vault_items WHERE user_id = ? AND deleted = 1',
      )
        .bind(sess.uid)
        .first<{ cnt: number }>();
      await env.DB.prepare('DELETE FROM vault_items WHERE user_id = ? AND deleted = 1')
        .bind(sess.uid)
        .run();
      return jsonResp({ purged: countRow?.cnt ?? 0 }, 200, allowedOrigin);
    }

    // 8. Dual-Device Zero-Knowledge Approval & X25519 v2 Remote Login Relay
    if (path === '/api/approval/create') {
      const deviceName =
        typeof body.deviceName === 'string' && body.deviceName.trim()
          ? body.deviceName.trim().slice(0, 80)
          : typeof body.requesterDevice === 'string' && body.requesterDevice.trim()
            ? body.requesterDevice.trim().slice(0, 80)
            : 'Windows PC';
      const challengeNonce = typeof body.challengeNonce === 'string' ? body.challengeNonce : '';
      const ttlSec =
        typeof body.ttlSec === 'number' ? Math.min(Math.max(body.ttlSec, 15), 120) : 60;

      if (
        !challengeNonce ||
        challengeNonce.length < 16 ||
        !isValidActionEnvelope(body.actionEnvelope)
      ) {
        return jsonResp({ error: 'Invalid encrypted v2 approval request' }, 400, allowedOrigin);
      }

      const now = Date.now();
      const expiresAt = now + ttlSec * 1000;
      const requestId = crypto.randomUUID();
      await env.DB.batch([
        env.DB.prepare('DELETE FROM approval_requests WHERE expires_at < ?').bind(now - 300_000),
        env.DB.prepare(
          'INSERT INTO approval_requests (id, user_id, device_name, action_envelope_json, challenge_nonce, status, approver_signature, approver_payload, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)',
        ).bind(
          requestId,
          sess.uid,
          deviceName,
          JSON.stringify(body.actionEnvelope),
          challengeNonce,
          'pending',
          now,
          expiresAt,
        ),
      ]);

      return jsonResp({ requestId, expiresAt }, 201, allowedOrigin);
    }

    if (path === '/api/approval/pending') {
      const now = Date.now();
      const rows = await env.DB.prepare(
        "SELECT * FROM approval_requests WHERE user_id = ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 10",
      )
        .bind(sess.uid, now)
        .all<ApprovalRow>();

      return jsonResp(
        {
          requests: (rows.results ?? []).map((r) => ({
            requestId: r.id,
            deviceName: r.device_name,
            actionEnvelope: JSON.parse(r.action_envelope_json),
            challengeNonce: r.challenge_nonce,
            createdAt: r.created_at,
            expiresAt: r.expires_at,
          })),
        },
        200,
        allowedOrigin,
      );
    }

    if (path === '/api/approval/respond') {
      const requestId = typeof body.requestId === 'string' ? body.requestId : '';
      const decision =
        body.decision === 'approved' || body.decision === 'denied' ? body.decision : '';
      const approverSignature =
        typeof body.approverSignature === 'string' ? body.approverSignature : '';
      const approverPayload =
        typeof body.approverPayload === 'string' && body.approverPayload.length <= 2048
          ? body.approverPayload
          : null;

      if (!requestId || !decision) {
        return jsonResp({ error: 'Invalid approval response' }, 400, allowedOrigin);
      }
      if (decision === 'approved' && approverSignature.length < 32) {
        return jsonResp({ error: 'Approval requires cryptographic signature' }, 400, allowedOrigin);
      }

      const row = await env.DB.prepare(
        'SELECT * FROM approval_requests WHERE id = ? AND user_id = ?',
      )
        .bind(requestId, sess.uid)
        .first<ApprovalRow>();
      if (!row) return jsonResp({ error: 'Approval request not found' }, 404, allowedOrigin);
      if (row.expires_at < Date.now()) {
        await env.DB.prepare("UPDATE approval_requests SET status = 'expired' WHERE id = ?")
          .bind(requestId)
          .run();
        return jsonResp({ error: 'Approval request expired' }, 410, allowedOrigin);
      }
      if (row.status !== 'pending') {
        return jsonResp({ error: 'Approval already resolved' }, 409, allowedOrigin);
      }

      await env.DB.prepare(
        'UPDATE approval_requests SET status = ?, approver_signature = ?, approver_payload = ? WHERE id = ? AND user_id = ?',
      )
        .bind(decision, approverSignature, approverPayload, requestId, sess.uid)
        .run();

      return jsonResp({ ok: true, requestId, status: decision }, 200, allowedOrigin);
    }

    if (path === '/api/approval/status') {
      const requestId = typeof body.requestId === 'string' ? body.requestId : '';
      if (!requestId) return jsonResp({ error: 'requestId required' }, 400, allowedOrigin);

      const row = await env.DB.prepare(
        'SELECT * FROM approval_requests WHERE id = ? AND user_id = ?',
      )
        .bind(requestId, sess.uid)
        .first<ApprovalRow>();
      if (!row) return jsonResp({ error: 'Approval request not found' }, 404, allowedOrigin);

      const effectiveStatus =
        row.status === 'pending' && row.expires_at < Date.now() ? 'expired' : row.status;
      return jsonResp(
        {
          requestId: row.id,
          status: effectiveStatus,
          approverSignature: row.approver_signature,
          approverPayload: row.approver_payload,
          expiresAt: row.expires_at,
        },
        200,
        allowedOrigin,
      );
    }

    // 9. Active Defense: Remote Kill-Switch (atomic D1 batch)
    if (path === '/api/security/revoke-all') {
      const now = Date.now();
      const nextSv = currentSv + 1;
      await env.DB.batch([
        env.DB.prepare(
          'UPDATE users SET session_version = ?, login_locked = 1, auth_locked_at = ? WHERE id = ?',
        ).bind(nextSv, now, sess.uid),
        env.DB.prepare('DELETE FROM auth_challenges WHERE email = ?').bind(sess.email),
        env.DB.prepare(
          "UPDATE approval_requests SET status = 'denied' WHERE user_id = ? AND status = 'pending'",
        ).bind(sess.uid),
      ]);
      const deviceName =
        typeof body.deviceName === 'string' && body.deviceName.trim()
          ? body.deviceName.trim()
          : 'Android 控制台';
      await recordSecurityEvent(
        env.DB,
        request,
        sess.uid,
        'remote_revoke',
        deviceName,
        `已触发全网远程熔断（会话版本升级至 v${nextSv}），所有其他设备强制踢下线并锁定新设备登录`,
      );
      const freshToken = await createSessionToken(
        { uid: sess.uid, email: sess.email, sv: nextSv, exp: now + 1000 * 60 * 60 * 12 },
        env.SESSION_SIGNING_SECRET,
      );
      return jsonResp(
        { ok: true, sessionVersion: nextSv, loginLocked: true, token: freshToken },
        200,
        allowedOrigin,
      );
    }

    // 9b. Active Defense: Explicit Authenticated Login Unlock
    if (path === '/api/security/unlock-login') {
      await env.DB.prepare('UPDATE users SET login_locked = 0, auth_locked_at = NULL WHERE id = ?')
        .bind(sess.uid)
        .run();
      const deviceName =
        typeof body.deviceName === 'string' && body.deviceName.trim()
          ? body.deviceName.trim()
          : 'Android 控制台';
      await recordSecurityEvent(
        env.DB,
        request,
        sess.uid,
        'login_unlocked',
        deviceName,
        '受信任设备已手动解除账号登录锁定，恢复新设备零知识登录',
      );
      return jsonResp(
        { ok: true, sessionVersion: currentSv, loginLocked: false },
        200,
        allowedOrigin,
      );
    }

    // 10. Active Defense: Fetch Security Audit Event Radar
    if (path === '/api/security/events') {
      const rows = await env.DB.prepare(
        'SELECT * FROM security_events WHERE user_id = ? ORDER BY created_at DESC LIMIT 30',
      )
        .bind(sess.uid)
        .all<SecurityEventRow>();
      return jsonResp(
        {
          sessionVersion: currentSv,
          loginLocked: isUserLoginLocked(userSvRow),
          authLockedAt: userSvRow?.auth_locked_at ?? null,
          events: (rows.results ?? []).map((e) => ({
            id: e.id,
            eventType: e.event_type,
            deviceName: e.device_name,
            ipCountry: e.ip_country,
            ipCity: e.ip_city,
            detail: e.detail,
            createdAt: e.created_at,
          })),
        },
        200,
        allowedOrigin,
      );
    }

    // 11. Active Defense: Report Client Tripwire (Honeypot / Duress / Runtime Tamper)
    if (path === '/api/security/report') {
      const allowedTypes = new Set([
        'honey_tripwire',
        'duress_triggered',
        'runtime_tamper',
        'clipboard_tamper',
      ]);
      const eventType =
        typeof body.eventType === 'string' && allowedTypes.has(body.eventType)
          ? body.eventType
          : '';
      const deviceName =
        typeof body.deviceName === 'string' && body.deviceName.trim()
          ? body.deviceName.trim()
          : 'Windows PC';
      const detail =
        typeof body.detail === 'string' && body.detail.trim() ? body.detail.trim() : '主动防御触发';
      if (!eventType) {
        return jsonResp({ error: 'Invalid security event type' }, 400, allowedOrigin);
      }
      await recordSecurityEvent(env.DB, request, sess.uid, eventType, deviceName, detail);
      if (eventType === 'duress_triggered') {
        const now = Date.now();
        await env.DB.batch([
          env.DB.prepare(
            'UPDATE users SET session_version = session_version + 1, login_locked = 1, auth_locked_at = ? WHERE id = ?',
          ).bind(now, sess.uid),
          env.DB.prepare('DELETE FROM auth_challenges WHERE email = ?').bind(sess.email),
          env.DB.prepare(
            "UPDATE approval_requests SET status = 'denied' WHERE user_id = ? AND status = 'pending'",
          ).bind(sess.uid),
        ]);
      }
      return jsonResp({ ok: true }, 200, allowedOrigin);
    }

    return jsonResp({ error: 'Not found' }, 404, allowedOrigin);
  },
};
