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
  auth_verifier: string;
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
const REPLAY_WINDOW_MS = 60_000; // ±60s anti-replay timestamp tolerance

const enc = new TextEncoder();

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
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

function isUserLoginLocked(user: Pick<UserRow, 'login_locked' | 'auth_locked_at'> | null | undefined): boolean {
  if (!user) return false;
  return Boolean(user.login_locked) || (typeof user.auth_locked_at === 'number' && user.auth_locked_at > 0);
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
    ['sign']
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
  const sig = await hmacSha256B64Url(secret, `aegis-session-v1:${body}`);
  return `${body}.${sig}`;
}

async function verifySessionToken(authHeader: string | null, secret: string): Promise<SessionPayload | null> {
  if (!authHeader?.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  const dot = token.indexOf('.');
  if (dot <= 0) return null;

  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = await hmacSha256B64Url(secret, `aegis-session-v1:${body}`);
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
 * Verifies zero-knowledge login challenge signature:
 * HMAC-SHA-256(key = utf8(auth_verifier), msg = utf8("aegis-challenge:" + challenge))
 * Identical across Windows (Rust), Android (Kotlin), @aegis/crypto-core, and Cloudflare Worker.
 */
async function verifyChallengeResponse(verifier: string, challenge: string, signatureB64: string): Promise<boolean> {
  const expectedB64 = await hmacSha256B64(verifier, `aegis-challenge:${challenge}`);
  return constantTimeEqualStr(expectedB64, signatureB64.trim());
}

/**
 * Verifies anti-replay request headers:
 * X-Aegis-Timestamp (epoch ms within ±60s), X-Aegis-Nonce (single-use in D1),
 * X-Aegis-Signature = base64(HMAC-SHA-256("aegis-req-key:" + token, "POST|path|ts|nonce|sha256_b64(body)"))
 */
async function verifyAntiReplay(
  request: Request,
  rawBody: string,
  authToken: string,
  db: D1Database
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

  const existing = await db.prepare('SELECT nonce FROM replay_nonces WHERE nonce = ?').bind(nonce).first();
  if (existing) {
    return false;
  }

  const url = new URL(request.url);
  const bodyHash = await sha256B64(rawBody);
  const expectedSig = await hmacSha256B64(
    `aegis-req-key:${authToken}`,
    `${request.method.toUpperCase()}|${url.pathname}|${tsHeader}|${nonce}|${bodyHash}`
  );

  if (!constantTimeEqualStr(expectedSig, sig.trim())) {
    return false;
  }

  await db
    .prepare('INSERT INTO replay_nonces (nonce, expires_at) VALUES (?, ?)')
    .bind(nonce, now + REPLAY_WINDOW_MS * 2)
    .run();
  await db.prepare('DELETE FROM replay_nonces WHERE expires_at < ?').bind(now).run();

  return true;
}

/** Validates standard 3-layer zero-knowledge envelope shape */
function isValidEncryptedEnvelope(env: unknown): boolean {
  if (!env || typeof env !== 'object') return false;
  const e = env as Record<string, unknown>;
  return (
    e.v === 1 &&
    e.alg === 'XCHACHA20P1305+CUSTOMMIX+AES256GCM' &&
    typeof e.itemId === 'string' &&
    e.itemId.length > 0 &&
    typeof e.innerNonce === 'string' &&
    e.innerNonce.length >= 24 &&
    typeof e.customTweak === 'string' &&
    e.customTweak.length >= 24 &&
    typeof e.outerNonce === 'string' &&
    e.outerNonce.length >= 12 &&
    typeof e.ciphertext === 'string' &&
    e.ciphertext.length >= 24
  );
}

/** Validates either a 3-layer encrypted approval envelope OR an X25519 remote login envelope */
function isValidActionEnvelope(env: unknown): boolean {
  if (isValidEncryptedEnvelope(env)) return true;
  if (!env || typeof env !== 'object') return false;
  const e = env as Record<string, unknown>;
  return (
    e.v === 1 &&
    e.alg === 'X25519-REMOTE-LOGIN-V1' &&
    typeof e.winPubKeyB64 === 'string' &&
    e.winPubKeyB64.length >= 40 &&
    e.winPubKeyB64.length <= 64 &&
    typeof e.hmacSig === 'string' &&
    e.hmacSig.length >= 40 &&
    e.hmacSig.length <= 64
  );
}

async function recordSecurityEvent(
  db: D1Database,
  request: Request,
  userId: string,
  eventType: string,
  deviceName: string,
  detail: string
): Promise<void> {
  try {
    const cf = (request as Request & { cf?: { country?: string; city?: string } }).cf;
    const country = typeof cf?.country === 'string' && cf.country ? cf.country : 'Unknown';
    const city = typeof cf?.city === 'string' ? cf.city : '';
    const now = Date.now();
    await db
      .prepare(
        'INSERT INTO security_events (id, user_id, event_type, device_name, ip_country, ip_city, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .bind(crypto.randomUUID(), userId, eventType, deviceName.slice(0, 80), country, city.slice(0, 60), detail.slice(0, 240), now)
      .run();
    // Retain latest 60 security events per user
    await db
      .prepare(
        'DELETE FROM security_events WHERE user_id = ? AND id NOT IN (SELECT id FROM security_events WHERE user_id = ? ORDER BY created_at DESC LIMIT 60)'
      )
      .bind(userId, userId)
      .run();
  } catch {
    // Non-fatal if audit table is unavailable
  }
}

export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    const reqOrigin = request.headers.get('Origin') ?? '*';
    const allowedOrigin = env.ALLOWED_ORIGIN && env.ALLOWED_ORIGIN !== '*'
      ? env.ALLOWED_ORIGIN.split(',').map((s) => s.trim()).includes(reqOrigin)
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
          runtime: 'cloudflare-workers-d1',
          zeroKnowledge: true,
          cipherSuite: 'XCHACHA20P1305+CUSTOMMIX+AES256GCM',
          approvals: true,
          remoteLogin: 'X25519-REMOTE-LOGIN-V1',
          activeDefense: true,
        },
        200,
        allowedOrigin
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

    // 1. Zero-Knowledge Registration
    if (path === '/api/auth/register') {
      const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
      const saltB64 = typeof body.saltB64 === 'string' ? body.saltB64 : '';
      const authVerifier = typeof body.authVerifier === 'string' ? body.authVerifier : '';
      const kdfParams = body.kdfParams ?? { m: 65536, t: 3, p: 4 };

      if (!email || !saltB64 || !authVerifier || saltB64.length < 16 || authVerifier.length < 32) {
        return jsonResp({ error: 'Invalid registration parameters' }, 400, allowedOrigin);
      }

      const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();
      if (existing) {
        return jsonResp({ error: 'Account already exists' }, 409, allowedOrigin);
      }

      const userId = crypto.randomUUID();
      await env.DB.prepare(
        'INSERT INTO users (id, email, salt_b64, kdf_params_json, auth_verifier, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
        .bind(userId, email, saltB64, JSON.stringify(kdfParams), authVerifier, Date.now())
        .run();

      const token = await createSessionToken(
        { uid: userId, email, sv: 1, exp: Date.now() + 1000 * 60 * 60 * 12 },
        env.SESSION_SIGNING_SECRET
      );
      return jsonResp({ userId, email, token }, 201, allowedOrigin);
    }

    // 2. Request Login Challenge (single-use, 2-minute TTL)
    if (path === '/api/auth/challenge') {
      const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
      if (!email) return jsonResp({ error: 'Email required' }, 400, allowedOrigin);

      const user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first<UserRow>();
      if (!user) return jsonResp({ error: 'Account not found' }, 404, allowedOrigin);
      if (isUserLoginLocked(user)) {
        let trustedSession = false;
        const challengeAuthHeader = request.headers.get('Authorization');
        if (challengeAuthHeader) {
          const challengeSess = await verifySessionToken(challengeAuthHeader, env.SESSION_SIGNING_SECRET);
          const currentSv = typeof user.session_version === 'number' ? user.session_version : 1;
          const tokenSv = typeof challengeSess?.sv === 'number' ? challengeSess.sv : 1;
          if (challengeSess && challengeSess.uid === user.id && tokenSv >= currentSv) {
            const rawToken = challengeAuthHeader.slice(7).trim();
            trustedSession = await verifyAntiReplay(request, rawBody, rawToken, env.DB);
          }
        }
        if (!trustedSession) {
          return jsonResp(
            {
              error: 'Account login is locked after security revocation. Rotate credentials via rekey or unlock from a trusted session.',
              locked: true,
              lockedAt: user.auth_locked_at ?? null,
            },
            423,
            allowedOrigin
          );
        }
      }

      const challenge = randomBase64Url(32);
      const expiresAt = Date.now() + 120_000;
      await env.DB.prepare(
        'INSERT INTO auth_challenges (email, challenge, expires_at) VALUES (?, ?, ?) ON CONFLICT(email) DO UPDATE SET challenge = excluded.challenge, expires_at = excluded.expires_at'
      )
        .bind(email, challenge, expiresAt)
        .run();

      return jsonResp(
        {
          challenge,
          saltB64: user.salt_b64,
          kdfParams: JSON.parse(user.kdf_params_json),
        },
        200,
        allowedOrigin
      );
    }

    // 3. Verify HMAC-SHA-256 Challenge Response
    if (path === '/api/auth/verify') {
      const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
      const signature = typeof body.signature === 'string' ? body.signature : '';
      if (!email || !signature) return jsonResp({ error: 'Missing credentials' }, 400, allowedOrigin);

      const user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first<UserRow>();
      if (user && isUserLoginLocked(user)) {
        await env.DB.prepare('DELETE FROM auth_challenges WHERE email = ?').bind(email).run();
        return jsonResp(
          {
            error: 'Account login is locked after security revocation. Rotate credentials via rekey or unlock from a trusted session.',
            locked: true,
            lockedAt: user.auth_locked_at ?? null,
          },
          423,
          allowedOrigin
        );
      }
      const ch = await env.DB.prepare('SELECT * FROM auth_challenges WHERE email = ?')
        .bind(email)
        .first<ChallengeRow>();

      if (!user || !ch || ch.expires_at < Date.now()) {
        return jsonResp({ error: 'Challenge expired or invalid' }, 401, allowedOrigin);
      }

      const valid = await verifyChallengeResponse(user.auth_verifier, ch.challenge, signature);
      const ua = request.headers.get('User-Agent') ?? 'Unknown Client';
      const devLabel = ua.includes('Android') ? 'Android 客户端' : ua.includes('Native') ? 'Windows 电脑端' : '未知客户端';
      if (!valid) {
        await recordSecurityEvent(env.DB, request, user.id, 'login_fail', devLabel, '零知识登录挑战签名验证失败（疑似主密码或密钥错误）');
        return jsonResp({ error: 'Invalid authentication signature' }, 401, allowedOrigin);
      }

      await env.DB.prepare('DELETE FROM auth_challenges WHERE email = ?').bind(email).run();
      await recordSecurityEvent(env.DB, request, user.id, 'login_ok', devLabel, '零知识身份校验通过');

      const sv = typeof user.session_version === 'number' ? user.session_version : 1;
      const token = await createSessionToken(
        { uid: user.id, email: user.email, sv, exp: Date.now() + 1000 * 60 * 60 * 12 },
        env.SESSION_SIGNING_SECRET
      );
      return jsonResp({ token, userId: user.id, email: user.email, sessionVersion: sv }, 200, allowedOrigin);
    }

    // ===== Authenticated + Anti-Replay + Active Kill-Switch Protected Routes =====
    const authHeader = request.headers.get('Authorization');
    const sess = await verifySessionToken(authHeader, env.SESSION_SIGNING_SECRET);
    if (!sess) {
      return jsonResp({ error: 'Unauthorized' }, 401, allowedOrigin);
    }
    const userSvRow = await env.DB.prepare(
      'SELECT session_version, login_locked, auth_locked_at FROM users WHERE id = ?'
    )
      .bind(sess.uid)
      .first<{ session_version?: number; login_locked?: number; auth_locked_at?: number | null }>();
    const currentSv = typeof userSvRow?.session_version === 'number' ? userSvRow.session_version : 1;
    const tokenSv = typeof sess.sv === 'number' ? sess.sv : 1;
    if (tokenSv < currentSv) {
      return jsonResp({ error: 'Session revoked by remote kill-switch', revoked: true }, 401, allowedOrigin);
    }

    const rawToken = authHeader!.slice(7).trim();
    const replayOk = await verifyAntiReplay(request, rawBody, rawToken, env.DB);
    if (!replayOk) {
      return jsonResp({ error: 'Anti-replay signature verification failed' }, 403, allowedOrigin);
    }

    // 4. Atomic Zero-Knowledge Re-Key (master password change)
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

      const currentSignature = typeof body.currentSignature === 'string' ? body.currentSignature : '';
      if (!currentSignature) {
        await recordSecurityEvent(
          env.DB,
          request,
          sess.uid,
          'rekey_fail',
          deviceName,
          '主密码重加密被拒绝：缺少当前凭证挑战签名'
        );
        return jsonResp({ error: 'Current credential re-authentication required' }, 401, allowedOrigin);
      }

      const normalizedEmail = sess.email.trim().toLowerCase();
      const user = await env.DB.prepare('SELECT auth_verifier FROM users WHERE id = ?')
        .bind(sess.uid)
        .first<{ auth_verifier: string }>();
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
          '主密码重加密被拒绝：重认证挑战不存在或已过期'
        );
        return jsonResp({ error: 'Rekey challenge expired or invalid' }, 401, allowedOrigin);
      }

      const validCurrentSig = await verifyChallengeResponse(user.auth_verifier, ch.challenge, currentSignature);
      if (!validCurrentSig) {
        await recordSecurityEvent(
          env.DB,
          request,
          sess.uid,
          'rekey_fail',
          deviceName,
          '主密码重加密被拒绝：当前凭证挑战签名验证失败'
        );
        return jsonResp({ error: 'Invalid current authentication signature' }, 401, allowedOrigin);
      }

      const newSaltB64 = typeof body.newSaltB64 === 'string' ? body.newSaltB64 : '';
      const newAuthVerifier = typeof body.newAuthVerifier === 'string' ? body.newAuthVerifier : '';
      const items = Array.isArray(body.items) ? body.items : [];
      if (!newSaltB64 || !newAuthVerifier || newSaltB64.length < 16 || newAuthVerifier.length < 32) {
        return jsonResp({ error: 'Invalid rekey payload' }, 400, allowedOrigin);
      }
      for (const it of items) {
        const item = it as { itemId?: unknown; envelope?: { itemId?: unknown } };
        if (typeof item.itemId !== 'string' || !isValidEncryptedEnvelope(item.envelope) || item.envelope?.itemId !== item.itemId) {
          return jsonResp({ error: 'Invalid rekey encrypted envelope' }, 400, allowedOrigin);
        }
      }

      // Consume the challenge only after verification and payload validation succeed
      await env.DB.prepare('DELETE FROM auth_challenges WHERE email = ?').bind(normalizedEmail).run();

      const now = Date.now();
      const nextSv = currentSv + 1;
      await env.DB.prepare(
        'UPDATE users SET salt_b64 = ?, auth_verifier = ?, session_version = ?, login_locked = 0, auth_locked_at = NULL WHERE id = ?'
      )
        .bind(newSaltB64, newAuthVerifier, nextSv, sess.uid)
        .run();
      await env.DB.prepare("UPDATE approval_requests SET status = 'denied' WHERE user_id = ? AND status = 'pending'")
        .bind(sess.uid)
        .run();
      await env.DB.prepare('DELETE FROM vault_items WHERE user_id = ?').bind(sess.uid).run();

      for (const it of items) {
        const item = it as { itemId: string; envelope: Record<string, unknown>; deleted?: boolean };
        await env.DB.prepare(
          'INSERT INTO vault_items (user_id, item_id, envelope_json, revision, deleted, updated_at) VALUES (?, ?, ?, 1, ?, ?)'
        )
          .bind(sess.uid, item.itemId, JSON.stringify(item.envelope), item.deleted ? 1 : 0, now)
          .run();
      }

      const wasLoginLocked = Number(userSvRow?.login_locked ?? 0) === 1;
      await recordSecurityEvent(
        env.DB,
        request,
        sess.uid,
        wasLoginLocked ? 'rekey_unlock' : 'rekey',
        deviceName,
        wasLoginLocked
          ? `已完成主密码轮换并解除登录锁定（会话版本升级至 v${nextSv}），所有历史会话已强制失效`
          : `主密码重加密完成（会话版本升级至 v${nextSv}），所有历史会话已强制失效`
      );

      const freshToken = await createSessionToken(
        { uid: sess.uid, email: sess.email, sv: nextSv, exp: now + 1000 * 60 * 60 * 12 },
        env.SESSION_SIGNING_SECRET
      );
      return jsonResp(
        { ok: true, count: items.length, serverTime: now, sessionVersion: nextSv, loginLocked: false, token: freshToken },
        200,
        allowedOrigin
      );
    }

    // 5. Push Encrypted Envelopes (strictly rejects plaintext or mismatched itemId)
    if (path === '/api/sync/push') {
      const items = Array.isArray(body.items) ? body.items : [];
      const accepted: Array<{ itemId: string; revision: number; updatedAt: number }> = [];
      const conflicts: Array<{ itemId: string; serverRevision: number }> = [];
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
          return jsonResp({ error: 'Rejected non-compliant or mismatched envelope' }, 400, allowedOrigin);
        }
        const baseRev = typeof item.baseRevision === 'number' ? item.baseRevision : 0;
        const del = item.deleted ? 1 : 0;

        const existing = await env.DB.prepare(
          'SELECT revision FROM vault_items WHERE user_id = ? AND item_id = ?'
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
          await env.DB.prepare(
            'UPDATE vault_items SET envelope_json = ?, revision = ?, deleted = ?, updated_at = ? WHERE user_id = ? AND item_id = ?'
          )
            .bind(envJson, nextRev, del, now, sess.uid, item.itemId)
            .run();
        } else {
          await env.DB.prepare(
            'INSERT INTO vault_items (user_id, item_id, envelope_json, revision, deleted, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
          )
            .bind(sess.uid, item.itemId, envJson, nextRev, del, now)
            .run();
        }

        accepted.push({ itemId: item.itemId, revision: nextRev, updatedAt: now });
      }

      return jsonResp({ accepted, conflicts, serverTime: now }, 200, allowedOrigin);
    }

    // 6. Pull Encrypted Envelopes
    if (path === '/api/sync/pull') {
      const since = typeof body.since === 'number' ? body.since : 0;
      const result = await env.DB.prepare(
        'SELECT * FROM vault_items WHERE user_id = ? AND updated_at > ? ORDER BY updated_at ASC'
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
        allowedOrigin
      );
    }

    // 7. Purge Shredded Tombstones
    if (path === '/api/sync/purge') {
      const countRow = await env.DB.prepare(
        'SELECT COUNT(*) as cnt FROM vault_items WHERE user_id = ? AND deleted = 1'
      )
        .bind(sess.uid)
        .first<{ cnt: number }>();
      await env.DB.prepare('DELETE FROM vault_items WHERE user_id = ? AND deleted = 1')
        .bind(sess.uid)
        .run();
      return jsonResp({ purged: countRow?.cnt ?? 0 }, 200, allowedOrigin);
    }

    // 8. Dual-Device Zero-Knowledge Approval & X25519 Remote Login Relay
    if (path === '/api/approval/create') {
      const deviceName =
        typeof body.deviceName === 'string' && body.deviceName.trim()
          ? body.deviceName.trim().slice(0, 80)
          : typeof body.requesterDevice === 'string' && body.requesterDevice.trim()
            ? body.requesterDevice.trim().slice(0, 80)
            : 'Windows PC';
      const challengeNonce = typeof body.challengeNonce === 'string' ? body.challengeNonce : '';
      const ttlSec = typeof body.ttlSec === 'number' ? Math.min(Math.max(body.ttlSec, 15), 120) : 60;

      if (!challengeNonce || challengeNonce.length < 16 || !isValidActionEnvelope(body.actionEnvelope)) {
        return jsonResp({ error: 'Invalid encrypted approval request' }, 400, allowedOrigin);
      }

      const now = Date.now();
      const expiresAt = now + ttlSec * 1000;
      const requestId = crypto.randomUUID();
      await env.DB.prepare('DELETE FROM approval_requests WHERE expires_at < ?').bind(now - 300_000).run();
      await env.DB.prepare(
        'INSERT INTO approval_requests (id, user_id, device_name, action_envelope_json, challenge_nonce, status, approver_signature, approver_payload, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)'
      )
        .bind(requestId, sess.uid, deviceName, JSON.stringify(body.actionEnvelope), challengeNonce, 'pending', now, expiresAt)
        .run();

      return jsonResp({ requestId, expiresAt }, 201, allowedOrigin);
    }

    if (path === '/api/approval/pending') {
      const now = Date.now();
      const rows = await env.DB.prepare(
        "SELECT * FROM approval_requests WHERE user_id = ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 10"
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
        allowedOrigin
      );
    }

    if (path === '/api/approval/respond') {
      const requestId = typeof body.requestId === 'string' ? body.requestId : '';
      const decision = body.decision === 'approved' || body.decision === 'denied' ? body.decision : '';
      const approverSignature = typeof body.approverSignature === 'string' ? body.approverSignature : '';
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

      const row = await env.DB.prepare('SELECT * FROM approval_requests WHERE id = ? AND user_id = ?')
        .bind(requestId, sess.uid)
        .first<ApprovalRow>();
      if (!row) return jsonResp({ error: 'Approval request not found' }, 404, allowedOrigin);
      if (row.expires_at < Date.now()) {
        await env.DB.prepare("UPDATE approval_requests SET status = 'expired' WHERE id = ?").bind(requestId).run();
        return jsonResp({ error: 'Approval request expired' }, 410, allowedOrigin);
      }
      if (row.status !== 'pending') {
        return jsonResp({ error: 'Approval already resolved' }, 409, allowedOrigin);
      }

      await env.DB.prepare(
        'UPDATE approval_requests SET status = ?, approver_signature = ?, approver_payload = ? WHERE id = ? AND user_id = ?'
      )
        .bind(decision, approverSignature, approverPayload, requestId, sess.uid)
        .run();

      return jsonResp({ ok: true, requestId, status: decision }, 200, allowedOrigin);
    }

    if (path === '/api/approval/status') {
      const requestId = typeof body.requestId === 'string' ? body.requestId : '';
      if (!requestId) return jsonResp({ error: 'requestId required' }, 400, allowedOrigin);

      const row = await env.DB.prepare('SELECT * FROM approval_requests WHERE id = ? AND user_id = ?')
        .bind(requestId, sess.uid)
        .first<ApprovalRow>();
      if (!row) return jsonResp({ error: 'Approval request not found' }, 404, allowedOrigin);

      const effectiveStatus = row.status === 'pending' && row.expires_at < Date.now() ? 'expired' : row.status;
      return jsonResp(
        {
          requestId: row.id,
          status: effectiveStatus,
          approverSignature: row.approver_signature,
          approverPayload: row.approver_payload,
          expiresAt: row.expires_at,
        },
        200,
        allowedOrigin
      );
    }

    // 9. Active Defense: Remote Kill-Switch (Revoke All Other Sessions & Lock New Logins Immediately)
    if (path === '/api/security/revoke-all') {
      const now = Date.now();
      const nextSv = currentSv + 1;
      await env.DB.prepare('UPDATE users SET session_version = ?, login_locked = 1, auth_locked_at = ? WHERE id = ?')
        .bind(nextSv, now, sess.uid)
        .run();
      await env.DB.prepare('DELETE FROM auth_challenges WHERE email = ?').bind(sess.email).run();
      await env.DB.prepare("UPDATE approval_requests SET status = 'denied' WHERE user_id = ? AND status = 'pending'")
        .bind(sess.uid)
        .run();
      const deviceName =
        typeof body.deviceName === 'string' && body.deviceName.trim() ? body.deviceName.trim() : 'Android 控制台';
      await recordSecurityEvent(
        env.DB,
        request,
        sess.uid,
        'remote_revoke',
        deviceName,
        `已触发全网远程熔断（会话版本升级至 v${nextSv}），所有其他设备强制踢下线并锁定新设备登录`
      );
      const freshToken = await createSessionToken(
        { uid: sess.uid, email: sess.email, sv: nextSv, exp: now + 1000 * 60 * 60 * 12 },
        env.SESSION_SIGNING_SECRET
      );
      return jsonResp({ ok: true, sessionVersion: nextSv, loginLocked: true, token: freshToken }, 200, allowedOrigin);
    }

    // 9b. Active Defense: Explicit Authenticated Login Unlock on Surviving Trusted Session
    if (path === '/api/security/unlock-login') {
      await env.DB.prepare('UPDATE users SET login_locked = 0, auth_locked_at = NULL WHERE id = ?')
        .bind(sess.uid)
        .run();
      const deviceName =
        typeof body.deviceName === 'string' && body.deviceName.trim() ? body.deviceName.trim() : 'Android 控制台';
      await recordSecurityEvent(
        env.DB,
        request,
        sess.uid,
        'login_unlocked',
        deviceName,
        '受信任设备已手动解除账号登录锁定，恢复新设备零知识登录'
      );
      return jsonResp({ ok: true, sessionVersion: currentSv, loginLocked: false }, 200, allowedOrigin);
    }

    // 10. Active Defense: Fetch Security Audit Event Radar
    if (path === '/api/security/events') {
      const rows = await env.DB.prepare(
        'SELECT * FROM security_events WHERE user_id = ? ORDER BY created_at DESC LIMIT 30'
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
        allowedOrigin
      );
    }

    // 11. Active Defense: Report Client Tripwire (Honeypot / Duress / Runtime Tamper)
    if (path === '/api/security/report') {
      const allowedTypes = new Set(['honey_tripwire', 'duress_triggered', 'runtime_tamper', 'clipboard_tamper']);
      const eventType = typeof body.eventType === 'string' && allowedTypes.has(body.eventType) ? body.eventType : '';
      const deviceName =
        typeof body.deviceName === 'string' && body.deviceName.trim() ? body.deviceName.trim() : 'Windows PC';
      const detail = typeof body.detail === 'string' && body.detail.trim() ? body.detail.trim() : '主动防御触发';
      if (!eventType) {
        return jsonResp({ error: 'Invalid security event type' }, 400, allowedOrigin);
      }
      await recordSecurityEvent(env.DB, request, sess.uid, eventType, deviceName, detail);
      if (eventType === 'duress_triggered') {
        const now = Date.now();
        await env.DB.prepare(
          'UPDATE users SET session_version = session_version + 1, login_locked = 1, auth_locked_at = ? WHERE id = ?'
        )
          .bind(now, sess.uid)
          .run();
        await env.DB.prepare('DELETE FROM auth_challenges WHERE email = ?').bind(sess.email).run();
        await env.DB.prepare("UPDATE approval_requests SET status = 'denied' WHERE user_id = ? AND status = 'pending'")
          .bind(sess.uid)
          .run();
      }
      return jsonResp({ ok: true }, 200, allowedOrigin);
    }

    return jsonResp({ error: 'Not found' }, 404, allowedOrigin);
  },
};
