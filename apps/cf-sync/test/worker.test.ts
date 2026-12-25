import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  bytesToBase64,
  createVaultKeyRing,
  decryptEnvelope,
  deriveMasterKeys,
  encryptEnvelope,
  generateSecretKey,
  generateVaultKey,
  getAuthPublicKeyB64,
  randomBytes,
  signAuthChallenge,
  unwrapVaultKey,
  utf8ToBytes,
  wrapVaultKey,
} from '@aegis/crypto-core';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha2';
import { describe, expect, it } from 'vitest';
import worker, { type Env } from '../src/index.js';

const FAST_KDF = { m: 8192, t: 1, p: 1 };

/** Lightweight D1Database adapter over Node's built-in node:sqlite supporting atomic batch() transactions */
function createMockD1(): D1Database {
  const db = new DatabaseSync(':memory:');
  const migrationsDir = path.resolve(import.meta.dirname, '../migrations');
  const migrationFiles = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();
  for (const file of migrationFiles) {
    const migrationSql = fs.readFileSync(path.join(migrationsDir, file), 'utf-8');
    db.exec(migrationSql);
  }

  return {
    prepare(query: string) {
      let bindings: unknown[] = [];
      const stmt = {
        _query: query,
        _bindings: () => bindings,
        bind(...values: unknown[]) {
          bindings = values;
          return stmt;
        },
        async first<T = Record<string, unknown>>() {
          const row = db.prepare(query).get(...(bindings as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          const rows = db.prepare(query).all(...(bindings as never[])) as T[];
          return { results: rows, success: true, meta: {} };
        },
        async run() {
          db.prepare(query).run(...(bindings as never[]));
          return { success: true, meta: {} };
        },
      };
      return stmt as unknown as D1PreparedStatement;
    },
    async batch(statements: D1PreparedStatement[]) {
      db.exec('BEGIN TRANSACTION');
      try {
        const results = [];
        for (const s of statements) {
          const inner = s as unknown as { _query: string; _bindings: () => unknown[] };
          db.prepare(inner._query).run(...(inner._bindings() as never[]));
          results.push({ success: true, results: [], meta: {} });
        }
        db.exec('COMMIT');
        return results;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    },
  } as unknown as D1Database;
}

function signSyncRequest(method: string, urlPath: string, rawBody: string, token: string) {
  const ts = String(Date.now());
  const nonce = bytesToBase64(randomBytes(24));
  const bodyHash = bytesToBase64(sha256(utf8ToBytes(rawBody)));
  const sig = bytesToBase64(
    hmac(
      sha256,
      utf8ToBytes(`aegis-req-key:${token}`),
      utf8ToBytes(`${method}|${urlPath}|${ts}|${nonce}|${bodyHash}`),
    ),
  );
  return {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
    'X-Aegis-Timestamp': ts,
    'X-Aegis-Nonce': nonce,
    'X-Aegis-Signature': sig,
  };
}

describe('@aegis/cf-sync v2 (Ed25519 Zero-Knowledge Auth + VaultKey DEK + Atomic D1 Batch)', () => {
  it('enforces Ed25519 auth, D1-leak immunity, v2 dual-AEAD sync, anti-replay, and X25519 v2 approval relay', async () => {
    const env: Env = {
      DB: createMockD1(),
      SESSION_SIGNING_SECRET: 'super-secret-cf-worker-signing-key-2026-test',
    };
    const ctx = {
      waitUntil: () => {},
      passThroughOnException: () => {},
    } as unknown as ExecutionContext;

    const email = 'cf-v2@aegis.dev';
    const salt = randomBytes(32);
    const sk = generateSecretKey();
    const mk = deriveMasterKeys('StrongCFMasterPass#2026', sk, salt, FAST_KDF);
    const vk = generateVaultKey();
    const wrappedVaultKey = wrapVaultKey(vk, mk.kek, email);
    const authPubKey = getAuthPublicKeyB64(mk.authEd25519Seed);
    const ring = createVaultKeyRing(mk, vk);

    // 1. Register with Ed25519 public key + wrapped VaultKey
    const regResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          saltB64: bytesToBase64(salt),
          kdfParams: FAST_KDF,
          authPubKey,
          wrappedVaultKey,
        }),
      }),
      env,
      ctx,
    );
    expect(regResp.status).toBe(201);

    // 2. Challenge returns wrappedVaultKey; wrong/stolen-DB-only attacker cannot forge Ed25519 signature
    const chResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx,
    );
    expect(chResp.status).toBe(200);
    const chJson = (await chResp.json()) as {
      challenge: string;
      wrappedVaultKey: typeof wrappedVaultKey;
    };
    expect(bytesToBase64(unwrapVaultKey(chJson.wrappedVaultKey, mk.kek, email))).toBe(
      bytesToBase64(vk),
    );

    // Attacker trying to sign with public key / random bytes fails with 401
    const fakeSig = bytesToBase64(randomBytes(64));
    const badVer = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, signature: fakeSig }),
      }),
      env,
      ctx,
    );
    expect(badVer.status).toBe(401);

    // Legitimate client signs with Ed25519 private seed
    const signature = signAuthChallenge(mk.authEd25519Seed, email, chJson.challenge);
    const verResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, signature }),
      }),
      env,
      ctx,
    );
    expect(verResp.status).toBe(200);
    const { token } = (await verResp.json()) as { token: string };

    // 3. Reject legacy v1 or plaintext envelopes (400)
    const legacyPushBody = JSON.stringify({
      items: [
        {
          itemId: 'legacy-1',
          envelope: { v: 1, alg: 'XCHACHA20P1305+CUSTOMMIX+AES256GCM' },
          baseRevision: 0,
        },
      ],
    });
    const legacyResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/push', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/push', legacyPushBody, token),
        body: legacyPushBody,
      }),
      env,
      ctx,
    );
    expect(legacyResp.status).toBe(400);

    // 4. Signed v2 dual-AEAD push
    const secretItem = {
      title: 'Cloudflare',
      username: 'admin',
      password: 'CF-Ultra-V2-Password!',
    };
    const envelope = encryptEnvelope(secretItem, 'cf-item-1', ring);
    const pushBody = JSON.stringify({
      items: [{ itemId: 'cf-item-1', envelope, baseRevision: 0 }],
    });
    const signedHeaders = signSyncRequest('POST', '/api/sync/push', pushBody, token);

    const pushResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/push', {
        method: 'POST',
        headers: signedHeaders,
        body: pushBody,
      }),
      env,
      ctx,
    );
    expect(pushResp.status).toBe(200);

    // 5. Replay rejected (403)
    const replayResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/push', {
        method: 'POST',
        headers: signedHeaders,
        body: pushBody,
      }),
      env,
      ctx,
    );
    expect(replayResp.status).toBe(403);

    // 6. Pull & local decrypt
    const pullBody = JSON.stringify({ since: 0 });
    const pullResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/pull', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/pull', pullBody, token),
        body: pullBody,
      }),
      env,
      ctx,
    );
    expect(pullResp.status).toBe(200);
    const pullText = await pullResp.text();
    expect(pullText).not.toContain('CF-Ultra-V2-Password');
    const pulled = (JSON.parse(pullText) as { items: Array<{ envelope: typeof envelope }> })
      .items[0];
    expect(decryptEnvelope<typeof secretItem>(pulled.envelope, ring, 'cf-item-1')).toEqual(
      secretItem,
    );

    // 7. Instant Atomic Rekey (re-wraps VaultKey WITHOUT re-encrypting vault items!)
    const rekeyChResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx,
    );
    const rekeyCh = (await rekeyChResp.json()) as { challenge: string };
    const currentSignature = signAuthChallenge(mk.authEd25519Seed, email, rekeyCh.challenge);

    const salt2 = randomBytes(32);
    const mk2 = deriveMasterKeys('NewMasterPass#2026!', sk, salt2, FAST_KDF);
    const wrappedVk2 = wrapVaultKey(vk, mk2.kek, email);
    const rekeyBody = JSON.stringify({
      currentSignature,
      newSaltB64: bytesToBase64(salt2),
      newAuthPubKey: getAuthPublicKeyB64(mk2.authEd25519Seed),
      newWrappedVaultKey: wrappedVk2,
      deviceName: 'Windows-Test',
    });
    const rekeyResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/rekey', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/auth/rekey', rekeyBody, token),
        body: rekeyBody,
      }),
      env,
      ctx,
    );
    expect(rekeyResp.status).toBe(200);
    const rekeyJson = (await rekeyResp.json()) as {
      ok: boolean;
      instantRewrap: boolean;
      sessionVersion: number;
      token: string;
    };
    expect(rekeyJson.ok).toBe(true);
    expect(rekeyJson.instantRewrap).toBe(true);
    expect(rekeyJson.sessionVersion).toBe(2);

    // Old token immediately revoked (401 + revoked: true)
    const oldPullResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/pull', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/pull', pullBody, token),
        body: pullBody,
      }),
      env,
      ctx,
    );
    expect(oldPullResp.status).toBe(401);

    // New login with mk2 unwraps the SAME VaultKey and decrypts existing items untouched!
    const chAfter = (await (
      await worker.fetch(
        new Request('https://sync.aegis.example/api/auth/challenge', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email }),
        }),
        env,
        ctx,
      )
    ).json()) as { challenge: string; wrappedVaultKey: typeof wrappedVaultKey };
    const vkAfter = unwrapVaultKey(chAfter.wrappedVaultKey, mk2.kek, email);
    const ring2 = createVaultKeyRing(mk2, vkAfter);

    const verAfter = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          signature: signAuthChallenge(mk2.authEd25519Seed, email, chAfter.challenge),
        }),
      }),
      env,
      ctx,
    );
    expect(verAfter.status).toBe(200);
    const { token: freshTok } = (await verAfter.json()) as { token: string };

    const pullAfter = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/pull', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/pull', pullBody, freshTok),
        body: pullBody,
      }),
      env,
      ctx,
    );
    const itemsAfter = (await pullAfter.json()) as { items: Array<{ envelope: typeof envelope }> };
    expect(
      decryptEnvelope<typeof secretItem>(itemsAfter.items[0].envelope, ring2, 'cf-item-1'),
    ).toEqual(secretItem);

    // 8. X25519 v2 Remote Login Approval + Remote Kill-Switch
    const createBody = JSON.stringify({
      requesterDevice: 'Windows (TEST-PC)',
      challengeNonce: bytesToBase64(randomBytes(32)),
      ttlSec: 60,
      actionEnvelope: {
        v: 2,
        alg: 'X25519-REMOTE-LOGIN-V2',
        winPubKeyB64: bytesToBase64(randomBytes(32)),
        hmacSig: bytesToBase64(randomBytes(32)),
      },
    });
    const createResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/approval/create', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/approval/create', createBody, freshTok),
        body: createBody,
      }),
      env,
      ctx,
    );
    expect(createResp.status).toBe(201);

    const revokeBody = JSON.stringify({ deviceName: 'Android-Pro' });
    const revokeResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/security/revoke-all', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/security/revoke-all', revokeBody, freshTok),
        body: revokeBody,
      }),
      env,
      ctx,
    );
    expect(revokeResp.status).toBe(200);
    const revJson = (await revokeResp.json()) as {
      sessionVersion: number;
      loginLocked: boolean;
      token: string;
    };
    expect(revJson.sessionVersion).toBe(3);
    expect(revJson.loginLocked).toBe(true);

    // Locked account rejects new challenge with 423
    const lockedCh = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx,
    );
    expect(lockedCh.status).toBe(423);

    ring.wipe();
    ring2.wipe();
    mk.wipe();
    mk2.wipe();
  });

  it('returns identical HTTP 423 locked responses from /api/auth/challenge and /api/auth/verify after revocation', async () => {
    const env: Env = {
      DB: createMockD1(),
      SESSION_SIGNING_SECRET: 'super-secret-cf-worker-signing-key-2026-test',
    };
    const ctx = {
      waitUntil: () => {},
      passThroughOnException: () => {},
    } as unknown as ExecutionContext;

    const email = 'locked-verify@aegis.dev';
    const salt = randomBytes(32);
    const sk = generateSecretKey();
    const mk = deriveMasterKeys('LockedVerifyPass#2026', sk, salt, FAST_KDF);
    const vk = generateVaultKey();
    const wrappedVaultKey = wrapVaultKey(vk, mk.kek, email);
    const authPubKey = getAuthPublicKeyB64(mk.authEd25519Seed);

    const regResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          saltB64: bytesToBase64(salt),
          kdfParams: FAST_KDF,
          authPubKey,
          wrappedVaultKey,
        }),
      }),
      env,
      ctx,
    );
    expect(regResp.status).toBe(201);
    const { token } = (await regResp.json()) as { token: string };

    // Obtain a challenge before lockout so verify has a realistic signature payload
    const chResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx,
    );
    expect(chResp.status).toBe(200);
    const { challenge } = (await chResp.json()) as { challenge: string };
    const signature = signAuthChallenge(mk.authEd25519Seed, email, challenge);

    // Lock the account via remote kill-switch
    const revokeBody = JSON.stringify({ deviceName: 'Android-Guard' });
    const revokeResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/security/revoke-all', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/security/revoke-all', revokeBody, token),
        body: revokeBody,
      }),
      env,
      ctx,
    );
    expect(revokeResp.status).toBe(200);

    const lockedChResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx,
    );
    expect(lockedChResp.status).toBe(423);
    const lockedChJson = (await lockedChResp.json()) as {
      error: string;
      locked: boolean;
      lockedAt: number | null;
    };

    const lockedVerResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, signature }),
      }),
      env,
      ctx,
    );
    expect(lockedVerResp.status).toBe(423);
    const lockedVerJson = (await lockedVerResp.json()) as {
      error: string;
      locked: boolean;
      lockedAt: number | null;
    };

    expect(lockedVerJson).toEqual(lockedChJson);
    expect(lockedVerJson.locked).toBe(true);
    expect(typeof lockedVerJson.lockedAt).toBe('number');
    expect(lockedVerJson.error).toBe(
      'Account login is locked after security revocation. Rotate credentials via rekey or unlock from a trusted session.',
    );

    mk.wipe();
  });

  it('locks account, increments session_version, clears challenges, and denies pending approvals on duress_triggered', async () => {
    const env: Env = {
      DB: createMockD1(),
      SESSION_SIGNING_SECRET: 'super-secret-cf-worker-signing-key-2026-test',
    };
    const ctx = {
      waitUntil: () => {},
      passThroughOnException: () => {},
    } as unknown as ExecutionContext;

    const email = 'duress-lock@aegis.dev';
    const salt = randomBytes(32);
    const sk = generateSecretKey();
    const mk = deriveMasterKeys('DuressLockPass#2026', sk, salt, FAST_KDF);
    const vk = generateVaultKey();
    const wrappedVaultKey = wrapVaultKey(vk, mk.kek, email);
    const authPubKey = getAuthPublicKeyB64(mk.authEd25519Seed);

    const regResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          saltB64: bytesToBase64(salt),
          kdfParams: FAST_KDF,
          authPubKey,
          wrappedVaultKey,
        }),
      }),
      env,
      ctx,
    );
    expect(regResp.status).toBe(201);
    const { token } = (await regResp.json()) as { token: string };

    // Create a pending approval request and an active auth challenge before duress triggers
    const createBody = JSON.stringify({
      requesterDevice: 'Windows (DURESS-PC)',
      challengeNonce: bytesToBase64(randomBytes(32)),
      ttlSec: 60,
      actionEnvelope: {
        v: 2,
        alg: 'X25519-REMOTE-LOGIN-V2',
        winPubKeyB64: bytesToBase64(randomBytes(32)),
        hmacSig: bytesToBase64(randomBytes(32)),
      },
    });
    const createResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/approval/create', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/approval/create', createBody, token),
        body: createBody,
      }),
      env,
      ctx,
    );
    expect(createResp.status).toBe(201);
    const { requestId } = (await createResp.json()) as { requestId: string };

    const preChResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx,
    );
    expect(preChResp.status).toBe(200);
    const { challenge } = (await preChResp.json()) as { challenge: string };

    // Trigger duress lockout via /api/security/report
    const reportBody = JSON.stringify({
      eventType: 'duress_triggered',
      deviceName: 'Windows-Duress',
      detail: 'Duress password entered',
    });
    const reportResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/security/report', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/security/report', reportBody, token),
        body: reportBody,
      }),
      env,
      ctx,
    );
    expect(reportResp.status).toBe(200);
    expect(await reportResp.json()).toEqual({ ok: true });

    // Existing session token must be revoked because session_version was incremented atomically
    const pullBody = JSON.stringify({ since: 0 });
    const revokedPullResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/pull', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/pull', pullBody, token),
        body: pullBody,
      }),
      env,
      ctx,
    );
    expect(revokedPullResp.status).toBe(401);
    expect(await revokedPullResp.json()).toEqual({
      error: 'Session revoked by remote kill-switch',
      revoked: true,
    });

    // Both challenge and verify endpoints must return 423 locked responses
    const lockedChResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx,
    );
    expect(lockedChResp.status).toBe(423);

    const lockedVerResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          signature: signAuthChallenge(mk.authEd25519Seed, email, challenge),
        }),
      }),
      env,
      ctx,
    );
    expect(lockedVerResp.status).toBe(423);

    // Verify D1 state: session_version incremented to 2, challenge deleted, pending approval denied
    const userRow = await env.DB.prepare(
      'SELECT session_version, login_locked, auth_locked_at FROM users WHERE email = ?',
    )
      .bind(email)
      .first<{ session_version: number; login_locked: number; auth_locked_at: number | null }>();
    expect(userRow?.session_version).toBe(2);
    expect(userRow?.login_locked).toBe(1);
    expect(typeof userRow?.auth_locked_at).toBe('number');

    const chRow = await env.DB.prepare('SELECT email FROM auth_challenges WHERE email = ?')
      .bind(email)
      .first();
    expect(chRow).toBeNull();

    const approvalRow = await env.DB.prepare('SELECT status FROM approval_requests WHERE id = ?')
      .bind(requestId)
      .first<{ status: string }>();
    expect(approvalRow?.status).toBe('denied');

    mk.wipe();
  });
});
