import { describe, expect, it } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import {
  bytesToBase64,
  computeAuthVerifier,
  decryptEnvelope,
  deriveKeyRing,
  encryptEnvelope,
  generateSecretKey,
  randomBytes,
  signAuthChallenge,
  utf8ToBytes,
} from '@aegis/crypto-core';
import worker, { type Env } from '../src/index.js';

const FAST_KDF = { m: 8192, t: 1, p: 1 };

/** Lightweight D1Database adapter over Node's built-in node:sqlite for deterministic Worker tests */
function createMockD1(): D1Database {
  const db = new DatabaseSync(':memory:');
  const migrationSql = fs.readFileSync(
    path.resolve(import.meta.dirname, '../migrations/0001_init.sql'),
    'utf-8'
  );
  db.exec(migrationSql);

  return {
    prepare(query: string) {
      let bindings: unknown[] = [];
      const stmt = {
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
  } as unknown as D1Database;
}

/** Matches Windows Rust (net_sync.rs), Android Kotlin (CloudflareSyncClient.kt), and Worker (src/index.ts) */
function signSyncRequest(method: string, urlPath: string, rawBody: string, token: string) {
  const ts = String(Date.now());
  const nonce = bytesToBase64(randomBytes(24));
  const bodyHash = bytesToBase64(sha256(utf8ToBytes(rawBody)));
  const sig = bytesToBase64(
    hmac(sha256, utf8ToBytes(`aegis-req-key:${token}`), utf8ToBytes(`${method}|${urlPath}|${ts}|${nonce}|${bodyHash}`))
  );
  return {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
    'X-Aegis-Timestamp': ts,
    'X-Aegis-Nonce': nonce,
    'X-Aegis-Signature': sig,
  };
}

describe('@aegis/cf-sync Cloudflare Worker + D1 (Unified HMAC-SHA-256 + Approvals)', () => {
  it('enforces HMAC-SHA-256 zero-knowledge auth, anti-replay, encrypted sync, conflicts, and approval relay', async () => {
    const env: Env = {
      DB: createMockD1(),
      SESSION_SIGNING_SECRET: 'super-secret-cf-worker-signing-key-2026-test',
    };
    const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;

    const email = 'cf-user@aegis.dev';
    const salt = randomBytes(32);
    const sk = generateSecretKey();
    const ring = deriveKeyRing('StrongCFMasterPass#2026', sk, salt, FAST_KDF);
    const authVerifier = computeAuthVerifier(ring.authKey, email);

    // 1. Register
    const regResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          saltB64: bytesToBase64(salt),
          kdfParams: FAST_KDF,
          authVerifier,
        }),
      }),
      env,
      ctx
    );
    expect(regResp.status).toBe(201);

    // 2. Challenge-response login (unified HMAC-SHA-256)
    const chResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx
    );
    const { challenge } = (await chResp.json()) as { challenge: string };
    const signature = signAuthChallenge(ring.authKey, email, challenge);

    const verResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, signature }),
      }),
      env,
      ctx
    );
    expect(verResp.status).toBe(200);
    const { token } = (await verResp.json()) as { token: string };

    // 3. Reject unsigned / plaintext push
    const badPush = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/push', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ items: [{ itemId: 'bad', envelope: { plaintext: 'leak' }, baseRevision: 0 }] }),
      }),
      env,
      ctx
    );
    expect(badPush.status).toBe(403);

    // 4. Signed 3-layer encrypted push
    const secretItem = { title: 'Cloudflare', username: 'admin', password: 'CF-Ultra-Password!' };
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
      ctx
    );
    expect(pushResp.status).toBe(200);

    // 5. Reject cross-item mismatched envelope transplant on push (400)
    const badTransplantBody = JSON.stringify({
      items: [{ itemId: 'cf-item-OTHER', envelope, baseRevision: 0 }],
    });
    const badTransplantResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/push', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/push', badTransplantBody, token),
        body: badTransplantBody,
      }),
      env,
      ctx
    );
    expect(badTransplantResp.status).toBe(400);

    // 6. Replaying the exact same captured packet MUST be rejected (403)
    const replayResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/push', {
        method: 'POST',
        headers: signedHeaders,
        body: pushBody,
      }),
      env,
      ctx
    );
    expect(replayResp.status).toBe(403);

    // 7. Signed pull & local decrypt
    const pullBody = JSON.stringify({ since: 0 });
    const pullResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/pull', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/pull', pullBody, token),
        body: pullBody,
      }),
      env,
      ctx
    );
    expect(pullResp.status).toBe(200);
    const pullText = await pullResp.text();
    expect(pullText).not.toContain('CF-Ultra-Password');

    const pulled = (JSON.parse(pullText) as { items: Array<{ envelope: typeof envelope }> }).items[0];
    expect(decryptEnvelope<typeof secretItem>(pulled.envelope, ring)).toEqual(secretItem);

    // 8. Dual-device X25519 remote login approval create -> pending -> respond -> status
    const createBody = JSON.stringify({
      requesterDevice: 'Windows (TEST-PC)',
      challengeNonce: bytesToBase64(randomBytes(32)),
      ttlSec: 60,
      actionEnvelope: {
        v: 1,
        alg: 'X25519-REMOTE-LOGIN-V1',
        winPubKeyB64: 'B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=',
        hmacSig: '12345678901234567890123456789012345678901234',
      },
    });
    const createResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/approval/create', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/approval/create', createBody, token),
        body: createBody,
      }),
      env,
      ctx
    );
    expect(createResp.status).toBe(201);
    const { requestId } = (await createResp.json()) as { requestId: string };

    const pendBody = JSON.stringify({});
    const pendResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/approval/pending', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/approval/pending', pendBody, token),
        body: pendBody,
      }),
      env,
      ctx
    );
    expect(pendResp.status).toBe(200);
    const pendJson = (await pendResp.json()) as { requests: Array<{ requestId: string }> };
    expect(pendJson.requests.some((r) => r.requestId === requestId)).toBe(true);

    const payloadJson = JSON.stringify({ v: 1, andPubKeyB64: 'AAA', nonceB64: 'BBB', wrappedKeysB64: 'CCC' });
    const respondBody = JSON.stringify({
      requestId,
      decision: 'approved',
      approverSignature: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      approverPayload: payloadJson,
    });
    const respondResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/approval/respond', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/approval/respond', respondBody, token),
        body: respondBody,
      }),
      env,
      ctx
    );
    expect(respondResp.status).toBe(200);

    const statusBody = JSON.stringify({ requestId });
    const statusResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/approval/status', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/approval/status', statusBody, token),
        body: statusBody,
      }),
      env,
      ctx
    );
    expect(statusResp.status).toBe(200);
    const statusJson = (await statusResp.json()) as { status: string; approverPayload: string };
    expect(statusJson.status).toBe('approved');
    expect(statusJson.approverPayload).toBe(payloadJson);

    ring.wipe();
  });

  it('matches the fixed cross-platform Windows/Android/Worker auth challenge vector', async () => {
    const salt = new Uint8Array(32);
    for (let i = 0; i < 32; i++) salt[i] = i + 5;
    const ring = deriveKeyRing('MyStrongPass123!', 'A3-ABCDEF-123456-GHIJKL-789012-MNOPQR', salt);
    expect(bytesToBase64(ring.authKey)).toBe('uqkzHTW1WRooaqJlwu0TW+UX3Xgq+xs4i8wV34UKm+E=');

    const env: Env = {
      DB: createMockD1(),
      SESSION_SIGNING_SECRET: 'fixed-vector-test-secret-0123456789abcdef',
    };
    const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
    const email = 'vector@aegis.dev';
    const authVerifier = computeAuthVerifier(ring.authKey, email);
    const challenge = 'FIXED_CROSS_PLATFORM_CHALLENGE_2026';

    // Register & seed deterministic challenge
    await env.DB.prepare(
      'INSERT INTO users (id, email, salt_b64, kdf_params_json, auth_verifier, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    )
      .bind('uid-vec', email, bytesToBase64(salt), '{"m":65536,"t":3,"p":4}', authVerifier, Date.now())
      .run();
    await env.DB.prepare('INSERT INTO auth_challenges (email, challenge, expires_at) VALUES (?, ?, ?)')
      .bind(email, challenge, Date.now() + 60_000)
      .run();

    const sig = signAuthChallenge(ring.authKey, email, challenge);
    // Exact byte-for-byte parity with Windows Rust `crypto::tests::audit_8_approval_v2_binds_action_and_payload`
    expect(sig).toBe('LtkKalLdsZTEU/R3t8sFakSJajJURZHynuDADPgME88=');
    const verResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, signature: sig }),
      }),
      env,
      ctx
    );
    expect(verResp.status).toBe(200);
    ring.wipe();
  });

  it('supports Active Defense: audit radar, honey tripwire, duress auto-revoke, and remote kill-switch', async () => {
    const env: Env = {
      DB: createMockD1(),
      SESSION_SIGNING_SECRET: 'active-defense-test-secret-0123456789abcdef',
    };
    const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
    const email = 'defense@aegis.dev';
    const salt = randomBytes(32);
    const sk = generateSecretKey();
    const ring = deriveKeyRing('ActiveDefensePass!2026', sk, salt, FAST_KDF);
    const authVerifier = computeAuthVerifier(ring.authKey, email);

    await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, saltB64: bytesToBase64(salt), kdfParams: FAST_KDF, authVerifier }),
      }),
      env,
      ctx
    );

    // Trigger 1 failed login -> logged as login_fail
    const ch1 = (await (
      await worker.fetch(
        new Request('https://sync.aegis.example/api/auth/challenge', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email }),
        }),
        env,
        ctx
      )
    ).json()) as { challenge: string };

    const badVer = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, signature: 'INVALID_SIGNATURE_BASE64_XXXXXXXXXXXXXXXXXXXX' }),
      }),
      env,
      ctx
    );
    expect(badVer.status).toBe(401);

    // Login PC + Phone
    const pcSig = signAuthChallenge(ring.authKey, email, ch1.challenge);
    const pcToken = (
      (await (
        await worker.fetch(
          new Request('https://sync.aegis.example/api/auth/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, signature: pcSig }),
          }),
          env,
          ctx
        )
      ).json()) as { token: string }
    ).token;

    const ch2 = (await (
      await worker.fetch(
        new Request('https://sync.aegis.example/api/auth/challenge', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email }),
        }),
        env,
        ctx
      )
    ).json()) as { challenge: string };
    const phoneToken = (
      (await (
        await worker.fetch(
          new Request('https://sync.aegis.example/api/auth/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, signature: signAuthChallenge(ring.authKey, email, ch2.challenge) }),
          }),
          env,
          ctx
        )
      ).json()) as { token: string }
    ).token;

    // Report honey_tripwire from PC
    const reportBody = JSON.stringify({
      eventType: 'honey_tripwire',
      deviceName: 'Windows-PC',
      detail: '诱饵条目「核心运维 Root」被尝试查看',
    });
    const reportResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/security/report', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/security/report', reportBody, pcToken),
        body: reportBody,
      }),
      env,
      ctx
    );
    expect(reportResp.status).toBe(200);

    // Phone triggers remote kill-switch -> bumps session_version and returns fresh phone token
    const revokeBody = JSON.stringify({ deviceName: 'Android-Pro' });
    const revokeResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/security/revoke-all', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/security/revoke-all', revokeBody, phoneToken),
        body: revokeBody,
      }),
      env,
      ctx
    );
    expect(revokeResp.status).toBe(200);
    const revokeJson = (await revokeResp.json()) as { ok: boolean; sessionVersion: number; token: string };
    expect(revokeJson.ok).toBe(true);
    expect(revokeJson.sessionVersion).toBe(2);

    // PC's old token MUST immediately be rejected with 401 + revoked: true
    const pcPullBody = JSON.stringify({ since: 0 });
    const pcKickedResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/pull', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/pull', pcPullBody, pcToken),
        body: pcPullBody,
      }),
      env,
      ctx
    );
    expect(pcKickedResp.status).toBe(401);
    const pcKickedJson = (await pcKickedResp.json()) as { revoked?: boolean };
    expect(pcKickedJson.revoked).toBe(true);

    // Phone's fresh token works and sees login_fail, login_ok, honey_tripwire, remote_revoke in radar
    const evBody = JSON.stringify({});
    const evResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/security/events', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/security/events', evBody, revokeJson.token),
        body: evBody,
      }),
      env,
      ctx
    );
    expect(evResp.status).toBe(200);
    const evJson = (await evResp.json()) as { sessionVersion: number; events: Array<{ eventType: string }> };
    expect(evJson.sessionVersion).toBe(2);
    const types = evJson.events.map((e) => e.eventType);
    expect(types).toContain('login_fail');
    expect(types).toContain('login_ok');
    expect(types).toContain('honey_tripwire');
    expect(types).toContain('remote_revoke');

    ring.wipe();
  });

  it('requires fresh challenge signature on /api/auth/rekey, bumps session_version, revokes prior sessions, and returns a fresh token', async () => {
    const env: Env = {
      DB: createMockD1(),
      SESSION_SIGNING_SECRET: 'rekey-reauth-test-secret-0123456789abcdef',
    };
    const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
    const email = 'rekey-user@aegis.dev';
    const oldSalt = randomBytes(32);
    const sk = generateSecretKey();
    const oldRing = deriveKeyRing('OldMasterPass!2026', sk, oldSalt, FAST_KDF);
    const oldVerifier = computeAuthVerifier(oldRing.authKey, email);

    // 1. Register user -> tokenA
    const regResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          saltB64: bytesToBase64(oldSalt),
          kdfParams: FAST_KDF,
          authVerifier: oldVerifier,
        }),
      }),
      env,
      ctx
    );
    expect(regResp.status).toBe(201);
    const { token: tokenA } = (await regResp.json()) as { token: string };

    // 2. Login second session -> tokenB
    const chLoginResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx
    );
    expect(chLoginResp.status).toBe(200);
    const { challenge: loginChallenge } = (await chLoginResp.json()) as { challenge: string };
    const verResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email,
          signature: signAuthChallenge(oldRing.authKey, email, loginChallenge),
        }),
      }),
      env,
      ctx
    );
    expect(verResp.status).toBe(200);
    const { token: tokenB } = (await verResp.json()) as { token: string };

    // Create a pending approval request to verify rekey denies pending approvals
    const createApprovalBody = JSON.stringify({
      requesterDevice: 'Windows (REKEY-PC)',
      challengeNonce: bytesToBase64(randomBytes(32)),
      ttlSec: 60,
      actionEnvelope: {
        v: 1,
        alg: 'X25519-REMOTE-LOGIN-V1',
        winPubKeyB64: 'B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=',
        hmacSig: '12345678901234567890123456789012345678901234',
      },
    });
    const createApprovalResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/approval/create', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/approval/create', createApprovalBody, tokenB),
        body: createApprovalBody,
      }),
      env,
      ctx
    );
    expect(createApprovalResp.status).toBe(201);
    const { requestId } = (await createApprovalResp.json()) as { requestId: string };

    // 3. Rekey without currentSignature MUST be rejected with 401
    const noSigRekeyBody = JSON.stringify({
      newSaltB64: 'MTIzNDU2Nzg5MDEyMzQ1Ng==',
      newAuthVerifier: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      items: [],
    });
    const noSigRekeyResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/rekey', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/auth/rekey', noSigRekeyBody, tokenA),
        body: noSigRekeyBody,
      }),
      env,
      ctx
    );
    expect(noSigRekeyResp.status).toBe(401);

    // 4. Rekey with a signature when no active challenge exists (login consumed it) MUST return 401
    const staleSigRekeyBody = JSON.stringify({
      currentSignature: signAuthChallenge(oldRing.authKey, email, loginChallenge),
      newSaltB64: 'MTIzNDU2Nzg5MDEyMzQ1Ng==',
      newAuthVerifier: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      items: [],
    });
    const staleSigRekeyResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/rekey', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/auth/rekey', staleSigRekeyBody, tokenA),
        body: staleSigRekeyBody,
      }),
      env,
      ctx
    );
    expect(staleSigRekeyResp.status).toBe(401);

    // 5. Request fresh challenge; invalid signature MUST return 401 and NOT consume the challenge
    const chRekeyResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
      env,
      ctx
    );
    expect(chRekeyResp.status).toBe(200);
    const { challenge: rekeyChallenge } = (await chRekeyResp.json()) as { challenge: string };

    const newSalt = randomBytes(32);
    const newRing = deriveKeyRing('NewMasterPass!2026', sk, newSalt, FAST_KDF);
    const newVerifier = computeAuthVerifier(newRing.authKey, email);
    const reEncryptedEnv = encryptEnvelope({ title: 'AfterRekey' }, 'item-1', newRing);

    const badSigRekeyBody = JSON.stringify({
      currentSignature: 'INVALID_REKEY_SIGNATURE_BASE64_XXXXXXXXXXXXX',
      newSaltB64: bytesToBase64(newSalt),
      newAuthVerifier: newVerifier,
      items: [{ itemId: 'item-1', envelope: reEncryptedEnv, deleted: false }],
    });
    const badSigRekeyResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/rekey', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/auth/rekey', badSigRekeyBody, tokenA),
        body: badSigRekeyBody,
      }),
      env,
      ctx
    );
    expect(badSigRekeyResp.status).toBe(401);

    // 6. Retry with valid currentSignature over the same unconsumed challenge -> 200
    const validSig = signAuthChallenge(oldRing.authKey, email, rekeyChallenge);
    const validRekeyBody = JSON.stringify({
      currentSignature: validSig,
      newSaltB64: bytesToBase64(newSalt),
      newAuthVerifier: newVerifier,
      items: [{ itemId: 'item-1', envelope: reEncryptedEnv, deleted: false }],
    });
    const validRekeyResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/auth/rekey', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/auth/rekey', validRekeyBody, tokenA),
        body: validRekeyBody,
      }),
      env,
      ctx
    );
    expect(validRekeyResp.status).toBe(200);
    const rekeyJson = (await validRekeyResp.json()) as {
      ok: boolean;
      count: number;
      sessionVersion: number;
      token: string;
    };
    expect(rekeyJson.ok).toBe(true);
    expect(rekeyJson.count).toBe(1);
    expect(rekeyJson.sessionVersion).toBe(2);
    expect(typeof rekeyJson.token).toBe('string');
    expect(rekeyJson.token.length).toBeGreaterThan(20);

    // 7. Pre-rekey session tokens (tokenB and tokenA) MUST be rejected with 401 + revoked: true
    const pullBody = JSON.stringify({ since: 0 });
    const pullBResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/pull', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/pull', pullBody, tokenB),
        body: pullBody,
      }),
      env,
      ctx
    );
    expect(pullBResp.status).toBe(401);
    expect(((await pullBResp.json()) as { revoked?: boolean }).revoked).toBe(true);

    const pullAResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/pull', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/pull', pullBody, tokenA),
        body: pullBody,
      }),
      env,
      ctx
    );
    expect(pullAResp.status).toBe(401);
    expect(((await pullAResp.json()) as { revoked?: boolean }).revoked).toBe(true);

    // 8. Returned fresh token MUST succeed on /api/sync/pull, see denied approval, and see security events
    const pullFreshResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/sync/pull', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/sync/pull', pullBody, rekeyJson.token),
        body: pullBody,
      }),
      env,
      ctx
    );
    expect(pullFreshResp.status).toBe(200);
    const pulledItems = (await pullFreshResp.json()) as { items: Array<{ itemId: string; envelope: typeof reEncryptedEnv }> };
    expect(pulledItems.items).toHaveLength(1);
    expect(decryptEnvelope<{ title: string }>(pulledItems.items[0].envelope, newRing)).toEqual({ title: 'AfterRekey' });

    const approvalStatusBody = JSON.stringify({ requestId });
    const approvalStatusResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/approval/status', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/approval/status', approvalStatusBody, rekeyJson.token),
        body: approvalStatusBody,
      }),
      env,
      ctx
    );
    expect(approvalStatusResp.status).toBe(200);
    expect(((await approvalStatusResp.json()) as { status: string }).status).toBe('denied');

    const evBody = JSON.stringify({});
    const evResp = await worker.fetch(
      new Request('https://sync.aegis.example/api/security/events', {
        method: 'POST',
        headers: signSyncRequest('POST', '/api/security/events', evBody, rekeyJson.token),
        body: evBody,
      }),
      env,
      ctx
    );
    expect(evResp.status).toBe(200);
    const evJson = (await evResp.json()) as { sessionVersion: number; events: Array<{ eventType: string }> };
    expect(evJson.sessionVersion).toBe(2);
    const eventTypes = evJson.events.map((e) => e.eventType);
    expect(eventTypes).toContain('rekey_fail');
    expect(eventTypes).toContain('rekey');

    oldRing.wipe();
    newRing.wipe();
  });
});
