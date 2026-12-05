import { describe, expect, it } from 'vitest';
import {
  bytesToBase64,
  computeAuthVerifier,
  decryptEnvelope,
  deriveKeyRing,
  encryptEnvelope,
  generateSecretKey,
  randomBytes,
  signAuthChallenge,
} from '@aegis/crypto-core';
import { buildServer } from '../src/app.js';

const FAST_KDF = { m: 8192, t: 1, p: 1 };

describe('@aegis/server zero-knowledge sync', () => {
  it('completes register -> challenge-response login -> encrypted push/pull with zero plaintext on server', async () => {
    const app = await buildServer({ dbPath: ':memory:' });

    const email = 'alice@aegis.local';
    const masterPw = 'Correct-Horse-Battery-2026!';
    const secretKey = generateSecretKey();
    const salt = randomBytes(32);
    const ring = deriveKeyRing(masterPw, secretKey, salt, FAST_KDF);
    const authVerifier = computeAuthVerifier(ring.authKey, email);

    // 1. Register
    const regRes = await app.inject({
      method: 'POST',
      url: '/api/auth/register',
      payload: {
        email,
        saltB64: bytesToBase64(salt),
        kdfParams: FAST_KDF,
        authVerifier,
      },
    });
    expect(regRes.statusCode).toBe(201);

    // 2. Challenge-response login (simulating a second device: Android)
    const chRes = await app.inject({
      method: 'POST',
      url: '/api/auth/challenge',
      payload: { email },
    });
    expect(chRes.statusCode).toBe(200);
    const { challenge } = chRes.json();
    const signature = signAuthChallenge(ring.authKey, email, challenge);

    const verRes = await app.inject({
      method: 'POST',
      url: '/api/auth/verify',
      payload: { email, signature },
    });
    expect(verRes.statusCode).toBe(200);
    const { token } = verRes.json();
    expect(token).toBeTruthy();

    // 3. Push encrypted envelope
    const plaintextItem = {
      title: 'Apple ID',
      username: 'alice@icloud.com',
      password: 'MyTopSecretApplePassword!99',
    };
    const envelope = encryptEnvelope(plaintextItem, 'item-apple-1', ring);

    const pushRes = await app.inject({
      method: 'POST',
      url: '/api/sync/push',
      headers: { authorization: `Bearer ${token}` },
      payload: {
        items: [{ itemId: 'item-apple-1', envelope, baseRevision: 0 }],
      },
    });
    expect(pushRes.statusCode).toBe(200);
    expect(pushRes.json().accepted[0].revision).toBe(1);

    // 4. Pull and verify server stored ZERO plaintext
    const pullRes = await app.inject({
      method: 'POST',
      url: '/api/sync/pull',
      headers: { authorization: `Bearer ${token}` },
      payload: { since: 0 },
    });
    expect(pullRes.statusCode).toBe(200);
    expect(pullRes.body).not.toContain('MyTopSecretApplePassword');
    expect(pullRes.body).not.toContain('alice@icloud.com');

    const pulled = pullRes.json().items[0];
    const decrypted = decryptEnvelope<typeof plaintextItem>(pulled.envelope, ring);
    expect(decrypted).toEqual(plaintextItem);

    // 5. Optimistic concurrency conflict check
    const conflictRes = await app.inject({
      method: 'POST',
      url: '/api/sync/push',
      headers: { authorization: `Bearer ${token}` },
      payload: {
        items: [{ itemId: 'item-apple-1', envelope, baseRevision: 0 }],
      },
    });
    expect(conflictRes.json().conflicts).toHaveLength(1);

    ring.wipe();
    await app.close();
  });
});
