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
import { createDatabase } from '../src/db.js';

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

  it('creates idx_vault_items_user_updated index matching D1 schema', () => {
    const db = createDatabase(':memory:');
    const idx = db
      .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_vault_items_user_updated'")
      .get() as { name: string; sql: string } | undefined;
    expect(idx).toBeDefined();
    expect(idx?.sql).toContain('vault_items (user_id, updated_at)');
    db.close();
  });

  it('transfers O(1) items on idle and single-edit incremental pulls for a 500-item vault', async () => {
    const app = await buildServer({ dbPath: ':memory:' });

    const email = 'bench@aegis.local';
    const salt = randomBytes(32);
    const ring = deriveKeyRing('Bench-Master-Pass-2026!', generateSecretKey(), salt, FAST_KDF);
    const authVerifier = computeAuthVerifier(ring.authKey, email);

    const regRes = await app.inject({
      method: 'POST',
      url: '/api/auth/register',
      payload: { email, saltB64: bytesToBase64(salt), kdfParams: FAST_KDF, authVerifier },
    });
    expect(regRes.statusCode).toBe(201);
    const { token } = regRes.json();

    // Seed 500 encrypted vault items
    const items = [];
    for (let i = 0; i < 500; i++) {
      const itemId = `item-${i}`;
      const envelope = encryptEnvelope({ id: itemId, title: `Service ${i}`, updatedAt: 1000 + i }, itemId, ring);
      items.push({ itemId, envelope, baseRevision: 0 });
    }
    const pushRes = await app.inject({
      method: 'POST',
      url: '/api/sync/push',
      headers: { authorization: `Bearer ${token}` },
      payload: { items },
    });
    expect(pushRes.statusCode).toBe(200);
    expect(pushRes.json().accepted).toHaveLength(500);

    // Full initial pull (since: 0) returns all 500 items
    const fullPull = await app.inject({
      method: 'POST',
      url: '/api/sync/pull',
      headers: { authorization: `Bearer ${token}` },
      payload: { since: 0 },
    });
    const fullItems = fullPull.json().items as Array<{ itemId: string; updatedAt: number; revision: number }>;
    expect(fullItems).toHaveLength(500);
    const cursor = fullItems.reduce((acc, it) => Math.max(acc, it.updatedAt), 0);
    expect(cursor).toBeGreaterThan(0);

    // Idle incremental pull returns 0 items
    const idlePull = await app.inject({
      method: 'POST',
      url: '/api/sync/pull',
      headers: { authorization: `Bearer ${token}` },
      payload: { since: cursor },
    });
    expect(idlePull.statusCode).toBe(200);
    expect(idlePull.json().items).toHaveLength(0);

    // Wait 2ms so Date.now() strictly advances, then edit 1 item
    await new Promise((r) => setTimeout(r, 2));
    const editedEnv = encryptEnvelope({ id: 'item-42', title: 'Service 42 Updated', updatedAt: Date.now() }, 'item-42', ring);
    const editPush = await app.inject({
      method: 'POST',
      url: '/api/sync/push',
      headers: { authorization: `Bearer ${token}` },
      payload: { items: [{ itemId: 'item-42', envelope: editedEnv, baseRevision: 1 }] },
    });
    expect(editPush.statusCode).toBe(200);
    expect(editPush.json().accepted).toHaveLength(1);

    // Incremental pull returns ONLY the 1 modified item
    const deltaPull = await app.inject({
      method: 'POST',
      url: '/api/sync/pull',
      headers: { authorization: `Bearer ${token}` },
      payload: { since: cursor },
    });
    const deltaItems = deltaPull.json().items as Array<{ itemId: string; updatedAt: number; revision: number }>;
    expect(deltaItems).toHaveLength(1);
    expect(deltaItems[0].itemId).toBe('item-42');
    expect(deltaItems[0].revision).toBe(2);

    // Next idle poll with advanced cursor returns 0 items again
    const nextCursor = Math.max(cursor, deltaItems[0].updatedAt);
    const idlePull2 = await app.inject({
      method: 'POST',
      url: '/api/sync/pull',
      headers: { authorization: `Bearer ${token}` },
      payload: { since: nextCursor },
    });
    expect(idlePull2.json().items).toHaveLength(0);

    ring.wipe();
    await app.close();
  });
});
