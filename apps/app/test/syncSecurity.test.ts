import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  bytesToBase64,
  generateSecretKey,
  randomBytes,
} from '@aegis/crypto-core';
import {
  copyAccountFieldDirect,
  decryptEnvelopeSession,
  encryptEnvelopeSession,
  lockCryptoSession,
  rekeyVaultSession,
  unlockCryptoSession,
} from '../src/lib/nativeBridge';
import {
  buildServiceSummariesSession,
  createCanaryEnvelopeSession,
  decryptServiceJITSession,
  inspectAuthenticatedRecord,
  restoreFromCloudflareServer,
  shredDeletedEnvelopeSession,
  syncWithZeroKnowledgeServer,
  verifyCanaryEnvelopeSession,
  type StoredEncryptedRecord,
  type VaultMeta,
  type VaultServiceSecret,
} from '../src/lib/vaultStorage';

const FAST_KDF = { m: 8192, t: 1, p: 1 };

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };
}

function makeService(id: string, passwordMarker: string, updatedAt: number): VaultServiceSecret {
  return {
    id,
    category: 'login',
    title: `Service-${id}`,
    url: `https://${id}.example.com`,
    favorite: false,
    updatedAt,
    accounts: [
      {
        id: `acc-${id}`,
        label: 'Primary',
        username: `user-${id}@example.com`,
        password: passwordMarker,
        totpSecret: '',
        notes: '',
        updatedAt,
      },
    ],
  };
}

describe('Authenticated sync record verification (Web & Session)', () => {
  const originalFetch = globalThis.fetch;
  const originalLocalStorage = globalThis.localStorage;
  let saltB64: string;
  let secretKey: string;
  let meta: VaultMeta;

  beforeEach(async () => {
    Object.defineProperty(globalThis, 'localStorage', {
      value: createMemoryStorage(),
      configurable: true,
      writable: true,
    });

    saltB64 = bytesToBase64(randomBytes(32));
    secretKey = generateSecretKey();

    await unlockCryptoSession({
      masterPassword: 'TestMasterPassword!2026',
      secretKey,
      saltB64,
      kdfParams: FAST_KDF,
    });

    meta = {
      email: 'alice@example.com',
      saltB64,
      serverUrl: 'https://sync.example.test',
      autoSync: true,
      canaryEnvelope: await createCanaryEnvelopeSession(),
    };
  });

  afterEach(async () => {
    globalThis.fetch = originalFetch;
    if (originalLocalStorage !== undefined) {
      Object.defineProperty(globalThis, 'localStorage', {
        value: originalLocalStorage,
        configurable: true,
        writable: true,
      });
    }
    await lockCryptoSession();
    vi.restoreAllMocks();
  });

  it('blocks rollback, fake delete, and cross-item transplant attacks in syncWithZeroKnowledgeServer', async () => {
    const envItemAOld = await encryptEnvelopeSession(
      makeService('item-A', 'OLD_PASSWORD_MARKER_1000', 1000),
      'item-A'
    );
    const envItemANew = await encryptEnvelopeSession(
      makeService('item-A', 'NEW_ROTATED_MARKER_2000', 2000),
      'item-A'
    );
    const envItemB = await encryptEnvelopeSession(
      makeService('item-B', 'ITEM_B_SECRET_MARKER', 1500),
      'item-B'
    );
    const envItemC = await encryptEnvelopeSession(
      makeService('item-C', 'ITEM_C_LIVE_MARKER', 1500),
      'item-C'
    );
    const envItemD = await encryptEnvelopeSession(
      makeService('item-D', 'ORIGINAL_ITEM_D_MARKER', 1500),
      'item-D'
    );

    const localRecords: StoredEncryptedRecord[] = [
      { itemId: 'item-A', envelope: envItemANew, revision: 2, deleted: false, updatedAt: 2000 },
      { itemId: 'item-B', envelope: envItemB, revision: 1, deleted: false, updatedAt: 1500 },
      { itemId: 'item-C', envelope: envItemC, revision: 1, deleted: false, updatedAt: 1500 },
      { itemId: 'item-D', envelope: envItemD, revision: 1, deleted: false, updatedAt: 1500 },
    ];

    const pullPayload: StoredEncryptedRecord[] = [
      // Rollback attack: older ciphertext with bumped outer revision & updatedAt
      { itemId: 'item-A', envelope: envItemAOld, revision: 99, deleted: false, updatedAt: 9999 },
      // Fake delete attack: server flips deleted: true on a live non-shredded envelope
      { itemId: 'item-C', envelope: envItemC, revision: 100, deleted: true, updatedAt: 9999 },
      // Cross-item transplant attack: item-B's envelope placed under item-D's itemId
      { itemId: 'item-D', envelope: envItemB, revision: 101, deleted: false, updatedAt: 9999 },
    ];

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/auth/challenge')) {
        return new Response(JSON.stringify({ challenge: 'ch-123', saltB64 }), { status: 200 });
      }
      if (url.endsWith('/api/auth/verify')) {
        return new Response(JSON.stringify({ token: 'tok-123' }), { status: 200 });
      }
      if (url.endsWith('/api/sync/push')) {
        return new Response(JSON.stringify({ accepted: [] }), { status: 200 });
      }
      if (url.endsWith('/api/sync/pull')) {
        return new Response(JSON.stringify({ items: pullPayload }), { status: 200 });
      }
      throw new Error(`Unexpected URL: ${url}`);
    }) as typeof fetch;

    const syncResult = await syncWithZeroKnowledgeServer(meta, localRecords);

    const decA = await decryptServiceJITSession(syncResult.records, 'item-A');
    const decC = await decryptServiceJITSession(syncResult.records, 'item-C');
    const decD = await decryptServiceJITSession(syncResult.records, 'item-D');

    expect(decA?.accounts[0].password).toBe('NEW_ROTATED_MARKER_2000');
    expect(decC?.accounts[0].password).toBe('ITEM_C_LIVE_MARKER');
    expect(syncResult.records.find((r) => r.itemId === 'item-C')?.deleted).toBe(false);
    expect(decD?.accounts[0].password).toBe('ORIGINAL_ITEM_D_MARKER');
  });

  it('prefers genuine shredded tombstones on timestamp ties and normalizes deleted=true', async () => {
    const envLive = await encryptEnvelopeSession(makeService('item-T', 'LIVE_PW', 3000), 'item-T');
    const envShred = await encryptEnvelopeSession({ deleted: true, shreddedAt: 3000 }, 'item-T');

    const localRecords: StoredEncryptedRecord[] = [
      { itemId: 'item-T', envelope: envLive, revision: 5, deleted: false, updatedAt: 3000 },
    ];

    // Even if server tampers outer deleted: false on a shredded tombstone, client must treat it as deleted
    const pullPayload: StoredEncryptedRecord[] = [
      { itemId: 'item-T', envelope: envShred, revision: 2, deleted: false, updatedAt: 3000 },
    ];

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/auth/challenge')) {
        return new Response(JSON.stringify({ challenge: 'ch-tie', saltB64 }), { status: 200 });
      }
      if (url.endsWith('/api/auth/verify')) {
        return new Response(JSON.stringify({ token: 'tok-tie' }), { status: 200 });
      }
      if (url.endsWith('/api/sync/push')) {
        return new Response(JSON.stringify({ accepted: [] }), { status: 200 });
      }
      if (url.endsWith('/api/sync/pull')) {
        return new Response(JSON.stringify({ items: pullPayload }), { status: 200 });
      }
      throw new Error(`Unexpected URL: ${url}`);
    }) as typeof fetch;

    const syncResult = await syncWithZeroKnowledgeServer(meta, localRecords);
    const recT = syncResult.records.find((r) => r.itemId === 'item-T');
    expect(recT?.deleted).toBe(true);
    expect(await decryptServiceJITSession(syncResult.records, 'item-T')).toBeNull();
  });

  it('filters tampered, fake-deleted, and transplanted records in restoreFromCloudflareServer', async () => {
    const envValid = await encryptEnvelopeSession(
      makeService('item-valid', 'VALID_SECRET', 4000),
      'item-valid'
    );
    const envShredded = await shredDeletedEnvelopeSession('item-shredded');
    const envFakeDel = await encryptEnvelopeSession(
      makeService('item-fakedel', 'LIVE_SHOULD_NOT_BE_DELETED', 4000),
      'item-fakedel'
    );
    const envSource = await encryptEnvelopeSession(
      makeService('item-src', 'SOURCE_SECRET', 4000),
      'item-src'
    );

    const pullPayload: StoredEncryptedRecord[] = [
      { itemId: 'item-valid', envelope: envValid, revision: 1, deleted: false, updatedAt: 4000 },
      { itemId: 'item-shredded', envelope: envShredded, revision: 2, deleted: false, updatedAt: 4000 },
      { itemId: 'item-fakedel', envelope: envFakeDel, revision: 3, deleted: true, updatedAt: 4000 },
      { itemId: 'item-transplanted', envelope: envSource, revision: 4, deleted: false, updatedAt: 4000 },
    ];

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/auth/challenge')) {
        return new Response(
          JSON.stringify({ challenge: 'ch-restore', saltB64, kdfParams: FAST_KDF }),
          { status: 200 }
        );
      }
      if (url.endsWith('/api/auth/verify')) {
        return new Response(JSON.stringify({ token: 'tok-restore' }), { status: 200 });
      }
      if (url.endsWith('/api/sync/pull')) {
        return new Response(JSON.stringify({ items: pullPayload }), { status: 200 });
      }
      throw new Error(`Unexpected URL: ${url}`);
    }) as typeof fetch;

    const restored = await restoreFromCloudflareServer(
      'alice@example.com',
      'https://sync.example.test',
      'TestMasterPassword!2026',
      secretKey,
      false
    );

    const ids = restored.records.map((r) => r.itemId).sort();
    expect(ids).toEqual(['item-shredded', 'item-valid']);
    expect(restored.records.find((r) => r.itemId === 'item-shredded')?.deleted).toBe(true);
    expect(restored.records.find((r) => r.itemId === 'item-valid')?.deleted).toBe(false);
  });

  it('rejects mismatched itemId across decrypt, summaries, JIT, copy, canary, and aborts rekey atomically', async () => {
    const envItemA = await encryptEnvelopeSession(
      makeService('item-A', 'SECRET_A', 5000),
      'item-A'
    );
    const envItemB = await encryptEnvelopeSession(
      makeService('item-B', 'SECRET_B', 5000),
      'item-B'
    );

    // decryptEnvelopeSession rejects mismatched itemId
    await expect(decryptEnvelopeSession(envItemB, 'item-D')).rejects.toThrow(/itemId/i);

    // inspectAuthenticatedRecord rejects mismatched itemId
    expect(
      await inspectAuthenticatedRecord({
        itemId: 'item-D',
        envelope: envItemB,
        revision: 1,
        deleted: false,
        updatedAt: 5000,
      })
    ).toBeNull();

    // buildServiceSummariesSession and decryptServiceJITSession reject transplanted record
    const tamperedRecords: StoredEncryptedRecord[] = [
      { itemId: 'item-A', envelope: envItemA, revision: 1, deleted: false, updatedAt: 5000 },
      { itemId: 'item-D', envelope: envItemB, revision: 1, deleted: false, updatedAt: 5000 },
    ];
    const summaries = await buildServiceSummariesSession(tamperedRecords);
    expect(summaries.map((s) => s.id)).toEqual(['item-A']);
    expect(await decryptServiceJITSession(tamperedRecords, 'item-D')).toBeNull();

    // copyAccountFieldDirect rejects mismatched itemId
    await expect(
      copyAccountFieldDirect(envItemB, 'item-D', 'acc-item-B', 'password', 20)
    ).rejects.toThrow(/itemId/i);

    // verifyCanaryEnvelopeSession passes for genuine __canary__ and rejects non-canary envelope
    expect(await verifyCanaryEnvelopeSession(meta)).toBe(true);
    const fakeCanary = await encryptEnvelopeSession({ magic: 'AEGIS_VAULT_OK_V1' }, 'not-canary');
    expect(await verifyCanaryEnvelopeSession({ ...meta, canaryEnvelope: fakeCanary })).toBe(false);

    // rekeyVaultSession aborts entire transaction on mismatched itemId and preserves active key ring
    await expect(
      rekeyVaultSession({
        newMasterPassword: 'NewMasterPassword!2026',
        secretKey,
        newSaltB64: bytesToBase64(randomBytes(32)),
        email: meta.email,
        items: [
          { itemId: 'item-A', envelope: envItemA, deleted: false },
          { itemId: 'item-D', envelope: envItemB, deleted: false },
        ],
      })
    ).rejects.toThrow(/itemId/i);

    // Active key ring must still be intact (old key still decrypts item-A)
    const stillDecryptable = await decryptServiceJITSession(tamperedRecords, 'item-A');
    expect(stillDecryptable?.accounts[0].password).toBe('SECRET_A');
  });
});
