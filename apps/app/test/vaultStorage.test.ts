import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  bytesToBase64,
  deriveKeyRing,
  encryptEnvelope,
  generateSecretKey,
  randomBytes,
  type DerivedKeyRing,
  type EncryptedEnvelope,
} from '@aegis/crypto-core';

// Mock localStorage in Node test environment
const storage = new Map<string, string>();
Object.defineProperty(globalThis, 'localStorage', {
  value: {
    getItem: (k: string) => storage.get(k) ?? null,
    setItem: (k: string, v: string) => storage.set(k, v),
    removeItem: (k: string) => storage.delete(k),
    clear: () => storage.clear(),
  },
  configurable: true,
});

// Mock nativeBridge using real @aegis/crypto-core encryption/decryption + mock HTTP transport
let activeRing: DerivedKeyRing;
const postMock = vi.fn();

vi.mock('../src/lib/nativeBridge', () => ({
  computeAuthVerifierSession: vi.fn(async () => 'mock-auth-verifier'),
  signAuthChallengeSession: vi.fn(async () => 'mock-signature'),
  encryptEnvelopeSession: vi.fn(async (payload: unknown, itemId: string) =>
    encryptEnvelope(payload, itemId, activeRing)
  ),
  decryptEnvelopeSession: vi.fn(async (envelope: EncryptedEnvelope, expectedItemId?: string) => {
    const { decryptEnvelope } = await import('@aegis/crypto-core');
    return decryptEnvelope(envelope, activeRing, expectedItemId);
  }),
  unlockCryptoSession: vi.fn(async () => {}),
  lockCryptoSession: vi.fn(async () => {}),
  rekeyVaultSession: vi.fn(async (opts: { items: Array<{ itemId: string; envelope: EncryptedEnvelope; deleted: boolean }> }) => ({
    newAuthVerifier: 'rekeyed-verifier',
    newCanary: encryptEnvelope({ magic: 'AEGIS_VAULT_OK_V1' }, '__canary__', activeRing),
    items: opts.items,
  })),
  hardenedPostJson: (...args: unknown[]) => postMock(...args),
}));

import {
  changeMasterPasswordAndSync,
  loadVaultMeta,
  restoreFromCloudflareServer,
  syncWithZeroKnowledgeServer,
  type StoredEncryptedRecord,
  type VaultMeta,
} from '../src/lib/vaultStorage';

const FAST_KDF = { m: 8192, t: 1, p: 1 };

function makeRecord(itemId: string, updatedAt: number, revision: number, innerUpdatedAt = updatedAt, deleted = false): StoredEncryptedRecord {
  const payload = deleted
    ? { deleted: true, shreddedAt: innerUpdatedAt }
    : { id: itemId, title: `Service ${itemId}`, updatedAt: innerUpdatedAt, accounts: [] };
  return {
    itemId,
    envelope: encryptEnvelope(payload, itemId, activeRing),
    revision,
    deleted,
    updatedAt,
  };
}

describe('web vaultStorage incremental pull cursor', () => {
  let baseMeta: VaultMeta;

  beforeEach(() => {
    storage.clear();
    postMock.mockReset();
    const salt = randomBytes(32);
    activeRing = deriveKeyRing('Web-Cursor-Test-2026!', generateSecretKey(), salt, FAST_KDF);
    baseMeta = {
      email: 'web@aegis.local',
      saltB64: bytesToBase64(salt),
      serverUrl: 'https://sync.example.test',
      autoSync: true,
      canaryEnvelope: encryptEnvelope({ magic: 'AEGIS_VAULT_OK_V1' }, '__canary__', activeRing),
    };
  });

  it('sends since: 0 on first sync, persists max(updatedAt), and sends lastPullSince on subsequent polls', async () => {
    const rec1 = makeRecord('item-1', 1000, 1);
    const rec2 = makeRecord('item-2', 2500, 1);

    const pullBodies: Array<{ since: number }> = [];
    postMock.mockImplementation(async (url: string, body: Record<string, unknown>) => {
      if (url.endsWith('/api/auth/challenge')) return { challenge: 'c1' };
      if (url.endsWith('/api/auth/verify')) return { token: 'tok-1' };
      if (url.endsWith('/api/sync/push')) return { accepted: [], conflicts: [] };
      if (url.endsWith('/api/sync/pull')) {
        const since = body.since as number;
        pullBodies.push({ since });
        const all = [rec1, rec2];
        return { items: all.filter((r) => r.updatedAt > since), serverTime: 999999 };
      }
      throw new Error(`Unexpected URL: ${url}`);
    });

    // 1. First sync -> since: 0
    const res1 = await syncWithZeroKnowledgeServer(baseMeta, []);
    expect(pullBodies[0]).toEqual({ since: 0 });
    expect(res1.records).toHaveLength(2);
    expect(res1.meta.lastPullSince).toBe(2500); // anchored to max(item.updatedAt), NOT serverTime 999999
    expect(loadVaultMeta()?.lastPullSince).toBe(2500);

    // 2. Idle poll -> sends since: 2500, receives 0 items, cursor unchanged
    const res2 = await syncWithZeroKnowledgeServer(res1.meta, res1.records);
    expect(pullBodies[1]).toEqual({ since: 2500 });
    expect(res2.changed).toBe(false);
    expect(res2.meta.lastPullSince).toBe(2500);

    // 3. Single-item edit on another device -> incremental pull transfers only that 1 item
    const rec2Edited = makeRecord('item-2', 4200, 2);
    postMock.mockImplementation(async (url: string, body: Record<string, unknown>) => {
      if (url.endsWith('/api/auth/challenge')) return { challenge: 'c2' };
      if (url.endsWith('/api/auth/verify')) return { token: 'tok-2' };
      if (url.endsWith('/api/sync/push')) return { accepted: [], conflicts: [] };
      if (url.endsWith('/api/sync/pull')) {
        const since = body.since as number;
        pullBodies.push({ since });
        return { items: [rec1, rec2Edited].filter((r) => r.updatedAt > since), serverTime: 888888 };
      }
      throw new Error(`Unexpected URL: ${url}`);
    });

    const res3 = await syncWithZeroKnowledgeServer(res2.meta, res2.records);
    expect(pullBodies[2]).toEqual({ since: 2500 });
    expect(res3.changed).toBe(true);
    expect(res3.meta.lastPullSince).toBe(4200);
    expect(loadVaultMeta()?.lastPullSince).toBe(4200);
  });

  it('never advances lastPullSince from tampered, fake-deleted, or rollback records', async () => {
    const validLocal = makeRecord('item-1', 2000, 2, 2000);
    const oldRollback = makeRecord('item-1', 999999, 99, 1000); // inner updatedAt 1000 < 2000
    const fakeDeleted: StoredEncryptedRecord = {
      ...makeRecord('item-2', 888888, 5, 3000, false),
      deleted: true, // outer deleted=true on a live encrypted envelope
    };
    const tampered: StoredEncryptedRecord = {
      ...makeRecord('item-3', 777777, 1, 3000),
      envelope: { ...makeRecord('item-3', 777777, 1, 3000).envelope, ciphertext: 'AAAA' },
    };

    postMock.mockImplementation(async (url: string) => {
      if (url.endsWith('/api/auth/challenge')) return { challenge: 'c1' };
      if (url.endsWith('/api/auth/verify')) return { token: 'tok-1' };
      if (url.endsWith('/api/sync/push')) return { accepted: [], conflicts: [] };
      if (url.endsWith('/api/sync/pull')) {
        return { items: [oldRollback, fakeDeleted, tampered], serverTime: 999999 };
      }
      throw new Error(`Unexpected URL: ${url}`);
    });

    const metaWithCursor: VaultMeta = { ...baseMeta, lastPullSince: 2000 };
    const res = await syncWithZeroKnowledgeServer(metaWithCursor, [validLocal]);
    expect(res.changed).toBe(false);
    expect(res.meta.lastPullSince).toBe(2000);
    expect(res.records).toHaveLength(1);
    expect(res.records[0].revision).toBe(2);
  });

  it('resets lastPullSince on rekey, sets cursor on restore, and falls back to since: 0 on conflict', async () => {
    const rec1 = makeRecord('item-1', 3000, 1);

    // 1. Restore from cloud -> pulls with since: 0 and stores max(updatedAt) = 3000
    const pullCalls: number[] = [];
    postMock.mockImplementation(async (url: string, body: Record<string, unknown>) => {
      if (url.endsWith('/api/auth/challenge')) return { challenge: 'c1', saltB64: baseMeta.saltB64 };
      if (url.endsWith('/api/auth/verify')) return { token: 'tok-1' };
      if (url.endsWith('/api/sync/pull')) {
        pullCalls.push(body.since as number);
        return { items: [rec1], serverTime: 5000 };
      }
      if (url.endsWith('/api/auth/rekey')) return { ok: true };
      if (url.endsWith('/api/sync/push')) {
        return { accepted: [], conflicts: [{ itemId: 'item-1', serverRevision: 3 }] };
      }
      throw new Error(`Unexpected URL: ${url}`);
    });

    const restored = await restoreFromCloudflareServer(
      baseMeta.email,
      baseMeta.serverUrl,
      'MasterPass#2026',
      'A3-SECRET',
      false
    );
    expect(pullCalls).toEqual([0]);
    expect(restored.meta.lastPullSince).toBe(3000);

    // 2. Conflict fallback: incremental pull returns empty, so client falls back to since: 0
    const conflictRec = makeRecord('item-1', 3500, 3);
    const conflictPulls: number[] = [];
    postMock.mockImplementation(async (url: string, body: Record<string, unknown>) => {
      if (url.endsWith('/api/auth/challenge')) return { challenge: 'c2' };
      if (url.endsWith('/api/auth/verify')) return { token: 'tok-2' };
      if (url.endsWith('/api/sync/push')) {
        return { accepted: [], conflicts: [{ itemId: 'item-1', serverRevision: 3 }] };
      }
      if (url.endsWith('/api/sync/pull')) {
        const since = body.since as number;
        conflictPulls.push(since);
        return { items: since === 0 ? [conflictRec] : [], serverTime: 6000 };
      }
      if (url.endsWith('/api/auth/rekey')) return { ok: true };
      throw new Error(`Unexpected URL: ${url}`);
    });

    const conflictSync = await syncWithZeroKnowledgeServer(restored.meta, restored.records);
    expect(conflictPulls).toEqual([3000, 0]);
    expect(conflictSync.records[0].revision).toBe(3);
    expect(conflictSync.meta.lastPullSince).toBe(3500);

    // 3. Rekey resets lastPullSince to 0
    const rekeyed = await changeMasterPasswordAndSync(conflictSync.meta, conflictSync.records, 'NewMaster#2026!');
    expect(rekeyed.meta.lastPullSince).toBe(0);
    expect(loadVaultMeta()?.lastPullSince).toBe(0);
  });
});
