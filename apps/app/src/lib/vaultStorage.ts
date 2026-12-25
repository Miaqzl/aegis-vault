import {
  bytesToBase64,
  evaluatePasswordStrength,
  randomBytes,
  type EncryptedEnvelope,
} from '@aegis/crypto-core';
import {
  computeAuthVerifierSession,
  decryptEnvelopeSession,
  encryptEnvelopeSession,
  hardenedPostJson,
  lockCryptoSession,
  rekeyVaultSession,
  signAuthChallengeSession,
  unlockCryptoSession,
} from './nativeBridge';

export type ItemCategory = 'login' | 'card' | 'note';

export interface CustomField {
  key: string;
  value: string;
}

export interface PasswordHistoryEntry {
  password: string;
  changedAt: number;
}

/** Full secret payload stored ONLY inside the 3-layer encrypted envelope */
export interface AccountSecret {
  id: string;
  label: string;
  username: string;
  password: string;
  totpSecret: string;
  notes: string;
  customFields?: CustomField[];
  passwordHistory?: PasswordHistoryEntry[];
  updatedAt: number;
}

export interface VaultServiceSecret {
  id: string;
  category: ItemCategory;
  title: string;
  url: string;
  favorite: boolean;
  trashedAt?: number;
  accounts: AccountSecret[];
  updatedAt: number;
}

/** Sanitized metadata kept in UI list RAM — ZERO plaintext passwords or TOTP secrets */
export interface AccountSummary {
  id: string;
  label: string;
  username: string;
  hasPassword: boolean;
  passwordStrength: 0 | 1 | 2 | 3 | 4;
  hasTotp: boolean;
  customFieldCount: number;
  historyCount: number;
  updatedAt: number;
}

export interface VaultServiceSummary {
  id: string;
  category: ItemCategory;
  title: string;
  url: string;
  favorite: boolean;
  trashedAt?: number;
  accounts: AccountSummary[];
  updatedAt: number;
}

export interface StoredEncryptedRecord {
  itemId: string;
  envelope: EncryptedEnvelope;
  revision: number;
  deleted: boolean;
  updatedAt: number;
}

export interface VaultMeta {
  email: string;
  saltB64: string;
  serverUrl: string;
  autoSync?: boolean;
  canaryEnvelope: EncryptedEnvelope;
}

export interface ColdBackupBundle {
  format: 'aegis-cold-backup-v1';
  exportedAt: number;
  meta: VaultMeta;
  records: StoredEncryptedRecord[];
}

const META_KEY = 'aegis_vault_meta_v1';
const RECORDS_KEY = 'aegis_vault_records_v1';

export function loadVaultMeta(): VaultMeta | null {
  const raw = localStorage.getItem(META_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as VaultMeta;
  } catch {
    return null;
  }
}

export function saveVaultMeta(meta: VaultMeta): void {
  localStorage.setItem(META_KEY, JSON.stringify(meta));
}

export function loadEncryptedRecords(): StoredEncryptedRecord[] {
  const raw = localStorage.getItem(RECORDS_KEY);
  if (!raw) return [];
  try {
    return JSON.parse(raw) as StoredEncryptedRecord[];
  } catch {
    return [];
  }
}

export function saveEncryptedRecords(records: StoredEncryptedRecord[]): void {
  localStorage.setItem(RECORDS_KEY, JSON.stringify(records));
}

export async function createCanaryEnvelopeSession(): Promise<EncryptedEnvelope> {
  return encryptEnvelopeSession({ magic: 'AEGIS_VAULT_OK_V1' }, '__canary__');
}

export async function verifyCanaryEnvelopeSession(meta: VaultMeta): Promise<boolean> {
  try {
    const res = await decryptEnvelopeSession<{ magic: string }>(meta.canaryEnvelope, '__canary__');
    return res.magic === 'AEGIS_VAULT_OK_V1';
  } catch {
    return false;
  }
}

function normalizeToServiceSecret(raw: Record<string, unknown>): VaultServiceSecret {
  if (Array.isArray(raw.accounts)) {
    return raw as unknown as VaultServiceSecret;
  }
  const now = typeof raw.updatedAt === 'number' ? raw.updatedAt : Date.now();
  return {
    id: String(raw.id ?? crypto.randomUUID()),
    category: (raw.category as ItemCategory) ?? 'login',
    title: String(raw.title ?? '未命名服务'),
    url: String(raw.url ?? ''),
    favorite: Boolean(raw.favorite),
    updatedAt: now,
    accounts: [
      {
        id: 'acc-default',
        label: '主力号',
        username: String(raw.username ?? ''),
        password: String(raw.password ?? ''),
        totpSecret: String(raw.totpSecret ?? ''),
        notes: String(raw.notes ?? ''),
        customFields: [],
        passwordHistory: [],
        updatedAt: now,
      },
    ],
  };
}

export async function buildServiceSummariesSession(
  records: StoredEncryptedRecord[]
): Promise<VaultServiceSummary[]> {
  const summaries: VaultServiceSummary[] = [];
  for (const rec of records) {
    if (rec.deleted) continue;
    if (!rec.itemId || !rec.envelope || rec.itemId !== rec.envelope.itemId) continue;
    try {
      const raw = await decryptEnvelopeSession<Record<string, unknown>>(rec.envelope, rec.itemId);
      if (raw.deleted === true) continue;
      const svc = normalizeToServiceSecret(raw);
      summaries.push({
        id: svc.id,
        category: svc.category,
        title: svc.title,
        url: svc.url,
        favorite: svc.favorite,
        trashedAt: svc.trashedAt,
        updatedAt: svc.updatedAt,
        accounts: svc.accounts.map((a) => ({
          id: a.id,
          label: a.label || '默认账户',
          username: a.username,
          hasPassword: a.password.length > 0,
          passwordStrength: evaluatePasswordStrength(a.password).score,
          hasTotp: a.totpSecret.trim().length > 0,
          customFieldCount: a.customFields?.length ?? 0,
          historyCount: a.passwordHistory?.length ?? 0,
          updatedAt: a.updatedAt,
        })),
      });
    } catch {
      // Skip corrupted/foreign record
    }
  }
  return summaries.sort((a, b) => b.updatedAt - a.updatedAt);
}

export async function decryptServiceJITSession(
  records: StoredEncryptedRecord[],
  serviceId: string
): Promise<VaultServiceSecret | null> {
  const rec = records.find((r) => r.itemId === serviceId && !r.deleted);
  if (!rec || !rec.envelope || rec.itemId !== rec.envelope.itemId) return null;
  try {
    const raw = await decryptEnvelopeSession<Record<string, unknown>>(rec.envelope, rec.itemId);
    if (raw.deleted === true) return null;
    return normalizeToServiceSecret(raw);
  } catch {
    return null;
  }
}

export interface AuthenticatedRecordInspection {
  isShreddedTombstone: boolean;
  authenticatedUpdatedAt: number;
}

/**
 * Decrypts and authenticates a sync record's inner payload, mirroring native-win's
 * `inspect_authenticated_record`:
 * - Rejects records whose outer `itemId` does not match `envelope.itemId`
 * - Detects genuine shredded tombstones (`{ deleted: true, shreddedAt }`)
 * - Rejects live envelopes where an untrusted server flipped outer `deleted = true`
 * - Extracts the authenticated inner `updatedAt` (or `shreddedAt`) timestamp
 */
export async function inspectAuthenticatedRecord(
  rec: StoredEncryptedRecord
): Promise<AuthenticatedRecordInspection | null> {
  if (!rec || !rec.itemId || !rec.envelope || rec.itemId !== rec.envelope.itemId) {
    return null;
  }
  let raw: Record<string, unknown>;
  try {
    raw = await decryptEnvelopeSession<Record<string, unknown>>(rec.envelope, rec.itemId);
  } catch {
    return null;
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }

  if (raw.deleted === true) {
    const shreddedTs =
      typeof raw.shreddedAt === 'number' && Number.isFinite(raw.shreddedAt) ? raw.shreddedAt : 0;
    return { isShreddedTombstone: true, authenticatedUpdatedAt: shreddedTs };
  }

  // Anti-fake-delete: if server flipped outer `deleted = true` on a LIVE encrypted item, reject it!
  if (rec.deleted) {
    return null;
  }

  const innerTs =
    typeof raw.updatedAt === 'number' && Number.isFinite(raw.updatedAt) ? raw.updatedAt : 0;
  return { isShreddedTombstone: false, authenticatedUpdatedAt: innerTs };
}

async function mergeAuthenticatedCloudRecords(
  localRecords: StoredEncryptedRecord[],
  remoteRecords: StoredEncryptedRecord[]
): Promise<StoredEncryptedRecord[]> {
  const merged = new Map<string, StoredEncryptedRecord>();
  for (const r of localRecords) merged.set(r.itemId, r);

  for (const sr of remoteRecords) {
    const srInfo = await inspectAuthenticatedRecord(sr);
    if (!srInfo) {
      // Skip undecryptable, transplanted, or fake-deleted record!
      continue;
    }
    const normalizedSr: StoredEncryptedRecord = srInfo.isShreddedTombstone
      ? { ...sr, deleted: true }
      : sr;

    const existing = merged.get(normalizedSr.itemId);
    let take = false;
    if (!existing) {
      take = true;
    } else {
      const exInfo = await inspectAuthenticatedRecord(existing);
      if (!exInfo) {
        take = true;
      } else if (srInfo.authenticatedUpdatedAt < exInfo.authenticatedUpdatedAt) {
        // Anti-rollback: never overwrite a newer authenticated state with an older ciphertext!
        take = false;
      } else if (srInfo.authenticatedUpdatedAt > exInfo.authenticatedUpdatedAt) {
        take = true;
      } else if (srInfo.isShreddedTombstone && !exInfo.isShreddedTombstone) {
        // Prefer genuine shredded tombstone on timestamp tie
        take = true;
      } else if (!srInfo.isShreddedTombstone && exInfo.isShreddedTombstone) {
        // Never resurrect a shredded tombstone on timestamp tie
        take = false;
      } else {
        take = normalizedSr.revision > existing.revision;
      }
    }

    if (take) {
      merged.set(normalizedSr.itemId, normalizedSr);
    }
  }

  return Array.from(merged.values());
}

export async function shredDeletedEnvelopeSession(itemId: string): Promise<EncryptedEnvelope> {
  return encryptEnvelopeSession({ deleted: true, shreddedAt: Date.now() }, itemId);
}

async function authenticateServerSession(meta: VaultMeta): Promise<string> {
  const baseUrl = meta.serverUrl.replace(/\/+$/, '');
  const email = meta.email.toLowerCase().trim();
  const authVerifier = await computeAuthVerifierSession(email);

  try {
    const ch = await hardenedPostJson<{ challenge: string }>(`${baseUrl}/api/auth/challenge`, { email });
    const signature = await signAuthChallengeSession(email, ch.challenge);
    const ver = await hardenedPostJson<{ token: string }>(`${baseUrl}/api/auth/verify`, { email, signature });
    return ver.token;
  } catch {
    const reg = await hardenedPostJson<{ token: string }>(`${baseUrl}/api/auth/register`, {
      email,
      saltB64: meta.saltB64,
      kdfParams: { m: 65536, t: 3, p: 4 },
      authVerifier,
    });
    return reg.token;
  }
}

export async function syncWithZeroKnowledgeServer(
  meta: VaultMeta,
  localRecords: StoredEncryptedRecord[]
): Promise<{ records: StoredEncryptedRecord[]; message: string }> {
  const baseUrl = meta.serverUrl.replace(/\/+$/, '');
  const token = await authenticateServerSession(meta);

  if (localRecords.length > 0) {
    const pushRes = await hardenedPostJson<{
      accepted: Array<{ itemId: string; revision: number; updatedAt: number }>;
    }>(
      `${baseUrl}/api/sync/push`,
      {
        items: localRecords.map((r) => ({
          itemId: r.itemId,
          envelope: r.envelope,
          baseRevision: r.revision,
          deleted: r.deleted,
        })),
      },
      token
    );

    const revMap = new Map(pushRes.accepted.map((a) => [a.itemId, a]));
    for (const r of localRecords) {
      const acc = revMap.get(r.itemId);
      if (acc) {
        r.revision = acc.revision;
        r.updatedAt = acc.updatedAt;
      }
    }
  }

  const pullRes = await hardenedPostJson<{ items: StoredEncryptedRecord[] }>(
    `${baseUrl}/api/sync/pull`,
    { since: 0 },
    token
  );

  const finalRecords = await mergeAuthenticatedCloudRecords(localRecords, pullRes.items);
  saveEncryptedRecords(finalRecords);
  return { records: finalRecords, message: `已安全同步 ${finalRecords.length} 条三层密文记录` };
}

export async function restoreFromCloudflareServer(
  emailInput: string,
  serverUrlInput: string,
  masterPassword: string,
  secretKey: string,
  saveSecretKeyDpapi: boolean
): Promise<{ meta: VaultMeta; records: StoredEncryptedRecord[] }> {
  const baseUrl = serverUrlInput.replace(/\/+$/, '');
  const email = emailInput.toLowerCase().trim();

  const ch = await hardenedPostJson<{
    challenge: string;
    saltB64: string;
    kdfParams?: { m: number; t: number; p: number };
  }>(`${baseUrl}/api/auth/challenge`, { email });

  await unlockCryptoSession({
    masterPassword,
    secretKey,
    saltB64: ch.saltB64,
    saveSecretKeyDpapi,
    kdfParams: ch.kdfParams,
  });

  try {
    const signature = await signAuthChallengeSession(email, ch.challenge);
    const ver = await hardenedPostJson<{ token: string }>(`${baseUrl}/api/auth/verify`, { email, signature });
    const pullRes = await hardenedPostJson<{ items: StoredEncryptedRecord[] }>(
      `${baseUrl}/api/sync/pull`,
      { since: 0 },
      ver.token
    );

    const verifiedRecords = await mergeAuthenticatedCloudRecords([], pullRes.items);

    const newMeta: VaultMeta = {
      email,
      saltB64: ch.saltB64,
      serverUrl: baseUrl,
      autoSync: true,
      canaryEnvelope: await createCanaryEnvelopeSession(),
    };
    saveVaultMeta(newMeta);
    saveEncryptedRecords(verifiedRecords);
    return { meta: newMeta, records: verifiedRecords };
  } catch (err) {
    await lockCryptoSession();
    throw err;
  }
}

export async function purgeCloudTombstones(
  meta: VaultMeta,
  localRecords: StoredEncryptedRecord[]
): Promise<{ records: StoredEncryptedRecord[]; purged: number }> {
  const baseUrl = meta.serverUrl.replace(/\/+$/, '');
  const token = await authenticateServerSession(meta);
  const purgeRes = await hardenedPostJson<{ purged: number }>(`${baseUrl}/api/sync/purge`, {}, token);
  const cleaned = localRecords.filter((r) => !r.deleted);
  saveEncryptedRecords(cleaned);
  return { records: cleaned, purged: purgeRes.purged };
}

/**
 * Changes Master Password with full vault re-encryption inside Rust + atomic Cloudflare D1 update.
 */
export async function changeMasterPasswordAndSync(
  meta: VaultMeta,
  localRecords: StoredEncryptedRecord[],
  newMasterPassword: string,
  secretKey?: string
): Promise<{ meta: VaultMeta; records: StoredEncryptedRecord[]; cloudSynced: boolean }> {
  // Authenticate with OLD key first and sign a fresh rekey challenge before replacing the key ring
  const baseUrl = meta.serverUrl.replace(/\/+$/, '');
  const email = meta.email.toLowerCase().trim();
  let oldToken: string | null = null;
  let currentSignature: string | null = null;
  try {
    oldToken = await authenticateServerSession(meta);
    const ch = await hardenedPostJson<{ challenge: string }>(`${baseUrl}/api/auth/challenge`, { email }, oldToken);
    currentSignature = await signAuthChallengeSession(email, ch.challenge);
  } catch {
    oldToken = null;
    currentSignature = null;
  }

  const newSaltB64 = bytesToBase64(randomBytes(32));
  const res = await rekeyVaultSession({
    newMasterPassword,
    secretKey,
    newSaltB64,
    email: meta.email,
    items: localRecords.map((r) => ({
      itemId: r.itemId,
      envelope: r.envelope,
      deleted: r.deleted,
    })),
  });

  const now = Date.now();
  const nextRecords: StoredEncryptedRecord[] = res.items.map((i) => ({
    itemId: i.itemId,
    envelope: i.envelope,
    revision: 1,
    deleted: i.deleted,
    updatedAt: now,
  }));
  const nextMeta: VaultMeta = {
    ...meta,
    saltB64: newSaltB64,
    canaryEnvelope: res.newCanary,
  };

  let cloudSynced = false;
  if (oldToken && currentSignature) {
    await hardenedPostJson(
      `${baseUrl}/api/auth/rekey`,
      {
        currentSignature,
        newSaltB64,
        newAuthVerifier: res.newAuthVerifier,
        items: nextRecords.map((r) => ({
          itemId: r.itemId,
          envelope: r.envelope,
          deleted: r.deleted,
        })),
      },
      oldToken
    );
    cloudSynced = true;
  }

  saveVaultMeta(nextMeta);
  saveEncryptedRecords(nextRecords);
  return { meta: nextMeta, records: nextRecords, cloudSynced };
}

export function buildColdBackupBundle(meta: VaultMeta, records: StoredEncryptedRecord[]): ColdBackupBundle {
  return {
    format: 'aegis-cold-backup-v1',
    exportedAt: Date.now(),
    meta,
    records,
  };
}

export function generateSaltB64(): string {
  return bytesToBase64(randomBytes(32));
}
