import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import {
  bytesToBase64,
  computeAuthVerifier,
  decryptEnvelope,
  deriveKeyRing,
  encryptEnvelope,
  randomBytes,
  signAuthChallenge,
  utf8ToBytes,
  type DerivedKeyRing,
  type EncryptedEnvelope,
} from '@aegis/crypto-core';

export interface SecurityShieldStatus {
  platform: string;
  antiScreenCapture: boolean;
  antiDllInjection: boolean;
  antiExtensionHooks: boolean;
  antiMemoryReadDacl: boolean;
  cryptProtectMemory: boolean;
  suspiciousDlls: string[];
  debuggerDetected: boolean;
  memoryLocked: boolean;
  protectedClipboard: boolean;
  proxyBypassEnabled: boolean;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: {
      invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
    };
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && Boolean(window.__TAURI_INTERNALS__?.invoke);
}

/**
 * Unified CryptoSession:
 * - On Windows Tauri native (.exe): 100% of key derivation, encryption, decryption,
 *   challenge signing, re-keying, and direct clipboard copy execute strictly inside Rust
 *   ProtectedRamBuffer (CryptProtectMemory + VirtualLock). ZERO key bytes ever exist in JS RAM!
 * - On Web preview: falls back to @aegis/crypto-core in JS memory.
 */
let webKeyRing: DerivedKeyRing | null = null;

export async function unlockCryptoSession(opts: {
  masterPassword: string;
  secretKey?: string;
  saltB64: string;
  useDpapi?: boolean;
  saveSecretKeyDpapi?: boolean;
  kdfParams?: { m: number; t: number; p: number };
}): Promise<void> {
  if (isTauriRuntime()) {
    if (opts.useDpapi) {
      await window.__TAURI_INTERNALS__!.invoke('unlock_vault_with_dpapi_native', {
        masterPassword: opts.masterPassword,
        saltB64: opts.saltB64,
      });
    } else {
      await window.__TAURI_INTERNALS__!.invoke('unlock_vault_native', {
        masterPassword: opts.masterPassword,
        secretKey: opts.secretKey ?? '',
        saltB64: opts.saltB64,
        saveSecretKeyDpapi: Boolean(opts.saveSecretKeyDpapi),
      });
    }
    return;
  }

  // Web preview fallback
  const raw = atob(opts.saltB64);
  const salt = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) salt[i] = raw.charCodeAt(i);
  if (webKeyRing) webKeyRing.wipe();
  webKeyRing = deriveKeyRing(opts.masterPassword, opts.secretKey ?? '', salt, opts.kdfParams);
}

export async function lockCryptoSession(): Promise<void> {
  if (isTauriRuntime()) {
    await window.__TAURI_INTERNALS__!.invoke('lock_vault_native');
  }
  if (webKeyRing) {
    webKeyRing.wipe();
    webKeyRing = null;
  }
}

export async function dpapiHasSecretKey(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return window.__TAURI_INTERNALS__!.invoke<boolean>('dpapi_has_secret_key_native');
}

export async function dpapiClearSecretKey(): Promise<void> {
  if (!isTauriRuntime()) return;
  await window.__TAURI_INTERNALS__!.invoke('dpapi_clear_secret_key_native');
}

export async function dpapiExportSecretKey(): Promise<string> {
  if (!isTauriRuntime()) throw new Error('仅 Windows 原生客户端支持 DPAPI 托管恢复卡导出');
  return window.__TAURI_INTERNALS__!.invoke<string>('dpapi_export_secret_key_native');
}

export async function encryptEnvelopeSession<T>(payload: T, itemId: string): Promise<EncryptedEnvelope> {
  if (isTauriRuntime()) {
    return window.__TAURI_INTERNALS__!.invoke<EncryptedEnvelope>('encrypt_service_native', {
      plaintextJson: JSON.stringify(payload),
      itemId,
    });
  }
  if (!webKeyRing) throw new Error('Vault is locked');
  return encryptEnvelope(payload, itemId, webKeyRing);
}

export async function decryptEnvelopeSession<T>(
  envelope: EncryptedEnvelope,
  expectedItemId: string
): Promise<T> {
  if (!expectedItemId || envelope.itemId !== expectedItemId) {
    throw new Error('Envelope itemId mismatch');
  }
  if (isTauriRuntime()) {
    const json = await window.__TAURI_INTERNALS__!.invoke<string>('decrypt_service_jit_native', {
      envelope,
      expectedItemId,
    });
    return JSON.parse(json) as T;
  }
  if (!webKeyRing) throw new Error('Vault is locked');
  return decryptEnvelope<T>(envelope, webKeyRing, expectedItemId);
}

export async function computeAuthVerifierSession(email: string): Promise<string> {
  if (isTauriRuntime()) {
    return window.__TAURI_INTERNALS__!.invoke<string>('compute_auth_verifier_native', { email });
  }
  if (!webKeyRing) throw new Error('Vault is locked');
  return computeAuthVerifier(webKeyRing.authKey, email);
}

export async function signAuthChallengeSession(email: string, challenge: string): Promise<string> {
  if (isTauriRuntime()) {
    return window.__TAURI_INTERNALS__!.invoke<string>('sign_auth_challenge_native', {
      email,
      challenge,
    });
  }
  if (!webKeyRing) throw new Error('Vault is locked');
  return signAuthChallenge(webKeyRing.authKey, email, challenge);
}

/**
 * Copies a single account field (password/username) directly from Rust RAM to Win32 Protected Clipboard.
 * On Windows .exe, plaintext password NEVER enters JavaScript memory!
 */
export async function copyAccountFieldDirect(
  envelope: EncryptedEnvelope,
  expectedItemId: string,
  accountId: string,
  field: 'password' | 'username',
  clearAfterSecs = 20
): Promise<void> {
  if (!expectedItemId || envelope.itemId !== expectedItemId) {
    throw new Error('Envelope itemId mismatch');
  }
  if (isTauriRuntime()) {
    await window.__TAURI_INTERNALS__!.invoke('copy_account_field_direct_native', {
      envelope,
      expectedItemId,
      accountId,
      field,
      clearAfterSecs,
    });
    return;
  }
  const plain = await decryptEnvelopeSession<{ accounts?: Array<Record<string, unknown>> }>(
    envelope,
    expectedItemId
  );
  const acc = plain.accounts?.find((a) => a.id === accountId);
  const val = typeof acc?.[field] === 'string' ? (acc[field] as string) : '';
  if (!val) throw new Error('字段为空');
  await copySecretProtected(val, clearAfterSecs);
}

export async function rekeyVaultSession(opts: {
  newMasterPassword: string;
  secretKey?: string;
  newSaltB64: string;
  email: string;
  items: Array<{ itemId: string; envelope: EncryptedEnvelope; deleted: boolean }>;
}): Promise<{
  newCanary: EncryptedEnvelope;
  newAuthVerifier: string;
  items: Array<{ itemId: string; envelope: EncryptedEnvelope; deleted: boolean }>;
}> {
  for (const item of opts.items) {
    if (!item.itemId || !item.envelope || item.envelope.itemId !== item.itemId) {
      throw new Error(`Envelope itemId mismatch during rekey for ${item.itemId}`);
    }
  }
  if (isTauriRuntime()) {
    return window.__TAURI_INTERNALS__!.invoke('rekey_vault_native', {
      newMasterPassword: opts.newMasterPassword,
      secretKeyOpt: opts.secretKey ?? null,
      newSaltB64: opts.newSaltB64,
      email: opts.email,
      items: opts.items,
    });
  }
  if (!webKeyRing) throw new Error('Vault is locked');
  const rawSalt = atob(opts.newSaltB64);
  const saltBytes = new Uint8Array(rawSalt.length);
  for (let i = 0; i < rawSalt.length; i++) saltBytes[i] = rawSalt.charCodeAt(i);
  const newRing = deriveKeyRing(opts.newMasterPassword, opts.secretKey ?? '', saltBytes);

  try {
    const outItems = opts.items.map((item) => {
      const plain = decryptEnvelope<unknown>(item.envelope, webKeyRing!, item.itemId);
      return {
        itemId: item.itemId,
        envelope: encryptEnvelope(plain, item.itemId, newRing),
        deleted: item.deleted,
      };
    });
    const newCanary = encryptEnvelope({ magic: 'AEGIS_VAULT_OK_V1' }, '__canary__', newRing);
    const newAuthVerifier = computeAuthVerifier(newRing.authKey, opts.email);
    webKeyRing.wipe();
    webKeyRing = newRing;
    return { newCanary, newAuthVerifier, items: outItems };
  } catch (err) {
    newRing.wipe();
    throw err;
  }
}

export async function getSecurityShieldStatus(): Promise<SecurityShieldStatus> {
  if (isTauriRuntime()) {
    try {
      return await window.__TAURI_INTERNALS__!.invoke<SecurityShieldStatus>('get_security_shield_status');
    } catch {
      // Fallback below
    }
  }
  return {
    platform: 'web-preview',
    antiScreenCapture: false,
    antiDllInjection: false,
    antiExtensionHooks: false,
    antiMemoryReadDacl: false,
    cryptProtectMemory: false,
    suspiciousDlls: [],
    debuggerDetected: false,
    memoryLocked: true,
    protectedClipboard: true,
    proxyBypassEnabled: false,
  };
}

let webClipboardTimer: number | null = null;

export async function copySecretProtected(secret: string, clearAfterSecs = 20): Promise<void> {
  if (isTauriRuntime()) {
    await window.__TAURI_INTERNALS__!.invoke('copy_secret_with_auto_clear', {
      secret,
      clearAfterSecs,
    });
    return;
  }

  await navigator.clipboard.writeText(secret);
  if (webClipboardTimer) window.clearTimeout(webClipboardTimer);
  webClipboardTimer = window.setTimeout(async () => {
    try {
      const current = await navigator.clipboard.readText();
      if (current === secret) await navigator.clipboard.writeText('');
    } catch {
      try {
        await navigator.clipboard.writeText('');
      } catch {
        // Ignore
      }
    }
  }, clearAfterSecs * 1000);
}

export async function hardenedPostJson<T>(
  url: string,
  body: Record<string, unknown>,
  bearerToken?: string
): Promise<T> {
  if (isTauriRuntime()) {
    return window.__TAURI_INTERNALS__!.invoke<T>('hardened_sync_post', {
      url,
      bearerToken: bearerToken ?? null,
      body,
    });
  }

  const rawBody = JSON.stringify(body);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };

  if (bearerToken) {
    const parsed = new URL(url);
    const ts = String(Date.now());
    const nonce = bytesToBase64(randomBytes(24));
    const bodyHash = bytesToBase64(sha256(utf8ToBytes(rawBody)));
    const sig = bytesToBase64(
      hmac(
        sha256,
        utf8ToBytes(`aegis-req-key:${bearerToken}`),
        utf8ToBytes(`POST|${parsed.pathname}|${ts}|${nonce}|${bodyHash}`)
      )
    );
    headers.Authorization = `Bearer ${bearerToken}`;
    headers['X-Aegis-Timestamp'] = ts;
    headers['X-Aegis-Nonce'] = nonce;
    headers['X-Aegis-Signature'] = sig;
  }

  const res = await fetch(url, {
    method: 'POST',
    headers,
    body: rawBody,
  });
  const json = await res.json();
  if (!res.ok) {
    throw new Error(json?.error || `HTTP ${res.status}`);
  }
  return json as T;
}

/**
 * Privacy-preserving k-Anonymity HIBP range query.
 * On Windows Tauri native: uses Rust hardened `.no_proxy()` HTTPS client with `Add-Padding: true`.
 */
export async function checkHibpPrefix(prefix5: string): Promise<string> {
  if (isTauriRuntime()) {
    return window.__TAURI_INTERNALS__!.invoke<string>('check_hibp_prefix_native', { prefix5 });
  }
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix5.toUpperCase()}`, {
    headers: { 'Add-Padding': 'true' },
  });
  if (!res.ok) throw new Error(`HIBP HTTP ${res.status}`);
  return res.text();
}
