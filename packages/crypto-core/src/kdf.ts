import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { ed25519 } from '@noble/curves/ed25519';
import { argon2id } from '@noble/hashes/argon2';
import { blake3 } from '@noble/hashes/blake3';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha256, sha512 } from '@noble/hashes/sha2';
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './utils.js';

export interface KdfParams {
  /** Memory cost in KiB (default 65536 = 64 MiB) */
  m: number;
  /** Time cost / iterations (default 3) */
  t: number;
  /** Parallelism (default 4) */
  p: number;
}

export const DEFAULT_KDF_PARAMS: KdfParams = {
  m: 65536,
  t: 3,
  p: 4,
};

export interface WrappedVaultKey {
  v: 2;
  alg: 'XCHACHA20P1305';
  nonce: string;
  ciphertext: string;
}

export interface MasterDerivedKeys {
  /** 32-byte Ed25519 private signing seed (never leaves client) */
  authEd25519Seed: Uint8Array;
  /** 32-byte Ed25519 public key (safe to store on server; NOT password-equivalent) */
  authPubKey: Uint8Array;
  /** 32-byte symmetric HMAC key for device-to-device anti-MITM approval binding */
  approvalMacKey: Uint8Array;
  /** 32-byte Key Encryption Key used exclusively to wrap/unwrap the random 32B VaultKey */
  kek: Uint8Array;
  wipe: () => void;
}

export interface VaultKeyRing {
  authEd25519Seed: Uint8Array;
  approvalMacKey: Uint8Array;
  /** Random 256-bit Data Encryption Key (DEK) decoupled from master password */
  vaultKey: Uint8Array;
  wipe: () => void;
}

export function generateSecretKey(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const raw = randomBytes(30);
  let chars = '';
  for (let i = 0; i < raw.length; i++) {
    chars += alphabet[raw[i] % alphabet.length];
  }
  const groups = chars.match(/.{1,6}/g) ?? [];
  zeroize(raw);
  return `A3-${groups.join('-')}`;
}

export function normalizeSecretKey(secretKey: string): string {
  return secretKey
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
}

/**
 * AegisVault v2 KDF (2SKD + Argon2id + HKDF-SHA-512):
 * Derives Ed25519 asymmetric auth keypair, approval MAC key, and KEK.
 */
export function deriveMasterKeys(
  masterPassword: string,
  secretKey: string,
  salt: Uint8Array,
  params: KdfParams = DEFAULT_KDF_PARAMS,
): MasterDerivedKeys {
  if (!masterPassword) throw new Error('Master password is required');
  if (!secretKey) throw new Error('Secret key is required');
  if (salt.length < 16) throw new Error('Salt must be at least 16 bytes');

  const pwBytes = utf8ToBytes(masterPassword);
  const skBytes = utf8ToBytes(normalizeSecretKey(secretKey));
  const combinedInput = concatBytes(pwBytes, utf8ToBytes('|aegis-v2|'), skBytes);
  const kdfSalt = blake3(concatBytes(salt, utf8ToBytes('aegis-argon2-salt-v2')), { dkLen: 32 });

  const masterSeed = argon2id(combinedInput, kdfSalt, {
    m: params.m,
    t: params.t,
    p: params.p,
    dkLen: 64,
  });

  const authEd25519Seed = hkdf(
    sha512,
    masterSeed,
    salt,
    utf8ToBytes('aegis-vault:v2:auth-ed25519'),
    32,
  );
  const authPubKey = ed25519.getPublicKey(authEd25519Seed);
  const approvalMacKey = hkdf(
    sha512,
    masterSeed,
    salt,
    utf8ToBytes('aegis-vault:v2:approval-mac'),
    32,
  );
  const kek = hkdf(sha512, masterSeed, salt, utf8ToBytes('aegis-vault:v2:vault-kek'), 32);

  zeroize(pwBytes, skBytes, combinedInput, kdfSalt, masterSeed);

  return {
    authEd25519Seed,
    authPubKey,
    approvalMacKey,
    kek,
    wipe() {
      zeroize(authEd25519Seed, approvalMacKey, kek);
    },
  };
}

export function generateVaultKey(): Uint8Array {
  return randomBytes(32);
}

export function wrapVaultKey(
  vaultKey: Uint8Array,
  kek: Uint8Array,
  email: string,
): WrappedVaultKey {
  if (vaultKey.length !== 32 || kek.length !== 32) {
    throw new Error('Invalid key length for wrapVaultKey');
  }
  const nonce = randomBytes(24);
  const aad = utf8ToBytes(`aegis-vault:v2:wrap-vk|${email.trim().toLowerCase()}`);
  const ct = xchacha20poly1305(kek, nonce, aad).encrypt(vaultKey);
  return {
    v: 2,
    alg: 'XCHACHA20P1305',
    nonce: bytesToBase64(nonce),
    ciphertext: bytesToBase64(ct),
  };
}

export function unwrapVaultKey(
  wrapped: WrappedVaultKey,
  kek: Uint8Array,
  email: string,
): Uint8Array {
  if (wrapped.v !== 2 || wrapped.alg !== 'XCHACHA20P1305') {
    throw new Error('Unsupported wrapped vault key format');
  }
  const nonce = base64ToBytes(wrapped.nonce);
  const ct = base64ToBytes(wrapped.ciphertext);
  if (
    nonce.length !== 24 ||
    ct.length !== 48 ||
    bytesToBase64(nonce) !== wrapped.nonce ||
    bytesToBase64(ct) !== wrapped.ciphertext
  ) {
    throw new Error('Invalid wrapped vault key encoding');
  }
  const aad = utf8ToBytes(`aegis-vault:v2:wrap-vk|${email.trim().toLowerCase()}`);
  const vk = xchacha20poly1305(kek, nonce, aad).decrypt(ct);
  if (vk.length !== 32) {
    zeroize(vk);
    throw new Error('Unwrapped vault key length invalid');
  }
  return vk;
}

export function createVaultKeyRing(master: MasterDerivedKeys, vaultKey: Uint8Array): VaultKeyRing {
  const authEd25519Seed = new Uint8Array(master.authEd25519Seed);
  const approvalMacKey = new Uint8Array(master.approvalMacKey);
  const vk = new Uint8Array(vaultKey);
  return {
    authEd25519Seed,
    approvalMacKey,
    vaultKey: vk,
    wipe() {
      zeroize(authEd25519Seed, approvalMacKey, vk);
    },
  };
}

/**
 * Returns the Base64-encoded 32-byte raw Ed25519 public key for server registration.
 */
export function getAuthPublicKeyB64(authEd25519Seed: Uint8Array): string {
  return bytesToBase64(ed25519.getPublicKey(authEd25519Seed));
}

/**
 * Signs a zero-knowledge login challenge with the client's Ed25519 private key.
 * Message: utf8("aegis-auth-v2|" + email.trim().toLowerCase() + "|" + challenge)
 */
export function signAuthChallenge(
  authEd25519Seed: Uint8Array,
  email: string,
  challenge: string,
): string {
  const msg = utf8ToBytes(`aegis-auth-v2|${email.trim().toLowerCase()}|${challenge}`);
  const sig = ed25519.sign(msg, authEd25519Seed);
  return bytesToBase64(sig);
}

/**
 * Verifies an Ed25519 login challenge signature against a Base64 raw public key.
 */
export function verifyAuthChallenge(
  authPubKeyB64: string,
  email: string,
  challenge: string,
  sigB64: string,
): boolean {
  try {
    const pub = base64ToBytes(authPubKeyB64.trim());
    const sig = base64ToBytes(sigB64.trim());
    if (pub.length !== 32 || sig.length !== 64) return false;
    const msg = utf8ToBytes(`aegis-auth-v2|${email.trim().toLowerCase()}|${challenge}`);
    return ed25519.verify(sig, msg, pub);
  } catch {
    return false;
  }
}

export function signApprovalDecisionV2(
  approvalMacKey: Uint8Array,
  requestId: string,
  challengeNonce: string,
  decision: string,
  actionDigest: string,
  payloadDigest: string,
): string {
  const msg = utf8ToBytes(
    `aegis-approval-v2|${requestId}|${challengeNonce}|${decision}|${actionDigest}|${payloadDigest}`,
  );
  return bytesToBase64(hmac(sha256, approvalMacKey, msg));
}
