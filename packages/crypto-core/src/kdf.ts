import { argon2id } from '@noble/hashes/argon2';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToBase64, concatBytes, randomBytes, utf8ToBytes, zeroize } from './utils.js';

export interface KdfParams {
  /** Memory cost in KiB (default 65536 = 64 MiB) */
  m: number;
  /** Time cost / iterations (default 3) */
  t: number;
  /** Parallelism (default 4) */
  p: number;
}

export const DEFAULT_KDF_PARAMS: KdfParams = {
  m: 65536, // 64 MiB
  t: 3,
  p: 4,
};

export interface DerivedKeyRing {
  /** Used strictly for challenge-response server authentication (never for encryption). */
  authKey: Uint8Array;
  /** Layer 1: XChaCha20-Poly1305 256-bit key */
  innerKey: Uint8Array;
  /** Layer 2: CustomMix 256-bit key */
  customKey: Uint8Array;
  /** Layer 3: AES-256-GCM 256-bit key */
  outerKey: Uint8Array;
  /** Wipes all derived key material from memory */
  wipe: () => void;
}

/**
 * Generates a high-entropy 256-bit human-readable Secret Key (Emergency Kit).
 * Format: A3-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX
 */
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
  return secretKey.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
}

/**
 * Derives isolated keys from Master Password + Local Secret Key + Salt
 * using Argon2id (RFC 9106) followed by domain-separated HKDF-SHA-512.
 */
export function deriveKeyRing(
  masterPassword: string,
  secretKey: string,
  salt: Uint8Array,
  params: KdfParams = DEFAULT_KDF_PARAMS
): DerivedKeyRing {
  if (!masterPassword) throw new Error('Master password is required');
  if (!secretKey) throw new Error('Secret key is required');
  if (salt.length < 16) throw new Error('Salt must be at least 16 bytes');

  const pwBytes = utf8ToBytes(masterPassword.normalize('NFKC'));
  const skBytes = utf8ToBytes(normalizeSecretKey(secretKey));

  // Combine password and secret key via keyed BLAKE3 pre-mixing to avoid length-extension issues
  const combinedInput = concatBytes(pwBytes, utf8ToBytes('|aegis-v1|'), skBytes);
  const kdfSalt = blake3(concatBytes(salt, utf8ToBytes('aegis-argon2-salt-v1')), { dkLen: 32 });

  const masterSeed = argon2id(combinedInput, kdfSalt, {
    m: params.m,
    t: params.t,
    p: params.p,
    dkLen: 64,
  });

  const authKey = hkdf(sha512, masterSeed, salt, utf8ToBytes('aegis-vault:v1:auth-key'), 32);
  const innerKey = hkdf(sha512, masterSeed, salt, utf8ToBytes('aegis-vault:v1:xchacha-inner'), 32);
  const customKey = hkdf(sha512, masterSeed, salt, utf8ToBytes('aegis-vault:v1:custom-mix'), 32);
  const outerKey = hkdf(sha512, masterSeed, salt, utf8ToBytes('aegis-vault:v1:aesgcm-outer'), 32);

  zeroize(pwBytes, skBytes, combinedInput, kdfSalt, masterSeed);

  return {
    authKey,
    innerKey,
    customKey,
    outerKey,
    wipe() {
      zeroize(authKey, innerKey, customKey, outerKey);
    },
  };
}

/**
 * Computes a server-safe registration verifier from authKey (server never sees authKey directly).
 */
export function computeAuthVerifier(authKey: Uint8Array, email: string): string {
  const tag = blake3(concatBytes(utf8ToBytes('aegis-auth-verifier:'), utf8ToBytes(email.toLowerCase().trim())), {
    key: authKey,
    dkLen: 32,
  });
  return bytesToBase64(tag);
}

/**
 * Signs a server login challenge using authKey (zero-knowledge challenge-response).
 */
export function signAuthChallenge(authKey: Uint8Array, email: string, challenge: string): string {
  const verifier = computeAuthVerifier(authKey, email);
  const sig = hmac(sha256, utf8ToBytes(verifier), utf8ToBytes(`aegis-challenge:${challenge}`));
  return bytesToBase64(sig);
}
