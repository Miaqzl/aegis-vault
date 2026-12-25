import { gcmsiv } from '@noble/ciphers/aes';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { hkdf } from '@noble/hashes/hkdf';
import { sha512 } from '@noble/hashes/sha2';
import type { VaultKeyRing } from './kdf.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './utils.js';

export interface EncryptedEnvelope {
  /** Schema & cipher suite version (pure v2) */
  v: 2;
  /** Standard dual-AEAD cascade algorithm descriptor */
  alg: 'XCHACHA20P1305+AES256GCMSIV';
  /** Unique vault item ID (bound into per-item HKDF salt & both AAD layers) */
  itemId: string;
  /** 24-byte nonce for inner XChaCha20-Poly1305 */
  innerNonce: string;
  /** 12-byte nonce for outer AES-256-GCM-SIV (RFC 8452) */
  outerNonce: string;
  /** Final base64 ciphertext (>= 32 bytes: 16B inner Poly1305 tag + 16B outer GCM-SIV tag) */
  ciphertext: string;
}

function deriveItemKeys(
  vaultKey: Uint8Array,
  itemId: string,
): { innerKey: Uint8Array; outerKey: Uint8Array } {
  const itemSalt = utf8ToBytes(itemId);
  const innerKey = hkdf(sha512, vaultKey, itemSalt, utf8ToBytes('aegis-vault:v2:item-xchacha'), 32);
  const outerKey = hkdf(
    sha512,
    vaultKey,
    itemSalt,
    utf8ToBytes('aegis-vault:v2:item-aes-gcm-siv'),
    32,
  );
  return { innerKey, outerKey };
}

function buildAAD(itemId: string, layer: 'inner' | 'outer', extra: string): Uint8Array {
  return utf8ToBytes(`aegis-envelope:v2:${layer}:${itemId}:${extra}`);
}

/**
 * Encrypts a UTF-8 JSON payload using AegisVault v2 pure-standard dual-AEAD cascade:
 * Layer 1 (Inner): XChaCha20-Poly1305 (24-byte nonce)
 * Layer 2 (Outer): AES-256-GCM-SIV (RFC 8452, 12-byte nonce, nonce-misuse resistant)
 */
export function encryptEnvelope<T>(
  payload: T,
  itemId: string,
  keys: Pick<VaultKeyRing, 'vaultKey'>,
): EncryptedEnvelope {
  if (!itemId) throw new Error('itemId is required');
  const { innerKey, outerKey } = deriveItemKeys(keys.vaultKey, itemId);
  const plaintext = utf8ToBytes(JSON.stringify(payload));
  const innerNonce = randomBytes(24);
  const outerNonce = randomBytes(12);
  const innerNonceB64 = bytesToBase64(innerNonce);
  const outerNonceB64 = bytesToBase64(outerNonce);

  const innerAAD = buildAAD(itemId, 'inner', innerNonceB64);
  const layer1 = xchacha20poly1305(innerKey, innerNonce, innerAAD).encrypt(plaintext);

  const outerAAD = buildAAD(itemId, 'outer', `${innerNonceB64}.${outerNonceB64}`);
  const layer2 = gcmsiv(outerKey, outerNonce, outerAAD).encrypt(layer1);

  zeroize(innerKey, outerKey, plaintext, layer1);

  return {
    v: 2,
    alg: 'XCHACHA20P1305+AES256GCMSIV',
    itemId,
    innerNonce: innerNonceB64,
    outerNonce: outerNonceB64,
    ciphertext: bytesToBase64(layer2),
  };
}

/**
 * Decrypts and authenticates a v2 dual-AEAD envelope locally in memory.
 * Strictly validates canonical Base64, exact byte lengths, and expectedItemId binding,
 * returning a unified error to prevent layer-distinguishing oracles.
 */
export function decryptEnvelope<T>(
  envelope: EncryptedEnvelope,
  keys: Pick<VaultKeyRing, 'vaultKey'>,
  expectedItemId?: string,
): T {
  const UNIFIED_ERR = 'Decryption authentication failed';
  const boundItemId = expectedItemId ?? envelope.itemId;
  if (
    envelope.v !== 2 ||
    envelope.alg !== 'XCHACHA20P1305+AES256GCMSIV' ||
    !boundItemId ||
    envelope.itemId !== boundItemId
  ) {
    throw new Error(UNIFIED_ERR);
  }

  let innerNonce: Uint8Array;
  let outerNonce: Uint8Array;
  let layer2: Uint8Array;
  try {
    innerNonce = base64ToBytes(envelope.innerNonce);
    outerNonce = base64ToBytes(envelope.outerNonce);
    layer2 = base64ToBytes(envelope.ciphertext);
  } catch {
    throw new Error(UNIFIED_ERR);
  }

  if (
    innerNonce.length !== 24 ||
    outerNonce.length !== 12 ||
    layer2.length < 32 ||
    bytesToBase64(innerNonce) !== envelope.innerNonce ||
    bytesToBase64(outerNonce) !== envelope.outerNonce ||
    bytesToBase64(layer2) !== envelope.ciphertext
  ) {
    throw new Error(UNIFIED_ERR);
  }

  const { innerKey, outerKey } = deriveItemKeys(keys.vaultKey, boundItemId);
  let layer1: Uint8Array | null = null;
  let plaintext: Uint8Array | null = null;
  try {
    const outerAAD = buildAAD(
      boundItemId,
      'outer',
      `${envelope.innerNonce}.${envelope.outerNonce}`,
    );
    layer1 = gcmsiv(outerKey, outerNonce, outerAAD).decrypt(layer2);

    const innerAAD = buildAAD(boundItemId, 'inner', envelope.innerNonce);
    plaintext = xchacha20poly1305(innerKey, innerNonce, innerAAD).decrypt(layer1);

    const json = bytesToUtf8(plaintext);
    return JSON.parse(json) as T;
  } catch {
    throw new Error(UNIFIED_ERR);
  } finally {
    zeroize(innerKey, outerKey, layer1, plaintext);
  }
}
