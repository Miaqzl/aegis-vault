import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { gcm } from '@noble/ciphers/aes';
import { customMixDecrypt, customMixEncrypt } from './custom-layer.js';
import type { DerivedKeyRing } from './kdf.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './utils.js';

export interface EncryptedEnvelope {
  /** Schema & cipher suite version */
  v: 1;
  /** Algorithm descriptor */
  alg: 'XCHACHA20P1305+CUSTOMMIX+AES256GCM';
  /** Unique vault item ID (bound into AAD to prevent swapping attacks) */
  itemId: string;
  /** 24-byte nonce for inner XChaCha20-Poly1305 */
  innerNonce: string;
  /** 24-byte random tweak for middle CustomMix layer */
  customTweak: string;
  /** 12-byte nonce for outer AES-256-GCM */
  outerNonce: string;
  /** Final base64 ciphertext */
  ciphertext: string;
}

function buildAAD(itemId: string, layer: 'inner' | 'outer', extra: string): Uint8Array {
  return utf8ToBytes(`aegis-envelope:v1:${layer}:${itemId}:${extra}`);
}

/**
 * Encrypts a UTF-8 JSON payload using 3-layer cascaded encryption:
 * Layer 1 (Inner): XChaCha20-Poly1305
 * Layer 2 (Middle): CustomMix (Dynamic S-Box + 4-round Feistel + BLAKE3 whitening)
 * Layer 3 (Outer): AES-256-GCM
 */
export function encryptEnvelope<T>(
  payload: T,
  itemId: string,
  keys: Pick<DerivedKeyRing, 'innerKey' | 'customKey' | 'outerKey'>
): EncryptedEnvelope {
  const plaintext = utf8ToBytes(JSON.stringify(payload));
  const innerNonce = randomBytes(24);
  const customTweak = randomBytes(24);
  const outerNonce = randomBytes(12);

  const innerAAD = buildAAD(itemId, 'inner', bytesToBase64(innerNonce));
  const layer1 = xchacha20poly1305(keys.innerKey, innerNonce, innerAAD).encrypt(plaintext);

  const layer2 = customMixEncrypt(layer1, keys.customKey, customTweak);

  const outerAAD = buildAAD(
    itemId,
    'outer',
    `${bytesToBase64(innerNonce)}.${bytesToBase64(customTweak)}.${bytesToBase64(outerNonce)}`
  );
  const layer3 = gcm(keys.outerKey, outerNonce, outerAAD).encrypt(layer2);

  zeroize(plaintext, layer1, layer2);

  return {
    v: 1,
    alg: 'XCHACHA20P1305+CUSTOMMIX+AES256GCM',
    itemId,
    innerNonce: bytesToBase64(innerNonce),
    customTweak: bytesToBase64(customTweak),
    outerNonce: bytesToBase64(outerNonce),
    ciphertext: bytesToBase64(layer3),
  };
}

/**
 * Decrypts and authenticates a 3-layer cascaded envelope locally in memory.
 * Throws if any bit of the ciphertext, nonces, or itemId AAD was tampered with.
 */
export function decryptEnvelope<T>(
  envelope: EncryptedEnvelope,
  keys: Pick<DerivedKeyRing, 'innerKey' | 'customKey' | 'outerKey'>,
  expectedItemId?: string
): T {
  if (envelope.v !== 1 || envelope.alg !== 'XCHACHA20P1305+CUSTOMMIX+AES256GCM') {
    throw new Error(`Unsupported envelope version or algorithm: ${envelope.v}/${envelope.alg}`);
  }
  if (expectedItemId !== undefined && (!expectedItemId || envelope.itemId !== expectedItemId)) {
    throw new Error('Envelope itemId mismatch');
  }
  const boundItemId = expectedItemId ?? envelope.itemId;

  const innerNonce = base64ToBytes(envelope.innerNonce);
  const customTweak = base64ToBytes(envelope.customTweak);
  const outerNonce = base64ToBytes(envelope.outerNonce);
  const layer3 = base64ToBytes(envelope.ciphertext);

  const outerAAD = buildAAD(
    boundItemId,
    'outer',
    `${envelope.innerNonce}.${envelope.customTweak}.${envelope.outerNonce}`
  );
  const layer2 = gcm(keys.outerKey, outerNonce, outerAAD).decrypt(layer3);

  const layer1 = customMixDecrypt(layer2, keys.customKey, customTweak);

  const innerAAD = buildAAD(boundItemId, 'inner', envelope.innerNonce);
  const plaintext = xchacha20poly1305(keys.innerKey, innerNonce, innerAAD).decrypt(layer1);

  const json = bytesToUtf8(plaintext);
  zeroize(layer2, layer1, plaintext);
  return JSON.parse(json) as T;
}
