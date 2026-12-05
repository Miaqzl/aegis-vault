import { blake3 } from '@noble/hashes/blake3';
import { concatBytes, utf8ToBytes, zeroize } from './utils.js';

/**
 * CustomMix v1:
 * Reversible, key-driven domain hardening layer placed BETWEEN
 * XChaCha20-Poly1305 (inner) and AES-256-GCM (outer).
 *
 * Construction:
 * 1. Derives a per-record dynamic 256-byte bijective S-Box via keyed BLAKE3 Fisher-Yates shuffle.
 * 2. Applies 4 rounds of a balanced byte-level Feistel diffusion network using BLAKE3 round PRF.
 * 3. Applies S-Box substitution + BLAKE3 XOF keystream whitening.
 *
 * Because it is strictly bijective and enclosed inside two standard AEAD layers,
 * it adds proprietary multi-layer defense without weakening standard cryptographic guarantees.
 */

function deriveDynamicSBox(key: Uint8Array, tweak: Uint8Array): { sbox: Uint8Array; invSbox: Uint8Array } {
  const sbox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) sbox[i] = i;

  // Generate 512 bytes of keyed pseudorandomness for unbiased Fisher-Yates swaps
  const prng = blake3(concatBytes(utf8ToBytes('aegis-custom-sbox-v1'), tweak), {
    key,
    dkLen: 512,
  });

  for (let i = 255; i > 0; i--) {
    const rand16 = (prng[i * 2] << 8) | prng[i * 2 + 1];
    const j = rand16 % (i + 1);
    const tmp = sbox[i];
    sbox[i] = sbox[j];
    sbox[j] = tmp;
  }

  const invSbox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    invSbox[sbox[i]] = i;
  }

  zeroize(prng);
  return { sbox, invSbox };
}

function feistelRoundMask(
  half: Uint8Array,
  outLen: number,
  round: number,
  key: Uint8Array,
  tweak: Uint8Array
): Uint8Array {
  const roundByte = new Uint8Array([round]);
  return blake3(concatBytes(utf8ToBytes('aegis-feistel-v1'), roundByte, tweak, half), {
    key,
    dkLen: outLen,
  });
}

export function customMixEncrypt(data: Uint8Array, key: Uint8Array, tweak: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new Error('CustomMix key must be 32 bytes');
  if (tweak.length < 16) throw new Error('CustomMix tweak must be at least 16 bytes');
  if (data.length === 0) return new Uint8Array(0);

  const { sbox } = deriveDynamicSBox(key, tweak);
  const buf = new Uint8Array(data);

  // Step 1: Byte-wise dynamic S-Box substitution
  for (let i = 0; i < buf.length; i++) {
    buf[i] = sbox[buf[i]];
  }

  // Step 2: 4-round balanced Feistel network (for length >= 2)
  if (buf.length >= 2) {
    const mid = Math.floor(buf.length / 2);
    const left = buf.subarray(0, mid);
    const right = buf.subarray(mid);

    for (let r = 0; r < 4; r++) {
      if (r % 2 === 0) {
        const mask = feistelRoundMask(right, left.length, r, key, tweak);
        for (let i = 0; i < left.length; i++) left[i] ^= mask[i];
        zeroize(mask);
      } else {
        const mask = feistelRoundMask(left, right.length, r, key, tweak);
        for (let i = 0; i < right.length; i++) right[i] ^= mask[i];
        zeroize(mask);
      }
    }
  }

  // Step 3: BLAKE3 XOF keystream whitening
  const whitening = blake3(concatBytes(utf8ToBytes('aegis-whiten-v1'), tweak), {
    key,
    dkLen: buf.length,
  });
  for (let i = 0; i < buf.length; i++) {
    buf[i] ^= whitening[i];
  }

  zeroize(sbox, whitening);
  return buf;
}

export function customMixDecrypt(data: Uint8Array, key: Uint8Array, tweak: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new Error('CustomMix key must be 32 bytes');
  if (tweak.length < 16) throw new Error('CustomMix tweak must be at least 16 bytes');
  if (data.length === 0) return new Uint8Array(0);

  const { sbox, invSbox } = deriveDynamicSBox(key, tweak);
  const buf = new Uint8Array(data);

  // Reverse Step 3: Remove BLAKE3 keystream whitening
  const whitening = blake3(concatBytes(utf8ToBytes('aegis-whiten-v1'), tweak), {
    key,
    dkLen: buf.length,
  });
  for (let i = 0; i < buf.length; i++) {
    buf[i] ^= whitening[i];
  }

  // Reverse Step 2: Reverse 4-round Feistel network
  if (buf.length >= 2) {
    const mid = Math.floor(buf.length / 2);
    const left = buf.subarray(0, mid);
    const right = buf.subarray(mid);

    for (let r = 3; r >= 0; r--) {
      if (r % 2 === 0) {
        const mask = feistelRoundMask(right, left.length, r, key, tweak);
        for (let i = 0; i < left.length; i++) left[i] ^= mask[i];
        zeroize(mask);
      } else {
        const mask = feistelRoundMask(left, right.length, r, key, tweak);
        for (let i = 0; i < right.length; i++) right[i] ^= mask[i];
        zeroize(mask);
      }
    }
  }

  // Reverse Step 1: Inverse dynamic S-Box substitution
  for (let i = 0; i < buf.length; i++) {
    buf[i] = invSbox[buf[i]];
  }

  zeroize(sbox, invSbox, whitening);
  return buf;
}
