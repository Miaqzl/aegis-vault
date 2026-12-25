import { hmac } from '@noble/hashes/hmac';
import { sha1 } from '@noble/hashes/legacy';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(input: string): Uint8Array {
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];

  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export interface TotpResult {
  code: string;
  remainingSeconds: number;
  period: number;
}

/**
 * Computes RFC 6238 TOTP (6-digit, 30s period) strictly locally.
 */
export function generateTotp(
  secretBase32: string,
  timestampMs = Date.now(),
  period = 30,
  digits = 6,
): TotpResult {
  const key = base32Decode(secretBase32);
  if (key.length === 0) {
    return { code: '------', remainingSeconds: period, period };
  }

  const counter = Math.floor(timestampMs / 1000 / period);
  const remainingSeconds = period - (Math.floor(timestampMs / 1000) % period);

  const counterBuf = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    counterBuf[i] = c & 0xff;
    c = Math.floor(c / 256);
  }

  const digest = hmac(sha1, key, counterBuf);
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  const otp = String(binary % 10 ** digits).padStart(digits, '0');
  return { code: otp, remainingSeconds, period };
}
