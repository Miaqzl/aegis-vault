import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './utils.js';

/**
 * GF(256) Shamir's Secret Sharing (AES irreducible polynomial 0x11B: x^8 + x^4 + x^3 + x + 1).
 * Information-theoretically secure: any single share reveals ZERO bits of information
 * about the Secret Key; any `threshold` shares reconstruct it 100% deterministically.
 */

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    // Multiply by generator 0x03 in GF(2^8) mod 0x11B
    const hi = x & 0x80;
    const x2 = ((x << 1) ^ (hi ? 0x1b : 0)) & 0xff;
    x = x2 ^ x;
  }
  for (let i = 255; i < 512; i++) {
    EXP[i] = EXP[i - 255];
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function gfDiv(a: number, b: number): number {
  if (b === 0) throw new Error('GF(256) division by zero');
  if (a === 0) return 0;
  return EXP[(LOG[a] + 255 - LOG[b]) % 255];
}

export interface ShamirShare {
  index: number;
  threshold: number;
  total: number;
  encoded: string;
}

/**
 * Splits a secret string (e.g. 256-bit Secret Key) into `total` shares requiring `threshold` to recover.
 * Default: 2-of-3.
 */
export function splitSecretShamir(secret: string, threshold = 2, total = 3): ShamirShare[] {
  if (threshold < 2 || total < threshold || total > 15) {
    throw new Error('Invalid Shamir threshold/total parameters');
  }
  const secretBytes = utf8ToBytes(secret);
  const len = secretBytes.length;

  // Random polynomial coefficients a_1 .. a_{threshold-1} for each byte
  const coeffs = randomBytes((threshold - 1) * len);
  const shares: ShamirShare[] = [];

  for (let x = 1; x <= total; x++) {
    const yBuf = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      let y = secretBytes[i];
      let xPow = x;
      for (let d = 1; d < threshold; d++) {
        const c = coeffs[(d - 1) * len + i];
        y ^= gfMul(c, xPow);
        xPow = gfMul(xPow, x);
      }
      yBuf[i] = y;
    }
    const payload = bytesToBase64(yBuf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    shares.push({
      index: x,
      threshold,
      total,
      encoded: `AEGIS-SHARD-${x}OF${total}-T${threshold}-${payload}`,
    });
    zeroize(yBuf);
  }

  zeroize(secretBytes, coeffs);
  return shares;
}

/**
 * Reconstructs the original secret from any `threshold` valid Shamir shares using Lagrange interpolation at x=0.
 */
export function combineShamirShares(encodedShares: string[]): string {
  const parsed = encodedShares
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      const m = /^AEGIS-SHARD-(\d+)OF(\d+)-T(\d+)-([A-Za-z0-9_-]+)$/.exec(s);
      if (!m) throw new Error(`无效的恢复碎片格式: ${s.slice(0, 24)}...`);
      const pad = m[4].length % 4 === 0 ? '' : '='.repeat(4 - (m[4].length % 4));
      const b64 = m[4].replace(/-/g, '+').replace(/_/g, '/') + pad;
      return {
        x: Number(m[1]),
        threshold: Number(m[3]),
        bytes: base64ToBytes(b64),
      };
    });

  if (parsed.length < 2) {
    throw new Error('至少需要提供 2 份不同的恢复碎片');
  }
  const threshold = parsed[0].threshold;
  if (parsed.length < threshold) {
    throw new Error(`需要至少 ${threshold} 份碎片才能还原根密钥`);
  }

  // Deduplicate by x
  const unique = new Map<number, Uint8Array>();
  for (const p of parsed) {
    unique.set(p.x, p.bytes);
  }
  const pts = Array.from(unique.entries()).slice(0, threshold);
  if (pts.length < threshold) {
    throw new Error('检测到重复碎片，请提供不同的恢复碎片');
  }

  const len = pts[0][1].length;
  for (const [, b] of pts) {
    if (b.length !== len) throw new Error('碎片长度不一致，无法还原');
  }

  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    let val = 0;
    for (let j = 0; j < pts.length; j++) {
      const [xj, yjBytes] = pts[j];
      let num = 1;
      let den = 1;
      for (let k = 0; k < pts.length; k++) {
        if (j === k) continue;
        const [xk] = pts[k];
        num = gfMul(num, xk); // Lagrange basis at x=0: product of (0 ^ x_k) = x_k
        den = gfMul(den, xj ^ xk);
      }
      const basis = gfDiv(num, den);
      val ^= gfMul(yjBytes[i], basis);
    }
    out[i] = val;
  }

  const secret = bytesToUtf8(out);
  zeroize(out);
  return secret;
}
