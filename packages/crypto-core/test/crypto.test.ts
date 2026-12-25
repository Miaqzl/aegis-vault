import { describe, expect, it } from 'vitest';
import {
  combineShamirShares,
  computeAuthVerifier,
  customMixDecrypt,
  customMixEncrypt,
  decryptEnvelope,
  deriveKeyRing,
  encryptEnvelope,
  evaluatePasswordStrength,
  generatePassword,
  generateSecretKey,
  generateTotp,
  randomBytes,
  signAuthChallenge,
  splitSecretShamir,
  utf8ToBytes,
  zeroize,
} from '../src/index.js';

const FAST_TEST_KDF = { m: 8192, t: 1, p: 1 };

describe('@aegis/crypto-core', () => {
  it('derives isolated keys with Argon2id + HKDF-SHA-512 and wipes cleanly', () => {
    const salt = randomBytes(32);
    const sk = generateSecretKey();
    const ring = deriveKeyRing('MySuperStrongMasterPass!2026', sk, salt, FAST_TEST_KDF);

    expect(ring.authKey.length).toBe(32);
    expect(ring.innerKey.length).toBe(32);
    expect(ring.customKey.length).toBe(32);
    expect(ring.outerKey.length).toBe(32);

    // Keys must be domain-isolated (all distinct)
    expect(Buffer.from(ring.authKey).equals(ring.innerKey)).toBe(false);
    expect(Buffer.from(ring.innerKey).equals(ring.customKey)).toBe(false);
    expect(Buffer.from(ring.customKey).equals(ring.outerKey)).toBe(false);

    // Verifier & challenge signing are deterministic
    const v1 = computeAuthVerifier(ring.authKey, 'User@Example.com');
    const v2 = computeAuthVerifier(ring.authKey, 'user@example.com');
    expect(v1).toBe(v2);

    const sig = signAuthChallenge(ring.authKey, 'user@example.com', 'nonce-123');
    expect(sig.length).toBeGreaterThan(20);

    ring.wipe();
    expect(ring.innerKey.every((b) => b === 0)).toBe(true);
    expect(ring.outerKey.every((b) => b === 0)).toBe(true);
  });

  it('CustomMix is 100% bijective for various lengths and exhibits strong diffusion', () => {
    const key = randomBytes(32);
    const tweak = randomBytes(24);

    for (const len of [0, 1, 2, 3, 15, 64, 513]) {
      const original = randomBytes(len);
      const mixed = customMixEncrypt(original, key, tweak);
      if (len >= 8) {
        expect(Buffer.from(mixed).equals(original)).toBe(false);
      }
      const restored = customMixDecrypt(mixed, key, tweak);
      expect(Buffer.from(restored).equals(original)).toBe(true);
    }
  });

  it('3-layer cascaded envelope encrypts/decrypts and rejects any tampering', () => {
    const salt = randomBytes(32);
    const sk = generateSecretKey();
    const ring = deriveKeyRing('MasterPass#999', sk, salt, FAST_TEST_KDF);

    const secretItem = {
      title: 'GitHub',
      username: 'alice@example.com',
      password: 'UltraSecretPassword!@#',
      notes: 'Recovery codes stored safely',
    };

    const env = encryptEnvelope(secretItem, 'item-001', ring);
    expect(env.ciphertext).not.toContain('UltraSecretPassword');
    expect(env.ciphertext).not.toContain('GitHub');

    const decrypted = decryptEnvelope<typeof secretItem>(env, ring);
    expect(decrypted).toEqual(secretItem);

    // Tampering with itemId (swap attack) must fail authentication
    expect(() => decryptEnvelope({ ...env, itemId: 'item-999' }, ring)).toThrow();

    // Tampering with ciphertext must fail authentication
    const tamperedBytes = Buffer.from(env.ciphertext, 'base64');
    tamperedBytes[0] ^= 0x01;
    expect(() =>
      decryptEnvelope({ ...env, ciphertext: tamperedBytes.toString('base64') }, ring)
    ).toThrow();

    // Wrong password must fail
    const wrongRing = deriveKeyRing('WrongPass#999', sk, salt, FAST_TEST_KDF);
    expect(() => decryptEnvelope(env, wrongRing)).toThrow();

    // Expected itemId binding must succeed on exact match and fail closed on mismatch or empty ID
    expect(decryptEnvelope<typeof secretItem>(env, ring, 'item-001')).toEqual(secretItem);
    expect(() => decryptEnvelope(env, ring, 'item-002')).toThrow();
    expect(() => decryptEnvelope(env, ring, '')).toThrow();

    ring.wipe();
    wrongRing.wipe();
  });

  it('generates valid TOTP codes, strong passwords, and zeroizes buffers', () => {
    // RFC 6238 test vector for SHA1 secret "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" at t=59s -> 287082
    const totp = generateTotp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59_000, 30, 6);
    expect(totp.code).toBe('287082');

    const pw = generatePassword({
      length: 20,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });
    expect(pw.length).toBe(20);
    expect(evaluatePasswordStrength(pw).score).toBe(4);

    const buf = utf8ToBytes('sensitive');
    zeroize(buf);
    expect(buf.every((b) => b === 0)).toBe(true);
  });

  it('Shamir 2-of-3 secret sharing reconstructs identically from any 2 shares', () => {
    const sk = generateSecretKey();
    const shares = splitSecretShamir(sk, 2, 3);
    expect(shares).toHaveLength(3);
    expect(shares[0].encoded).not.toContain(sk);

    // Every pair of 2 shares must reconstruct the exact original Secret Key
    expect(combineShamirShares([shares[0].encoded, shares[1].encoded])).toBe(sk);
    expect(combineShamirShares([shares[0].encoded, shares[2].encoded])).toBe(sk);
    expect(combineShamirShares([shares[1].encoded, shares[2].encoded])).toBe(sk);

    // Duplicate share or single share must throw
    expect(() => combineShamirShares([shares[0].encoded])).toThrow();
    expect(() => combineShamirShares([shares[0].encoded, shares[0].encoded])).toThrow();
  });
});
