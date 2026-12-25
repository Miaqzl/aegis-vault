import { describe, expect, it } from 'vitest';
import {
  base64ToBytes,
  bytesToBase64,
  combineShamirShares,
  createVaultKeyRing,
  decryptEnvelope,
  deriveMasterKeys,
  encryptEnvelope,
  generateSecretKey,
  generateVaultKey,
  getAuthPublicKeyB64,
  randomBytes,
  signAuthChallenge,
  splitSecretShamir,
  unwrapVaultKey,
  verifyAuthChallenge,
  wrapVaultKey,
} from '../src/index.js';

const FAST_KDF = { m: 8192, t: 1, p: 1 };

describe('@aegis/crypto-core v2 (Ed25519 + VaultKey DEK + XChaCha20-Poly1305 -> AES-256-GCM-SIV)', () => {
  it('derives deterministic v2 master keys and verifies Ed25519 challenge signatures', () => {
    const salt = new Uint8Array(32);
    for (let i = 0; i < 32; i++) salt[i] = i + 5;

    const mk = deriveMasterKeys('MyStrongPass123!', 'A3-ABCDEF-123456-GHIJKL-789012-MNOPQR', salt);
    const pubB64 = getAuthPublicKeyB64(mk.authEd25519Seed);
    expect(pubB64).toBe(bytesToBase64(mk.authPubKey));

    const sig = signAuthChallenge(
      mk.authEd25519Seed,
      'vector@aegis.dev',
      'FIXED_V2_CHALLENGE_2026',
    );
    expect(verifyAuthChallenge(pubB64, 'vector@aegis.dev', 'FIXED_V2_CHALLENGE_2026', sig)).toBe(
      true,
    );
    expect(verifyAuthChallenge(pubB64, 'other@aegis.dev', 'FIXED_V2_CHALLENGE_2026', sig)).toBe(
      false,
    );
    expect(verifyAuthChallenge(pubB64, 'vector@aegis.dev', 'WRONG_CHALLENGE', sig)).toBe(false);

    // Print deterministic v2 cross-platform vector for Rust & Kotlin parity tests
    console.log('V2_AUTH_SEED=', bytesToBase64(mk.authEd25519Seed));
    console.log('V2_AUTH_PUB=', pubB64);
    console.log('V2_APPROVAL_MAC=', bytesToBase64(mk.approvalMacKey));
    console.log('V2_KEK=', bytesToBase64(mk.kek));
    console.log('V2_AUTH_SIG=', sig);

    mk.wipe();
  }, 30_000);

  it('wraps/unwraps random VaultKey and encrypts/decrypts v2 dual-AEAD envelopes with anti-tamper & anti-transplant', () => {
    const salt = randomBytes(32);
    const sk = generateSecretKey();
    const mk = deriveMasterKeys('VaultPass#2026!', sk, salt, FAST_KDF);
    const vk = generateVaultKey();

    const wrapped = wrapVaultKey(vk, mk.kek, 'Alice@Aegis.dev');
    const unwrapped = unwrapVaultKey(wrapped, mk.kek, 'alice@aegis.dev');
    expect(bytesToBase64(unwrapped)).toBe(bytesToBase64(vk));

    // Wrong email AAD must fail
    expect(() => unwrapVaultKey(wrapped, mk.kek, 'eve@aegis.dev')).toThrow();

    const ring = createVaultKeyRing(mk, unwrapped);
    const payload = { title: 'GitHub', username: 'alice', password: 'SuperSecret!Password#99' };
    const env = encryptEnvelope(payload, 'item-github-1', ring);
    expect(env.v).toBe(2);
    expect(env.alg).toBe('XCHACHA20P1305+AES256GCMSIV');

    expect(decryptEnvelope<typeof payload>(env, ring, 'item-github-1')).toEqual(payload);

    // Cross-item transplant must fail
    expect(() => decryptEnvelope(env, ring, 'item-other-2')).toThrow(
      'Decryption authentication failed',
    );

    // Tampered ciphertext must fail with unified error
    const tampered = { ...env, ciphertext: `${env.ciphertext.slice(0, -4)}AAAA` };
    expect(() => decryptEnvelope(tampered, ring, 'item-github-1')).toThrow(
      'Decryption authentication failed',
    );

    ring.wipe();
    mk.wipe();
  }, 30_000);

  it('splits and reconstructs Secret Key via Shamir 2-of-3', () => {
    const sk = generateSecretKey();
    const shares = splitSecretShamir(sk, 2, 3);
    expect(shares).toHaveLength(3);
    expect(combineShamirShares([shares[0].encoded, shares[2].encoded])).toBe(sk);
  });

  it('encodes and decodes Base64 for empty, standard, large, and invalid inputs', () => {
    // Empty byte array
    const empty = new Uint8Array(0);
    expect(bytesToBase64(empty)).toBe('');
    expect(base64ToBytes('')).toEqual(empty);

    // Standard payloads (RFC 4648 vectors and full 0x00..0xff byte range)
    const hello = new TextEncoder().encode('Hello, Aegis!');
    expect(bytesToBase64(hello)).toBe('SGVsbG8sIEFlZ2lzIQ==');
    expect(base64ToBytes('SGVsbG8sIEFlZ2lzIQ==')).toEqual(hello);

    const allBytes = new Uint8Array(256);
    for (let i = 0; i < 256; i++) allBytes[i] = i;
    const allBytesB64 = bytesToBase64(allBytes);
    expect(base64ToBytes(allBytesB64)).toEqual(allBytes);

    // Payload larger than the 0x8000 (32768) byte chunk threshold
    const large = new Uint8Array(0x8000 * 2 + 123);
    for (let i = 0; i < large.length; i++) large[i] = (i * 31) & 0xff;
    const largeB64 = bytesToBase64(large);
    expect(base64ToBytes(largeB64)).toEqual(large);

    // Invalid Base64 strings must throw
    expect(() => base64ToBytes('not!valid@base64#')).toThrow();
    expect(() => base64ToBytes('a')).toThrow();
  });
});
