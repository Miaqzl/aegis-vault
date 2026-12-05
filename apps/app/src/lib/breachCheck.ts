import { sha1 } from '@noble/hashes/sha1';
import { bytesToHex, utf8ToBytes } from '@aegis/crypto-core';
import { checkHibpPrefix } from './nativeBridge';

export interface BreachHit {
  serviceId: string;
  serviceTitle: string;
  accountId: string;
  accountLabel: string;
  username: string;
  pwnCount: number;
}

/**
 * Checks a single password using k-Anonymity (HIBP Range API):
 * - Computes SHA-1 locally.
 * - Sends ONLY the first 5 hex characters (with Add-Padding: true).
 * - Compares the remaining 35 hex chars strictly locally.
 * Returns the number of times seen in known public breaches (0 = clean).
 */
export async function checkPasswordBreachCount(
  password: string,
  rangeCache: Map<string, string>
): Promise<number> {
  if (!password) return 0;
  const fullHash = bytesToHex(sha1(utf8ToBytes(password))).toUpperCase();
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);

  let rangeText = rangeCache.get(prefix);
  if (!rangeText) {
    rangeText = await checkHibpPrefix(prefix);
    rangeCache.set(prefix, rangeText);
  }

  for (const line of rangeText.split(/\r?\n/)) {
    const [hashSuffix, countStr] = line.split(':');
    if (hashSuffix?.trim().toUpperCase() === suffix) {
      return Number.parseInt(countStr?.trim() ?? '0', 10) || 0;
    }
  }
  return 0;
}
