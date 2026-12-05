import { randomBytes } from './utils.js';

export interface PasswordGenOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous?: boolean;
}

export function generatePassword(opts: PasswordGenOptions): string {
  const upper = opts.excludeAmbiguous ? 'ABCDEFGHJKLMNPQRSTUVWXYZ' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const lower = opts.excludeAmbiguous ? 'abcdefghijkmnopqrstuvwxyz' : 'abcdefghijklmnopqrstuvwxyz';
  const nums = opts.excludeAmbiguous ? '23456789' : '0123456789';
  const syms = '!@#$%^&*()-_=+[]{}';

  const pools: string[] = [];
  if (opts.uppercase) pools.push(upper);
  if (opts.lowercase) pools.push(lower);
  if (opts.numbers) pools.push(nums);
  if (opts.symbols) pools.push(syms);
  if (pools.length === 0) pools.push(lower, nums);

  const all = pools.join('');
  const length = Math.max(8, Math.min(64, opts.length));
  const chars: string[] = [];

  // Ensure at least one character from each enabled pool
  const seed = randomBytes(length * 2 + pools.length * 2);
  let cursor = 0;
  for (const pool of pools) {
    const idx = ((seed[cursor++] << 8) | seed[cursor++]) % pool.length;
    chars.push(pool[idx]);
  }
  while (chars.length < length) {
    const idx = ((seed[cursor++] << 8) | seed[cursor++]) % all.length;
    chars.push(all[idx]);
  }

  // Unbiased Fisher-Yates shuffle
  const shuffleSeed = randomBytes(chars.length * 2);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = ((shuffleSeed[i * 2] << 8) | shuffleSeed[i * 2 + 1]) % (i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

export interface PasswordStrength {
  score: 0 | 1 | 2 | 3 | 4;
  label: '极弱' | '较弱' | '一般' | '强' | '极强';
  entropyBits: number;
}

export function evaluatePasswordStrength(password: string): PasswordStrength {
  if (!password) return { score: 0, label: '极弱', entropyBits: 0 };

  let charset = 0;
  if (/[a-z]/.test(password)) charset += 26;
  if (/[A-Z]/.test(password)) charset += 26;
  if (/[0-9]/.test(password)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(password)) charset += 32;

  const entropyBits = Math.round(password.length * Math.log2(Math.max(1, charset)));
  if (entropyBits < 36 || password.length < 8) return { score: 0, label: '极弱', entropyBits };
  if (entropyBits < 52) return { score: 1, label: '较弱', entropyBits };
  if (entropyBits < 72) return { score: 2, label: '一般', entropyBits };
  if (entropyBits < 96) return { score: 3, label: '强', entropyBits };
  return { score: 4, label: '极强', entropyBits };
}
