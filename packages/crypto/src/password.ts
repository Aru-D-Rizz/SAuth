const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!@#$%^&*-_=+?';
const ALL_CHARS = UPPER + LOWER + DIGITS + SYMBOLS;

function randomIndex(max: number): number {
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x1_0000_0000 / max) * max;
  while (true) {
    crypto.getRandomValues(buf);
    const val = buf[0]!;
    if (val < limit) {
      return val % max;
    }
  }
}

/**
 * Generates a cryptographically random password using Web Crypto `getRandomValues`
 * with unbiased rejection sampling and guaranteed character-class diversity.
 */
export function generateStrongPassword(length = 20): string {
  if (!Number.isInteger(length) || length < 12 || length > 128) {
    throw new RangeError('Password length must be an integer between 12 and 128');
  }

  const chars: string[] = [
    UPPER[randomIndex(UPPER.length)]!,
    LOWER[randomIndex(LOWER.length)]!,
    DIGITS[randomIndex(DIGITS.length)]!,
    SYMBOLS[randomIndex(SYMBOLS.length)]!,
  ];

  while (chars.length < length) {
    chars.push(ALL_CHARS[randomIndex(ALL_CHARS.length)]!);
  }

  // Fisher-Yates shuffle using unbiased Web Crypto random indices
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }

  return chars.join('');
}
