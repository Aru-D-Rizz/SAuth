import { generateMnemonic, mnemonicToSeed, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

export type MnemonicStrength = 128 | 256;

/**
 * Generates a cryptographically random BIP-39 English mnemonic.
 * Defaults to 128 bits of entropy (12 words).
 */
export function createMnemonic(strength: MnemonicStrength = 128): string {
  if (strength !== 128 && strength !== 256) {
    throw new RangeError('Mnemonic strength must be 128 (12 words) or 256 (24 words)');
  }
  return generateMnemonic(wordlist, strength);
}

/**
 * Normalizes whitespace and casing of a user-entered BIP-39 phrase.
 */
export function normalizeMnemonic(phrase: string): string {
  return phrase.trim().toLowerCase().replace(/\s+/g, ' ');
}

/**
 * Validates that a mnemonic phrase has a valid BIP-39 word count and checksum.
 */
export function isValidMnemonic(phrase: string): boolean {
  const normalized = normalizeMnemonic(phrase);
  if (!normalized) {
    return false;
  }
  return validateMnemonic(normalized, wordlist);
}

/**
 * Derives the 64-byte BIP-39 master seed from a valid recovery phrase.
 */
export async function mnemonicToMasterSeed(phrase: string, passphrase = ''): Promise<Uint8Array> {
  const normalized = normalizeMnemonic(phrase);
  if (!validateMnemonic(normalized, wordlist)) {
    throw new Error('Invalid BIP-39 recovery phrase');
  }
  const seed = await mnemonicToSeed(normalized, passphrase);
  return new Uint8Array(seed);
}

/**
 * Picks `count` unique, sorted 0-based word indices for recovery phrase confirmation.
 */
export function pickConfirmationIndices(wordCount: number, count = 3): number[] {
  if (!Number.isInteger(wordCount) || wordCount < count || count <= 0) {
    throw new RangeError('Invalid wordCount or confirmation count');
  }
  const selected = new Set<number>();
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x1_0000_0000 / wordCount) * wordCount;

  while (selected.size < count) {
    crypto.getRandomValues(buf);
    const val = buf[0]!;
    if (val >= limit) {
      continue;
    }
    selected.add(val % wordCount);
  }

  return Array.from(selected).sort((a, b) => a - b);
}

/**
 * Verifies user-provided words against the expected 0-based indices of a mnemonic.
 */
export function verifyMnemonicConfirmation(
  phrase: string,
  answers: Record<number, string>,
): boolean {
  const normalized = normalizeMnemonic(phrase);
  if (!validateMnemonic(normalized, wordlist)) {
    return false;
  }
  const words = normalized.split(' ');
  const indices = Object.keys(answers).map((k) => Number(k));
  if (indices.length === 0) {
    return false;
  }

  for (const idx of indices) {
    if (!Number.isInteger(idx) || idx < 0 || idx >= words.length) {
      return false;
    }
    const provided = (answers[idx] ?? '').trim().toLowerCase();
    if (provided !== words[idx]) {
      return false;
    }
  }
  return true;
}
