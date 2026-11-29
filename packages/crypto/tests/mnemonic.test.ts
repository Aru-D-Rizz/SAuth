import { describe, expect, it } from 'vitest';
import {
  createMnemonic,
  isValidMnemonic,
  mnemonicToMasterSeed,
  normalizeMnemonic,
  pickConfirmationIndices,
  verifyMnemonicConfirmation,
} from '../src';

describe('mnemonic', () => {
  it('generates valid 12-word and 24-word BIP-39 mnemonics', () => {
    const m12 = createMnemonic(128);
    expect(m12.split(' ')).toHaveLength(12);
    expect(isValidMnemonic(m12)).toBe(true);

    const m24 = createMnemonic(256);
    expect(m24.split(' ')).toHaveLength(24);
    expect(isValidMnemonic(m24)).toBe(true);
  });

  it('normalizes whitespace and casing and rejects invalid mnemonics', () => {
    const m12 = createMnemonic(128);
    const messy = `  ${m12.toUpperCase().replace(/ /g, '   ')}  `;
    expect(normalizeMnemonic(messy)).toBe(m12);
    expect(isValidMnemonic(messy)).toBe(true);

    expect(isValidMnemonic('')).toBe(false);
    expect(isValidMnemonic('abandon abandon abandon')).toBe(false);
    expect(isValidMnemonic('abandon '.repeat(11) + 'abandon')).toBe(false);
  });

  it('derives deterministic 64-byte master seed matching BIP-39 test vector', async () => {
    const vectorMnemonic =
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    const seed1 = await mnemonicToMasterSeed(vectorMnemonic);
    const seed2 = await mnemonicToMasterSeed(vectorMnemonic);

    expect(seed1).toHaveLength(64);
    expect(seed1).toEqual(seed2);

    // Known BIP-39 seed prefix for "abandon...about" with empty passphrase
    const hex = Array.from(seed1)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    expect(hex.startsWith('5eb00bbddcf069084889a8ab91555681')).toBe(true);
  });

  it('picks unique sorted confirmation indices and verifies user answers', () => {
    const m12 = createMnemonic(128);
    const words = m12.split(' ');
    const indices = pickConfirmationIndices(12, 3);

    expect(indices).toHaveLength(3);
    expect(new Set(indices).size).toBe(3);
    expect(indices[0]!).toBeLessThan(indices[1]!);
    expect(indices[1]!).toBeLessThan(indices[2]!);

    const validAnswers: Record<number, string> = {};
    for (const idx of indices) {
      validAnswers[idx] = ` ${words[idx]!.toUpperCase()} `;
    }
    expect(verifyMnemonicConfirmation(m12, validAnswers)).toBe(true);

    const wrongAnswers = { ...validAnswers, [indices[0]!]: 'notaword' };
    expect(verifyMnemonicConfirmation(m12, wrongAnswers)).toBe(false);
  });
});
