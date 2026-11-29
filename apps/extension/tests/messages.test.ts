import { describe, expect, it } from 'vitest';
import { VaultRequestSchema } from '../lib/messages';

describe('VaultRequestSchema', () => {
  it('accepts valid vault requests and rejects weak passwords or unknown types', () => {
    expect(VaultRequestSchema.safeParse({ type: 'SAUTH_GET_STATUS' }).success).toBe(true);
    expect(
      VaultRequestSchema.safeParse({
        type: 'SAUTH_CREATE_WALLET',
        mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
        password: 'strong-password',
      }).success,
    ).toBe(true);

    expect(
      VaultRequestSchema.safeParse({
        type: 'SAUTH_CREATE_WALLET',
        mnemonic: 'abandon',
        password: 'short',
      }).success,
    ).toBe(false);

    expect(VaultRequestSchema.safeParse({ type: 'SAUTH_UNKNOWN' }).success).toBe(false);
  });
});
