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

    expect(
      VaultRequestSchema.safeParse({
        type: 'SAUTH_SET_CLAIM',
        profileId: 'personal',
        key: 'username',
        value: 'aldrid',
      }).success,
    ).toBe(true);

    expect(
      VaultRequestSchema.safeParse({
        type: 'SAUTH_SUBMIT_CONSENT',
        requestId: 'req-123',
        profileId: 'personal',
        approvedClaims: ['username'],
        persistent: true,
        decision: 'approved',
      }).success,
    ).toBe(true);

    expect(
      VaultRequestSchema.safeParse({
        type: 'SAUTH_UPDATE_PROFILE_CLAIMS',
        profileId: 'personal',
        updates: { full_name: 'Aldrid Ferns', email: null },
      }).success,
    ).toBe(true);

    expect(
      VaultRequestSchema.safeParse({
        type: 'SAUTH_SET_LOCAL_PASSWORD',
        profileId: 'personal',
        password: 'Generated#Password123',
      }).success,
    ).toBe(true);

    expect(
      VaultRequestSchema.safeParse({
        type: 'SAUTH_SUBMIT_AUTOFILL',
        requestId: 'af-123',
        profileId: 'personal',
        selectedFields: ['email', 'password'],
        generateNewPassword: true,
        decision: 'approved',
      }).success,
    ).toBe(true);

    expect(
      VaultRequestSchema.safeParse({ type: 'SAUTH_GET_ROOT_SOLANA_ADDRESS' }).success,
    ).toBe(true);
  });
});
