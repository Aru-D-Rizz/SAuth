import { describe, expect, it } from 'vitest';
import {
  buildConsentClaimRows,
  deleteProfileClaim,
  selectDisclosedClaims,
  setProfileClaim,
} from '../src';

describe('@sauth/identity claims and permissions', () => {
  it('adds, edits, and deletes standard and custom claims', () => {
    let claims = setProfileClaim({}, 'username', 'aldrid');
    claims = setProfileClaim(claims, 'email', 'user@example.com');
    claims = setProfileClaim(claims, 'github_handle', 'Aru-D-Rizz');

    expect(claims.username).toBe('aldrid');
    expect(claims.email).toBe('user@example.com');
    expect(claims.custom?.github_handle).toBe('Aru-D-Rizz');

    claims = setProfileClaim(claims, 'username', 'aldrid-dev');
    expect(claims.username).toBe('aldrid-dev');

    claims = deleteProfileClaim(claims, 'github_handle');
    expect(claims.custom).toBeUndefined();

    claims = deleteProfileClaim(claims, 'email');
    expect(claims.email).toBeUndefined();
  });

  it('rejects passwords, mnemonics, seeds, and invalid formats as claims', () => {
    expect(() => setProfileClaim({}, 'password', 'secret123')).toThrow();
    expect(() => setProfileClaim({}, 'vault_seed', 'abc')).toThrow();
    expect(() => setProfileClaim({}, 'private_key', 'xyz')).toThrow();
    expect(() => setProfileClaim({}, 'email', 'not-an-email')).toThrow();
    expect(() => setProfileClaim({}, 'date_of_birth', '29-11-2026')).toThrow();
    expect(() => setProfileClaim({}, 'profile_picture', 'data:image/svg+xml;base64,PHN2Zz4=')).toThrow();
    expect(() => setProfileClaim({}, 'profile_picture', 'javascript:alert(1)')).toThrow();

    const avatar = setProfileClaim({}, 'profile_picture', 'data:image/png;base64,iVBORw0KGgo=');
    expect(avatar.profile_picture).toBe('data:image/png;base64,iVBORw0KGgo=');
  });

  it('selects only explicitly requested and approved claims', () => {
    let claims = setProfileClaim({}, 'username', 'aldrid');
    claims = setProfileClaim(claims, 'email', 'user@example.com');
    claims = setProfileClaim(claims, 'full_name', 'Aldrid Ferns');
    claims = setProfileClaim(claims, 'phone', '+15550100');

    const disclosed = selectDisclosedClaims(
      claims,
      ['username', 'email', 'full_name'],
      ['username', 'email', 'phone'],
    );

    expect(disclosed).toEqual({
      username: 'aldrid',
      email: 'user@example.com',
    });
    expect(disclosed.full_name).toBeUndefined();
    expect(disclosed.phone).toBeUndefined();
  });

  it('builds consent rows respecting default disclosure and existing persistent permissions', () => {
    let claims = setProfileClaim({}, 'username', 'aldrid');
    claims = setProfileClaim(claims, 'phone', '+15550100');

    const firstRows = buildConsentClaimRows(['username', 'phone', 'email'], claims);
    expect(firstRows).toEqual([
      { key: 'username', label: 'Username', value: 'aldrid', available: true, defaultSelected: true },
      { key: 'phone', label: 'Phone', value: '+15550100', available: true, defaultSelected: false },
      { key: 'email', label: 'Email', value: null, available: false, defaultSelected: false },
    ]);

    const secondRows = buildConsentClaimRows(['username', 'phone'], claims, {
      canonicalOrigin: 'https://example.com',
      profileId: 'personal',
      approvedClaims: ['phone'],
      persistent: true,
      grantedAt: '2026-11-29T00:00:00.000Z',
      updatedAt: '2026-11-29T00:00:00.000Z',
      lastUsedAt: '2026-11-29T00:00:00.000Z',
    });

    expect(secondRows[0]?.defaultSelected).toBe(false);
    expect(secondRows[1]?.defaultSelected).toBe(true);
  });
});
