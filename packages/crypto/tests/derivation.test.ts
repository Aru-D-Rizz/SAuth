import { ed25519 } from '@noble/curves/ed25519.js';
import { describe, expect, it } from 'vitest';
import {
  canonicalizeOrigin,
  createMnemonic,
  deriveOriginPublicIdentity,
  deriveProfilePublicIdentity,
  deriveRootPublicIdentity,
  mnemonicToMasterSeed,
} from '../src';
import { deriveOriginKeypair } from '../src/derivation';

describe('origin canonicalization and SLIP-0010 Ed25519 derivation', () => {
  it('canonicalizes HTTPS and local dev origins and rejects insecure origins', () => {
    expect(canonicalizeOrigin('https://Example.COM:443/login?next=/app#hash')).toBe(
      'https://example.com',
    );
    expect(canonicalizeOrigin('https://app.example.com:8443/callback')).toBe(
      'https://app.example.com:8443',
    );
    expect(canonicalizeOrigin('http://localhost:3000/auth')).toBe('http://localhost:3000');
    expect(canonicalizeOrigin('http://127.0.0.1:8080')).toBe('http://127.0.0.1:8080');

    expect(() => canonicalizeOrigin('http://example.com')).toThrow();
    expect(() => canonicalizeOrigin('https://user:pass@example.com')).toThrow();
    expect(() => canonicalizeOrigin('javascript:alert(1)')).toThrow();
    expect(() => canonicalizeOrigin('not-a-url')).toThrow();
  });

  it('derives unlinkable keys across root, profiles, and origins', async () => {
    const mnemonic = createMnemonic(128);
    const seed = await mnemonicToMasterSeed(mnemonic);

    const root = deriveRootPublicIdentity(seed);
    const p0 = deriveProfilePublicIdentity(seed, 0);
    const p1 = deriveProfilePublicIdentity(seed, 1);
    const p2 = deriveProfilePublicIdentity(seed, 2);

    expect(new Set([root.did, p0.did, p1.did, p2.did]).size).toBe(4);

    const siteA_p0 = deriveOriginPublicIdentity(seed, 0, 'https://site-a.example/login');
    const siteB_p0 = deriveOriginPublicIdentity(seed, 0, 'https://site-b.example');
    const siteA_p1 = deriveOriginPublicIdentity(seed, 1, 'https://site-a.example');

    expect(new Set([root.did, p0.did, siteA_p0.did, siteB_p0.did, siteA_p1.did]).size).toBe(5);
    expect(siteA_p0.canonicalOrigin).toBe('https://site-a.example');

    // Verify SLIP-0010 public key matches @noble/curves ed25519.getPublicKey(privateKey)
    const kp = deriveOriginKeypair(seed, 0, 'https://site-a.example');
    expect(kp.publicKey).toEqual(ed25519.getPublicKey(kp.privateKey));
    expect(kp.did).toBe(siteA_p0.did);
  });

  it('deterministically restores identical identity hierarchy from mnemonic', async () => {
    const mnemonic =
      'legal winner thank year wave sausage worth useful legal winner thank yellow';
    const seed1 = await mnemonicToMasterSeed(mnemonic);
    const seed2 = await mnemonicToMasterSeed(mnemonic);

    expect(deriveRootPublicIdentity(seed1).did).toBe(deriveRootPublicIdentity(seed2).did);
    expect(deriveProfilePublicIdentity(seed1, 0).did).toBe(
      deriveProfilePublicIdentity(seed2, 0).did,
    );
    expect(deriveOriginPublicIdentity(seed1, 1, 'https://example.org').did).toBe(
      deriveOriginPublicIdentity(seed2, 1, 'https://example.org:443/path').did,
    );
  });
});
