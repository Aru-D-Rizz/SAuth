import { describe, expect, it } from 'vitest';
import {
  createMnemonic,
  deriveOriginPublicIdentity,
  mnemonicToMasterSeed,
  signForOrigin,
  utf8ToBytes,
  verifySignature,
} from '../src';

describe('Ed25519 origin signing', () => {
  it('signs and verifies payloads using the origin-specific public key', async () => {
    const seed = await mnemonicToMasterSeed(createMnemonic(128));
    const msg = utf8ToBytes('SAP-1|https://demo.sauth.local|nonce-123');

    const result = signForOrigin(seed, 0, 'https://demo.sauth.local/login', msg);
    const expectedPub = deriveOriginPublicIdentity(seed, 0, 'https://demo.sauth.local');

    expect(result.did).toBe(expectedPub.did);
    expect(result.signature).toHaveLength(64);
    expect(verifySignature(result.signature, msg, expectedPub.publicKey)).toBe(true);

    // Wrong message fails
    expect(verifySignature(result.signature, utf8ToBytes('tampered'), expectedPub.publicKey)).toBe(
      false,
    );

    // Different origin public key fails
    const otherOrigin = deriveOriginPublicIdentity(seed, 0, 'https://other.sauth.local');
    expect(verifySignature(result.signature, msg, otherOrigin.publicKey)).toBe(false);
  });
});
