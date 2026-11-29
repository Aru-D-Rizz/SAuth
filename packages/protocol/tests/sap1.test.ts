import { createMnemonic, mnemonicToMasterSeed } from '@sauth/crypto';
import { describe, expect, it } from 'vitest';
import {
  InMemoryNonceStore,
  canonicalizeSap1Payload,
  createAuthRequest,
  createSignedPresentation,
  validateIncomingAuthRequest,
  verifySap1Presentation,
} from '../src';

describe('SAP-1 authentication protocol', () => {
  it('generates and validates origin-bound top-frame auth requests', () => {
    const now = 1_800_000_000;
    const { request } = createAuthRequest({
      origin: 'https://demo.sauth.local:443/login',
      requestedClaims: ['username', 'email'],
      ttlSeconds: 300,
      nowSeconds: now,
    });

    expect(request.protocol).toBe('SAP-1');
    expect(request.client_id).toBe('https://demo.sauth.local');

    const validated = validateIncomingAuthRequest({
      rawRequest: request,
      verifiedOrigin: 'https://demo.sauth.local',
      isTopFrame: true,
      nowSeconds: now + 10,
    });
    expect(validated.nonce).toBe(request.nonce);

    // Reject iframe
    expect(() =>
      validateIncomingAuthRequest({
        rawRequest: request,
        verifiedOrigin: 'https://demo.sauth.local',
        isTopFrame: false,
        nowSeconds: now + 10,
      }),
    ).toThrow('iframes');

    // Reject spoofed origin
    expect(() =>
      validateIncomingAuthRequest({
        rawRequest: request,
        verifiedOrigin: 'https://evil.example',
        isTopFrame: true,
        nowSeconds: now + 10,
      }),
    ).toThrow('Origin mismatch');

    // Reject expired request
    expect(() =>
      validateIncomingAuthRequest({
        rawRequest: request,
        verifiedOrigin: 'https://demo.sauth.local',
        isTopFrame: true,
        nowSeconds: now + 301,
      }),
    ).toThrow('expired');
  });

  it('canonicalizes SAP-1 payload deterministically regardless of key order', () => {
    const a = canonicalizeSap1Payload({
      protocol: 'SAP-1',
      issuer: 'did:sauth:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      audience: 'https://demo.sauth.local',
      nonce: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      issued_at: 100,
      expires_at: 400,
      claims: { email: 'a@b.com', username: 'alice' },
    });

    const b = canonicalizeSap1Payload({
      claims: { username: 'alice', email: 'a@b.com' },
      expires_at: 400,
      issued_at: 100,
      nonce: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      audience: 'https://demo.sauth.local',
      issuer: 'did:sauth:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      protocol: 'SAP-1',
    });

    expect(a).toEqual(b);
  });

  it('verifies valid presentations, blocks replay attacks, tampering, and unrequested claims', async () => {
    let now = 1_800_000_000;
    const seed = await mnemonicToMasterSeed(createMnemonic(128));
    const nonceStore = new InMemoryNonceStore(() => now);

    const { request, transaction } = createAuthRequest({
      origin: 'https://demo.sauth.local',
      requestedClaims: ['username', 'email'],
      ttlSeconds: 300,
      nowSeconds: now,
    });
    await nonceStore.save(transaction);

    const presentation = createSignedPresentation({
      masterSeed: seed,
      profileIndex: 0,
      origin: request.client_id,
      nonce: request.nonce,
      disclosedClaims: { username: 'aldrid' }, // email withheld by user
      issuedAt: now + 5,
      expiresAt: request.expires_at,
    });

    const verified = await verifySap1Presentation({
      rawPresentation: presentation,
      expectedAudience: 'https://demo.sauth.local',
      nonceStore,
      nowSeconds: now + 10,
    });

    expect(verified.claims).toEqual({ username: 'aldrid' });
    expect(verified.audience).toBe('https://demo.sauth.local');

    // Replay attack must fail
    await expect(
      verifySap1Presentation({
        rawPresentation: presentation,
        expectedAudience: 'https://demo.sauth.local',
        nonceStore,
        nowSeconds: now + 15,
      }),
    ).rejects.toThrow('already consumed');

    // Tampered claim must fail signature check
    const tx2 = createAuthRequest({
      origin: 'https://demo.sauth.local',
      requestedClaims: ['username'],
      nowSeconds: now,
    });
    await nonceStore.save(tx2.transaction);
    const pres2 = createSignedPresentation({
      masterSeed: seed,
      profileIndex: 0,
      origin: 'https://demo.sauth.local',
      nonce: tx2.request.nonce,
      disclosedClaims: { username: 'aldrid' },
      issuedAt: now,
      expiresAt: tx2.request.expires_at,
    });
    await expect(
      verifySap1Presentation({
        rawPresentation: { ...pres2, claims: { username: 'attacker' } },
        expectedAudience: 'https://demo.sauth.local',
        nonceStore,
        nowSeconds: now + 1,
      }),
    ).rejects.toThrow('Invalid Ed25519 presentation signature');

    // Expired presentation fails
    now += 400;
    await expect(
      verifySap1Presentation({
        rawPresentation: pres2,
        expectedAudience: 'https://demo.sauth.local',
        nonceStore,
        nowSeconds: now,
      }),
    ).rejects.toThrow('expired');
  });

  it('produces unlinkable issuer DIDs across distinct origins', async () => {
    const seed = await mnemonicToMasterSeed(createMnemonic(128));
    const now = 1_800_000_000;

    const pA = createSignedPresentation({
      masterSeed: seed,
      profileIndex: 0,
      origin: 'https://site-a.example',
      nonce: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      disclosedClaims: {},
      issuedAt: now,
      expiresAt: now + 300,
    });

    const pB = createSignedPresentation({
      masterSeed: seed,
      profileIndex: 0,
      origin: 'https://site-b.example',
      nonce: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
      disclosedClaims: {},
      issuedAt: now,
      expiresAt: now + 300,
    });

    expect(pA.issuer).not.toBe(pB.issuer);
  });
});
