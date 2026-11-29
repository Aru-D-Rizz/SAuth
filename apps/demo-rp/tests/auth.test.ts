import { createMnemonic, mnemonicToMasterSeed } from '@sauth/crypto';
import { createSignedPresentation } from '@sauth/protocol';
import { createAuthRequest, verifySap1Presentation } from '@sauth/sdk/server';
import { describe, expect, it } from 'vitest';
import {
  createServerlessNonceStore,
  getDemoNonceStore,
  signChallengeCookie,
  signDemoSession,
  verifyDemoSessionToken,
} from '../lib/auth';

describe('demo-rp SAP-1 backend flow', () => {
  it('issues challenge, verifies signed presentation, blocks replay, and signs HttpOnly session token', async () => {
    const origin = 'http://localhost:3000';
    const nonceStore = getDemoNonceStore();
    const { request, transaction } = createAuthRequest({
      origin,
      requestedClaims: ['username', 'email'],
      ttlSeconds: 300,
    });
    await nonceStore.save(transaction);

    const seed = await mnemonicToMasterSeed(createMnemonic(128));
    const presentation = createSignedPresentation({
      masterSeed: seed,
      profileIndex: 0,
      origin,
      nonce: request.nonce,
      disclosedClaims: { username: 'aldrid' },
      expiresAt: request.expires_at,
    });

    const verified = await verifySap1Presentation({
      rawPresentation: presentation,
      expectedAudience: origin,
      nonceStore,
    });

    expect(verified.claims).toEqual({ username: 'aldrid' });

    // Replay is rejected
    await expect(
      verifySap1Presentation({
        rawPresentation: presentation,
        expectedAudience: origin,
        nonceStore,
      }),
    ).rejects.toThrow();

    const token = signDemoSession({
      issuerDid: verified.issuerDid,
      audience: verified.audience,
      claims: verified.claims,
      authenticatedAt: Date.now(),
      expiresAt: Date.now() + 60_000,
    });
    const decoded = verifyDemoSessionToken(token);
    expect(decoded?.issuerDid).toBe(verified.issuerDid);
    expect(verifyDemoSessionToken(`${token}tamper`)).toBeNull();
  });

  it('verifies challenge via signed HttpOnly cookie fallback across cold serverless instances', async () => {
    const origin = 'https://sauth-demo.vercel.app';
    const { request, transaction } = createAuthRequest({
      origin,
      requestedClaims: ['username'],
      ttlSeconds: 300,
    });
    const cookieToken = signChallengeCookie(transaction);

    const seed = await mnemonicToMasterSeed(createMnemonic(128));
    const presentation = createSignedPresentation({
      masterSeed: seed,
      profileIndex: 0,
      origin,
      nonce: request.nonce,
      disclosedClaims: { username: 'aldrid' },
      expiresAt: request.expires_at,
    });

    // Note: transaction was NOT saved in memory store, simulating a separate serverless function instance
    const store = createServerlessNonceStore(cookieToken);
    const verified = await verifySap1Presentation({
      rawPresentation: presentation,
      expectedAudience: origin,
      nonceStore: store,
    });
    expect(verified.claims).toEqual({ username: 'aldrid' });

    // Replaying with the same cookie on this instance is rejected
    await expect(
      verifySap1Presentation({
        rawPresentation: presentation,
        expectedAudience: origin,
        nonceStore: createServerlessNonceStore(cookieToken),
      }),
    ).rejects.toThrow();
  });
});
