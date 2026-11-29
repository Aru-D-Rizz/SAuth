import { base64UrlDecode, canonicalizeOrigin, verifySignature } from '@sauth/crypto';
import { canonicalizeSap1Payload } from '../canonical';
import type { AuthChallengeTransaction } from '../request';
import {
  CLOCK_SKEW_LEEWAY_SECONDS,
  type Sap1PresentationPayload,
  type Sap1SignedPresentation,
  Sap1SignedPresentationSchema,
} from '../schemas';

export interface NonceChallengeStore {
  save(tx: AuthChallengeTransaction): Promise<void>;
  consume(nonce: string, expectedAudience: string): Promise<AuthChallengeTransaction | null>;
}

/**
 * In-memory single-use nonce store with automatic expired entry pruning.
 */
export class InMemoryNonceStore implements NonceChallengeStore {
  private readonly store = new Map<string, AuthChallengeTransaction>();

  constructor(private readonly nowSeconds: () => number = () => Math.floor(Date.now() / 1000)) {}

  async save(tx: AuthChallengeTransaction): Promise<void> {
    this.pruneExpired();
    this.store.set(tx.nonce, { ...tx });
  }

  async consume(nonce: string, expectedAudience: string): Promise<AuthChallengeTransaction | null> {
    this.pruneExpired();
    const tx = this.store.get(nonce);
    if (!tx || tx.consumed || tx.audience !== canonicalizeOrigin(expectedAudience)) {
      return null;
    }
    tx.consumed = true;
    this.store.set(nonce, tx);
    return { ...tx };
  }

  private pruneExpired(): void {
    const now = this.nowSeconds();
    for (const [key, tx] of this.store.entries()) {
      if (now >= tx.expiresAt) {
        this.store.delete(key);
      }
    }
  }
}

export interface VerifySap1PresentationInput {
  rawPresentation: unknown;
  expectedAudience: string;
  nonceStore: NonceChallengeStore;
  nowSeconds?: number;
}

export interface VerifiedSap1Result {
  issuerDid: string;
  publicKeyBase64Url: string;
  audience: string;
  nonce: string;
  claims: Record<string, string>;
  issuedAt: number;
  expiresAt: number;
}

export function extractPublicKeyFromDid(did: string): {
  publicKey: Uint8Array;
  publicKeyBase64Url: string;
} {
  if (!did.startsWith('did:sauth:')) {
    throw new Error('Unsupported DID method');
  }
  const encoded = did.slice('did:sauth:'.length);
  const publicKey = base64UrlDecode(encoded);
  if (publicKey.length !== 32) {
    throw new Error('Invalid Ed25519 public key length in DID');
  }
  return { publicKey, publicKeyBase64Url: encoded };
}

/**
 * Verifies a SAP-1 signed presentation against an issued single-use challenge transaction.
 */
export async function verifySap1Presentation(
  input: VerifySap1PresentationInput,
): Promise<VerifiedSap1Result> {
  const expectedAudience = canonicalizeOrigin(input.expectedAudience);
  const presentation: Sap1SignedPresentation = Sap1SignedPresentationSchema.parse(
    input.rawPresentation,
  );

  if (presentation.audience !== expectedAudience) {
    throw new Error(
      `Audience mismatch: expected ${expectedAudience}, received ${presentation.audience}`,
    );
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (presentation.issued_at > nowSeconds + CLOCK_SKEW_LEEWAY_SECONDS) {
    throw new Error('Presentation issued_at is in the future');
  }
  if (nowSeconds >= presentation.expires_at) {
    throw new Error('Presentation has expired');
  }

  const challenge = await input.nonceStore.consume(presentation.nonce, expectedAudience);
  if (!challenge) {
    throw new Error('Challenge nonce is unknown, expired, or already consumed');
  }
  if (nowSeconds >= challenge.expiresAt) {
    throw new Error('Challenge transaction has expired');
  }

  const requestedSet = new Set(challenge.requestedClaims);
  for (const claimKey of Object.keys(presentation.claims)) {
    if (!requestedSet.has(claimKey)) {
      throw new Error(`Presentation contains unrequested claim: ${claimKey}`);
    }
  }

  const { publicKey, publicKeyBase64Url } = extractPublicKeyFromDid(presentation.issuer);
  const signature = base64UrlDecode(presentation.signature);
  const unsignedBody: Sap1PresentationPayload = {
    protocol: presentation.protocol,
    issuer: presentation.issuer,
    audience: presentation.audience,
    nonce: presentation.nonce,
    issued_at: presentation.issued_at,
    expires_at: presentation.expires_at,
    claims: presentation.claims,
  };

  const canonicalBytes = canonicalizeSap1Payload(unsignedBody);
  const valid = verifySignature(signature, canonicalBytes, publicKey);
  if (!valid) {
    throw new Error('Invalid Ed25519 presentation signature');
  }

  return {
    issuerDid: presentation.issuer,
    publicKeyBase64Url,
    audience: presentation.audience,
    nonce: presentation.nonce,
    claims: presentation.claims,
    issuedAt: presentation.issued_at,
    expiresAt: presentation.expires_at,
  };
}
