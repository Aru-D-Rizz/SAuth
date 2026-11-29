import { deriveOriginPublicIdentity, signForOrigin } from '@sauth/crypto';
import type { DisclosedClaims } from '@sauth/identity';
import { canonicalizeSap1Payload } from '../canonical';
import {
  SAP1_PROTOCOL_VERSION,
  type Sap1PresentationPayload,
  Sap1PresentationPayloadSchema,
  type Sap1SignedPresentation,
  Sap1SignedPresentationSchema,
} from '../schemas';

export interface CreateSignedPresentationInput {
  masterSeed: Uint8Array;
  profileIndex: number;
  origin: string;
  nonce: string;
  disclosedClaims: DisclosedClaims;
  issuedAt?: number;
  expiresAt: number;
}

export function createSignedPresentation(
  input: CreateSignedPresentationInput,
): Sap1SignedPresentation {
  const issuedAt = input.issuedAt ?? Math.floor(Date.now() / 1000);
  const originPub = deriveOriginPublicIdentity(input.masterSeed, input.profileIndex, input.origin);

  const unsignedPayload: Sap1PresentationPayload = Sap1PresentationPayloadSchema.parse({
    protocol: SAP1_PROTOCOL_VERSION,
    issuer: originPub.did,
    audience: originPub.canonicalOrigin,
    nonce: input.nonce,
    issued_at: issuedAt,
    expires_at: input.expiresAt,
    claims: input.disclosedClaims,
  });

  const messageBytes = canonicalizeSap1Payload(unsignedPayload);
  const signed = signForOrigin(
    input.masterSeed,
    input.profileIndex,
    originPub.canonicalOrigin,
    messageBytes,
  );

  return Sap1SignedPresentationSchema.parse({
    ...unsignedPayload,
    signature: signed.signatureBase64Url,
  });
}
