export { canonicalizeSap1Payload } from './canonical';

export {
  createSignedPresentation,
  type CreateSignedPresentationInput,
} from './presentation';

export {
  createAuthRequest,
  validateIncomingAuthRequest,
  type AuthChallengeTransaction,
  type CreateAuthRequestInput,
  type ValidateIncomingAuthRequestInput,
} from './request';

export {
  CLOCK_SKEW_LEEWAY_SECONDS,
  CanonicalOriginUrlSchema,
  MAX_AUTH_TTL_SECONDS,
  NonceSchema,
  SAP1_PROTOCOL_VERSION,
  Sap1AuthRequestSchema,
  Sap1DidSchema,
  Sap1PresentationPayloadSchema,
  Sap1SignedPresentationSchema,
  type Sap1AuthRequest,
  type Sap1PresentationPayload,
  type Sap1SignedPresentation,
} from './schemas';

export {
  InMemoryNonceStore,
  extractPublicKeyFromDid,
  verifySap1Presentation,
  type NonceChallengeStore,
  type VerifiedSap1Result,
  type VerifySap1PresentationInput,
} from './verification';
