import { base64UrlEncode, canonicalizeOrigin, randomBytes } from '@sauth/crypto';
import {
  CLOCK_SKEW_LEEWAY_SECONDS,
  MAX_AUTH_TTL_SECONDS,
  SAP1_PROTOCOL_VERSION,
  type Sap1AuthRequest,
  Sap1AuthRequestSchema,
} from '../schemas';

export interface CreateAuthRequestInput {
  origin: string;
  requestedClaims?: readonly string[];
  ttlSeconds?: number;
  nowSeconds?: number;
}

export interface AuthChallengeTransaction {
  nonce: string;
  audience: string;
  requestedClaims: string[];
  issuedAt: number;
  expiresAt: number;
  consumed: boolean;
}

export function createAuthRequest(input: CreateAuthRequestInput): {
  request: Sap1AuthRequest;
  transaction: AuthChallengeTransaction;
} {
  const canonicalOrigin = canonicalizeOrigin(input.origin);
  const ttlSeconds = input.ttlSeconds ?? 300;
  if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > MAX_AUTH_TTL_SECONDS) {
    throw new RangeError(`ttlSeconds must be between 1 and ${MAX_AUTH_TTL_SECONDS}`);
  }

  const issuedAt = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const expiresAt = issuedAt + ttlSeconds;
  const nonce = base64UrlEncode(randomBytes(32)); // 256-bit cryptographic nonce
  const requestedClaims = Array.from(new Set(input.requestedClaims ?? []));

  const request = Sap1AuthRequestSchema.parse({
    protocol: SAP1_PROTOCOL_VERSION,
    client_id: canonicalOrigin,
    nonce,
    requested_claims: requestedClaims,
    issued_at: issuedAt,
    expires_at: expiresAt,
  });

  return {
    request,
    transaction: {
      nonce,
      audience: canonicalOrigin,
      requestedClaims: request.requested_claims,
      issuedAt,
      expiresAt,
      consumed: false,
    },
  };
}

export interface ValidateIncomingAuthRequestInput {
  rawRequest: unknown;
  verifiedOrigin: string;
  isTopFrame: boolean;
  nowSeconds?: number;
}

/**
 * Validates an incoming SAP-1 authentication request inside the extension boundary.
 * Independently enforces top-level frame origin matching `client_id` and non-expiry.
 */
export function validateIncomingAuthRequest(
  input: ValidateIncomingAuthRequestInput,
): Sap1AuthRequest {
  if (!input.isTopFrame) {
    throw new Error('Authentication requests from iframes are not permitted');
  }

  const verifiedOrigin = canonicalizeOrigin(input.verifiedOrigin);
  const request = Sap1AuthRequestSchema.parse(input.rawRequest);

  if (request.client_id !== verifiedOrigin) {
    throw new Error(
      `Origin mismatch: verified sender origin (${verifiedOrigin}) does not match client_id (${request.client_id})`,
    );
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (request.issued_at > nowSeconds + CLOCK_SKEW_LEEWAY_SECONDS) {
    throw new Error('Authentication request issued_at is in the future');
  }
  if (nowSeconds >= request.expires_at) {
    throw new Error('Authentication request has expired');
  }

  return request;
}
