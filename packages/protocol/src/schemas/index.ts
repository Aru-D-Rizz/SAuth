import { base64UrlDecode, canonicalizeOrigin } from '@sauth/crypto';
import { ClaimKeySchema, MAX_PROFILE_PICTURE_CHARS } from '@sauth/identity';
import { z } from 'zod';

export const SAP1_PROTOCOL_VERSION = 'SAP-1' as const;
export const MAX_AUTH_TTL_SECONDS = 900; // 15 minutes
export const CLOCK_SKEW_LEEWAY_SECONDS = 30;

const Base64UrlTokenSchema = z
  .string()
  .min(32)
  .max(256)
  .regex(/^[A-Za-z0-9_-]+$/, 'Must be a valid base64url string');

export const NonceSchema = Base64UrlTokenSchema.refine((nonce) => {
  try {
    return base64UrlDecode(nonce).length >= 16; // >= 128 bits
  } catch {
    return false;
  }
}, 'Nonce must decode to at least 128 bits of entropy');

export const CanonicalOriginUrlSchema = z.string().refine((value) => {
  try {
    return canonicalizeOrigin(value) === value;
  } catch {
    return false;
  }
}, 'Must be a canonical HTTPS origin (or http://localhost in dev)');

export const Sap1AuthRequestSchema = z
  .object({
    protocol: z.literal(SAP1_PROTOCOL_VERSION),
    client_id: CanonicalOriginUrlSchema,
    nonce: NonceSchema,
    requested_claims: z.array(ClaimKeySchema).max(32),
    issued_at: z.number().int().positive(),
    expires_at: z.number().int().positive(),
  })
  .strict()
  .refine((req) => req.expires_at > req.issued_at, 'expires_at must be after issued_at')
  .refine(
    (req) => req.expires_at - req.issued_at <= MAX_AUTH_TTL_SECONDS,
    `Auth request TTL must not exceed ${MAX_AUTH_TTL_SECONDS} seconds`,
  );

export type Sap1AuthRequest = z.infer<typeof Sap1AuthRequestSchema>;

export const Sap1DidSchema = z
  .string()
  .regex(/^did:sauth:[A-Za-z0-9_-]{43}$/, 'Issuer must be a valid did:sauth Ed25519 DID');

export const Sap1PresentationPayloadSchema = z
  .object({
    protocol: z.literal(SAP1_PROTOCOL_VERSION),
    issuer: Sap1DidSchema,
    audience: CanonicalOriginUrlSchema,
    nonce: NonceSchema,
    issued_at: z.number().int().positive(),
    expires_at: z.number().int().positive(),
    claims: z
      .record(ClaimKeySchema, z.string().max(MAX_PROFILE_PICTURE_CHARS))
      .refine(
        (claims) =>
          Object.entries(claims).every(([k, v]) =>
            k === 'profile_picture' ? v.length <= MAX_PROFILE_PICTURE_CHARS : v.length <= 512,
          ),
        'Non-image claim values must not exceed 512 characters',
      ),
  })
  .strict()
  .refine((p) => p.expires_at > p.issued_at, 'expires_at must be after issued_at');

export type Sap1PresentationPayload = z.infer<typeof Sap1PresentationPayloadSchema>;

export const Sap1SignedPresentationSchema = Sap1PresentationPayloadSchema.safeExtend({
  signature: Base64UrlTokenSchema.refine((sig) => {
    try {
      return base64UrlDecode(sig).length === 64;
    } catch {
      return false;
    }
  }, 'Signature must decode to 64-byte Ed25519 signature'),
});

export type Sap1SignedPresentation = z.infer<typeof Sap1SignedPresentationSchema>;
