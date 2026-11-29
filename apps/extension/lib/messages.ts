import type { OriginPublicIdentity } from '@sauth/crypto';
import {
  type ClaimKeySchema,
  type ConsentClaimRow,
  MAX_PROFILE_PICTURE_CHARS,
} from '@sauth/identity';
import {
  type AutofillFieldName,
  ProfileKindSchema,
  type WalletPublicSummary,
} from '@sauth/storage';
import { z } from 'zod';

export const VaultRequestSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('SAUTH_GET_STATUS') }),
  z.object({
    type: z.literal('SAUTH_CREATE_WALLET'),
    mnemonic: z.string().min(1),
    password: z.string().min(8),
    autoLockMinutes: z.number().int().min(1).max(240).optional(),
  }),
  z.object({
    type: z.literal('SAUTH_UNLOCK_WALLET'),
    password: z.string().min(1),
  }),
  z.object({ type: z.literal('SAUTH_LOCK_WALLET') }),
  z.object({
    type: z.literal('SAUTH_CREATE_PROFILE'),
    name: z.string().trim().min(1).max(64),
    kind: ProfileKindSchema.default('custom'),
  }),
  z.object({
    type: z.literal('SAUTH_SWITCH_PROFILE'),
    profileId: z.string().min(1),
  }),
  z.object({
    type: z.literal('SAUTH_SET_AUTOLOCK'),
    minutes: z.number().int().min(1).max(240),
  }),
  z.object({
    type: z.literal('SAUTH_PREVIEW_ORIGIN_KEY'),
    origin: z.string().min(1),
    profileId: z.string().min(1).optional(),
  }),
  z.object({
    type: z.literal('SAUTH_SET_CLAIM'),
    profileId: z.string().min(1),
    key: z.string().trim().min(1).max(48),
    value: z.string().trim().min(1).max(MAX_PROFILE_PICTURE_CHARS),
  }),
  z.object({
    type: z.literal('SAUTH_DELETE_CLAIM'),
    profileId: z.string().min(1),
    key: z.string().trim().min(1).max(48),
  }),
  z.object({
    type: z.literal('SAUTH_UPDATE_PROFILE_CLAIMS'),
    profileId: z.string().min(1),
    updates: z.record(
      z.string().min(1).max(48),
      z.string().max(MAX_PROFILE_PICTURE_CHARS).nullable(),
    ),
  }),
  z.object({
    type: z.literal('SAUTH_SET_LOCAL_PASSWORD'),
    profileId: z.string().min(1),
    password: z.string().min(1).max(256).nullable(),
  }),
  z.object({
    type: z.literal('SAUTH_GET_LOCAL_PASSWORD'),
    profileId: z.string().min(1),
  }),
  z.object({
    type: z.literal('SAUTH_REVOKE_SITE'),
    origin: z.string().min(1),
  }),
  z.object({
    type: z.literal('SAUTH_OPEN_CONSENT_PREVIEW'),
    origin: z.string().min(1),
    requestedClaims: z.array(z.string().min(1)).min(1),
  }),
  z.object({
    type: z.literal('SAUTH_GET_CONSENT_SESSION'),
    requestId: z.string().min(1),
    profileId: z.string().min(1).optional(),
  }),
  z.object({
    type: z.literal('SAUTH_SUBMIT_CONSENT'),
    requestId: z.string().min(1),
    profileId: z.string().min(1),
    approvedClaims: z.array(z.string().min(1)),
    persistent: z.boolean(),
    decision: z.enum(['approved', 'rejected']),
  }),
  z.object({
    type: z.literal('SAUTH_GET_AUTOFILL_SESSION'),
    requestId: z.string().min(1),
    profileId: z.string().min(1).optional(),
  }),
  z.object({
    type: z.literal('SAUTH_SUBMIT_AUTOFILL'),
    requestId: z.string().min(1),
    profileId: z.string().min(1),
    selectedFields: z.array(z.enum(['full_name', 'username', 'email', 'password'])),
    generateNewPassword: z.boolean().optional(),
    decision: z.enum(['approved', 'rejected']),
  }),
  z.object({
    type: z.literal('SAUTH_GET_ROOT_SOLANA_ADDRESS'),
  }),
  z.object({
    type: z.literal('SAUTH_SIGN_SOLANA_MESSAGE'),
    messageBase64Url: z.string().min(1),
  }),
]);

export type VaultRequest = z.infer<typeof VaultRequestSchema>;

export type VaultResponse<T = unknown> =
  | { ok: true; data: T }
  | { ok: false; error: string };

export async function sendVaultRequest<T = WalletPublicSummary>(
  request: VaultRequest,
): Promise<T> {
  const response = (await browser.runtime.sendMessage(request)) as VaultResponse<T> | undefined;
  if (!response) {
    throw new Error('No response from SAuth background worker');
  }
  if (!response.ok) {
    throw new Error(response.error);
  }
  return response.data;
}

export type PreviewOriginKeyData = OriginPublicIdentity;

export interface ConsentSessionView {
  requestId: string;
  canonicalOrigin: string;
  selectedProfileId: string;
  profiles: Array<{ id: string; name: string; kind: string }>;
  claimRows: ConsentClaimRow[];
  originDid: string;
  persistentRecommended: boolean;
  isLiveAuthRequest: boolean;
}

export interface ConsentDecisionView {
  canonicalOrigin: string;
  decision: 'approved' | 'rejected';
  disclosedClaims: Record<string, string>;
  isLiveAuthRequest: boolean;
}

export interface AutofillSessionView {
  requestId: string;
  canonicalOrigin: string;
  selectedProfileId: string;
  profiles: Array<{ id: string; name: string; kind: string }>;
  detectedFields: AutofillFieldName[];
  availableFields: {
    full_name: string | null;
    username: string | null;
    email: string | null;
    passwordSource: 'site' | 'profile' | 'generate';
  };
}

export type { ClaimKeySchema };
