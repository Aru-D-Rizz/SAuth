import type { OriginPublicIdentity } from '@sauth/crypto';
import { ProfileKindSchema, type WalletPublicSummary } from '@sauth/storage';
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
