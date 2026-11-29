import { Sap1AuthRequestSchema, Sap1SignedPresentationSchema } from '@sauth/protocol';
import { z } from 'zod';

export const SAUTH_PAGE_SOURCE = 'sauth-page-sdk' as const;
export const SAUTH_BRIDGE_SOURCE = 'sauth-extension-bridge' as const;

export const PageToBridgeMessageSchema = z.discriminatedUnion('type', [
  z.object({
    source: z.literal(SAUTH_PAGE_SOURCE),
    type: z.literal('SAUTH_PING'),
    messageId: z.string().min(8).max(128),
  }),
  z.object({
    source: z.literal(SAUTH_PAGE_SOURCE),
    type: z.literal('SAUTH_AUTH_REQUEST'),
    messageId: z.string().min(8).max(128),
    payload: Sap1AuthRequestSchema,
  }),
]);

export type PageToBridgeMessage = z.infer<typeof PageToBridgeMessageSchema>;

export const BridgeToPageMessageSchema = z.union([
  z.object({
    source: z.literal(SAUTH_BRIDGE_SOURCE),
    type: z.literal('SAUTH_PONG'),
    messageId: z.string().min(8).max(128),
    version: z.string().min(1),
  }),
  z.object({
    source: z.literal(SAUTH_BRIDGE_SOURCE),
    type: z.literal('SAUTH_AUTH_RESPONSE'),
    messageId: z.string().min(8).max(128),
    ok: z.literal(true),
    presentation: Sap1SignedPresentationSchema,
  }),
  z.object({
    source: z.literal(SAUTH_BRIDGE_SOURCE),
    type: z.literal('SAUTH_AUTH_RESPONSE'),
    messageId: z.string().min(8).max(128),
    ok: z.literal(false),
    error: z.string().min(1),
  }),
]);

export type BridgeToPageMessage = z.infer<typeof BridgeToPageMessageSchema>;
