import {
  PermissionAuditEntrySchema,
  type ProfileClaims,
  ProfileClaimsSchema,
  SitePermissionSchema,
  type PermissionAuditEntry,
  type SitePermission,
} from '@sauth/identity';
import { z } from 'zod';

export interface StorageBackend {
  get<T>(key: string): Promise<T | undefined>;
  set<T>(key: string, value: T): Promise<void>;
  remove(key: string): Promise<void>;
}

export class MemoryStorageBackend implements StorageBackend {
  private readonly store = new Map<string, unknown>();

  async get<T>(key: string): Promise<T | undefined> {
    const val = this.store.get(key);
    return val === undefined ? undefined : (structuredClone(val) as T);
  }

  async set<T>(key: string, value: T): Promise<void> {
    this.store.set(key, structuredClone(value));
  }

  async remove(key: string): Promise<void> {
    this.store.delete(key);
  }
}

export const ProfileKindSchema = z.enum(['personal', 'professional', 'anonymous', 'custom']);
export type ProfileKind = z.infer<typeof ProfileKindSchema>;

export const VaultProfileSchema = z.object({
  id: z.string().min(1).max(64),
  index: z.number().int().min(0).max(0x7fff_ffff),
  name: z.string().min(1).max(64),
  kind: ProfileKindSchema,
  claims: ProfileClaimsSchema.default({}),
  localPassword: z.string().max(256).optional(),
  createdAt: z.string().datetime(),
});

export type VaultProfile = z.infer<typeof VaultProfileSchema>;

export const LegacySiteCredentialSchema = z.object({
  canonicalOrigin: z.string().min(1),
  profileId: z.string().min(1),
  password: z.string().min(1).max(256),
  updatedAt: z.string().datetime(),
});

export type LegacySiteCredential = z.infer<typeof LegacySiteCredentialSchema>;

export const VaultPayloadSchema = z.object({
  version: z.literal(1),
  masterSeedBase64: z.string().min(32),
  nextProfileIndex: z.number().int().min(1).max(0x7fff_ffff),
  activeProfileId: z.string().min(1),
  profiles: z.array(VaultProfileSchema).min(1),
  sitePermissions: z.record(z.string(), SitePermissionSchema).default({}),
  permissionHistory: z.array(PermissionAuditEntrySchema).default([]),
  legacyCredentials: z.record(z.string(), LegacySiteCredentialSchema).default({}),
  autoLockMinutes: z.number().int().min(1).max(240),
});

export type VaultPayload = z.infer<typeof VaultPayloadSchema>;

export const EncryptedPayloadSchema = z.object({
  version: z.literal(1),
  iv: z.string().min(12),
  ciphertext: z.string().min(16),
});

export type EncryptedPayload = z.infer<typeof EncryptedPayloadSchema>;

export interface PublicProfileSummary {
  id: string;
  index: number;
  name: string;
  kind: ProfileKind;
  did: string;
  publicKeyBase64Url: string;
  claims: ProfileClaims;
  hasLocalPassword: boolean;
  createdAt: string;
}

export interface WalletPublicSummary {
  initialized: boolean;
  unlocked: boolean;
  activeProfileId: string | null;
  autoLockMinutes: number;
  lastActivityAt: number | null;
  profiles: PublicProfileSummary[];
  sitePermissions: SitePermission[];
  permissionHistory: PermissionAuditEntry[];
}
