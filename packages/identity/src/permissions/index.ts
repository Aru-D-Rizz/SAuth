import { z } from 'zod';
import { CLAIM_CATALOG, ClaimKeySchema, type DisclosedClaims, type ProfileClaims, flattenProfileClaims } from '../claims';

export const ConsentDecisionSchema = z.enum(['approved', 'rejected', 'revoked']);
export type ConsentDecision = z.infer<typeof ConsentDecisionSchema>;

export const SitePermissionSchema = z.object({
  canonicalOrigin: z.string().min(1),
  profileId: z.string().min(1),
  approvedClaims: z.array(ClaimKeySchema),
  persistent: z.boolean(),
  grantedAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  lastUsedAt: z.string().datetime(),
});

export type SitePermission = z.infer<typeof SitePermissionSchema>;

export const PermissionAuditEntrySchema = z.object({
  id: z.string().min(1),
  canonicalOrigin: z.string().min(1),
  profileId: z.string().min(1),
  disclosedClaims: z.array(ClaimKeySchema),
  decision: ConsentDecisionSchema,
  timestamp: z.string().datetime(),
});

export type PermissionAuditEntry = z.infer<typeof PermissionAuditEntrySchema>;

export interface ConsentClaimRow {
  key: string;
  label: string;
  value: string | null;
  available: boolean;
  defaultSelected: boolean;
}

/**
 * Builds the list of requested claim rows for the consent screen.
 * Respects existing persistent approvals when present, otherwise only defaults optional claims.
 */
export function buildConsentClaimRows(
  requestedClaims: readonly string[],
  profileClaims: ProfileClaims,
  existingPermission?: SitePermission,
): ConsentClaimRow[] {
  const flat = flattenProfileClaims(profileClaims);
  const catalogByKey = new Map(CLAIM_CATALOG.map((c) => [c.key as string, c]));
  const priorApproved = new Set(existingPermission?.approvedClaims ?? []);

  return Array.from(new Set(requestedClaims)).map((rawKey) => {
    const key = ClaimKeySchema.parse(rawKey);
    const meta = catalogByKey.get(key);
    const value = flat[key] ?? null;
    const available = value !== null;

    let defaultSelected = false;
    if (available) {
      if (existingPermission) {
        defaultSelected = priorApproved.has(key);
      } else {
        defaultSelected = meta?.defaultDisclosure === 'optional';
      }
    }

    return {
      key,
      label: meta?.label ?? key,
      value,
      available,
      defaultSelected,
    };
  });
}

export type { DisclosedClaims };
