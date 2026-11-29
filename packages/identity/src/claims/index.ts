import { z } from 'zod';

export const STANDARD_CLAIM_KEYS = [
  'username',
  'email',
  'full_name',
  'profile_picture',
  'phone',
  'date_of_birth',
  'country',
] as const;

export type StandardClaimKey = (typeof STANDARD_CLAIM_KEYS)[number];

export interface ClaimMetadata {
  key: StandardClaimKey;
  label: string;
  defaultDisclosure: 'optional' | 'disabled';
  placeholder: string;
}

export const CLAIM_CATALOG: readonly ClaimMetadata[] = [
  { key: 'username', label: 'Username', defaultDisclosure: 'optional', placeholder: 'e.g. aldrid' },
  { key: 'email', label: 'Email', defaultDisclosure: 'optional', placeholder: 'user@example.com' },
  { key: 'full_name', label: 'Full Name', defaultDisclosure: 'optional', placeholder: 'Example User' },
  {
    key: 'profile_picture',
    label: 'Profile Picture URL',
    defaultDisclosure: 'optional',
    placeholder: 'https://...',
  },
  { key: 'phone', label: 'Phone', defaultDisclosure: 'disabled', placeholder: '+1 555 0100' },
  { key: 'date_of_birth', label: 'Date of Birth', defaultDisclosure: 'disabled', placeholder: 'YYYY-MM-DD' },
  { key: 'country', label: 'Country', defaultDisclosure: 'disabled', placeholder: 'e.g. IN, US' },
] as const;

const FORBIDDEN_CLAIM_KEY_PATTERN = /(password|passphrase|secret|mnemonic|private_?key|seed)/i;
export const MAX_PROFILE_PICTURE_CHARS = 65_536;
const SAFE_DATA_IMAGE_REGEX = /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/;

export function isSafeProfilePictureValue(value: string): boolean {
  const trimmed = value.trim();
  if (SAFE_DATA_IMAGE_REGEX.test(trimmed)) {
    return trimmed.length <= MAX_PROFILE_PICTURE_CHARS;
  }
  if (trimmed.length > 512) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export const CustomClaimKeySchema = z
  .string()
  .trim()
  .min(1)
  .max(48)
  .regex(/^[a-z0-9_]+$/, 'Custom claim keys must use lowercase letters, digits, or underscores')
  .refine(
    (key) => !FORBIDDEN_CLAIM_KEY_PATTERN.test(key),
    'Passwords, seeds, and private keys cannot be stored as identity claims',
  );

export const StandardClaimKeySchema = z.enum(STANDARD_CLAIM_KEYS);

export const ClaimKeySchema = z
  .string()
  .trim()
  .min(1)
  .max(48)
  .refine(
    (key) => !FORBIDDEN_CLAIM_KEY_PATTERN.test(key),
    'Passwords, seeds, and private keys cannot be stored as identity claims',
  )
  .refine(
    (key) =>
      (STANDARD_CLAIM_KEYS as readonly string[]).includes(key) || /^[a-z0-9_]+$/.test(key),
    'Invalid claim key format',
  );

export const ProfileClaimsSchema = z
  .object({
    username: z.string().trim().min(1).max(64).optional(),
    email: z.string().trim().email().max(128).optional(),
    full_name: z.string().trim().min(1).max(128).optional(),
    profile_picture: z
      .string()
      .trim()
      .max(MAX_PROFILE_PICTURE_CHARS)
      .refine(
        isSafeProfilePictureValue,
        'Profile picture must be an https:// URL or a PNG/JPEG/WebP image under 64 KB',
      )
      .optional(),
    phone: z.string().trim().min(4).max(32).optional(),
    date_of_birth: z
      .string()
      .trim()
      .regex(/^\d{4}-\d{2}-\d{2}$/, 'Date of birth must be YYYY-MM-DD')
      .optional(),
    country: z.string().trim().min(2).max(64).optional(),
    custom: z.record(CustomClaimKeySchema, z.string().trim().min(1).max(256)).optional(),
  })
  .strict();

export type ProfileClaims = z.infer<typeof ProfileClaimsSchema>;

export type DisclosedClaims = Record<string, string>;

export function isStandardClaimKey(key: string): key is StandardClaimKey {
  return (STANDARD_CLAIM_KEYS as readonly string[]).includes(key);
}

/**
 * Sets or updates a single claim on a profile claims object and returns a validated copy.
 */
export function setProfileClaim(
  existing: ProfileClaims,
  rawKey: string,
  rawValue: string,
): ProfileClaims {
  const key = ClaimKeySchema.parse(rawKey);
  const value = rawValue.trim();
  if (!value) {
    throw new Error('Claim value cannot be empty');
  }

  if (isStandardClaimKey(key)) {
    return ProfileClaimsSchema.parse({
      ...existing,
      [key]: value,
    });
  }

  const nextCustom = { ...(existing.custom ?? {}), [key]: value };
  return ProfileClaimsSchema.parse({
    ...existing,
    custom: nextCustom,
  });
}

/**
 * Removes a standard or custom claim key from a profile claims object.
 */
export function deleteProfileClaim(existing: ProfileClaims, rawKey: string): ProfileClaims {
  const key = ClaimKeySchema.parse(rawKey);

  if (isStandardClaimKey(key)) {
    const copy = { ...existing };
    delete copy[key];
    return ProfileClaimsSchema.parse(copy);
  }

  if (!existing.custom || !(key in existing.custom)) {
    return ProfileClaimsSchema.parse(existing);
  }

  const nextCustom = { ...existing.custom };
  delete nextCustom[key];
  const copy = { ...existing };
  if (Object.keys(nextCustom).length === 0) {
    delete copy.custom;
  } else {
    copy.custom = nextCustom;
  }
  return ProfileClaimsSchema.parse(copy);
}

/**
 * Flattens standard and custom claims into a single read-only key/value map.
 */
export function flattenProfileClaims(claims: ProfileClaims): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of STANDARD_CLAIM_KEYS) {
    const val = claims[key];
    if (typeof val === 'string' && val.length > 0) {
      out[key] = val;
    }
  }
  if (claims.custom) {
    for (const [k, v] of Object.entries(claims.custom)) {
      if (v.length > 0) {
        out[k] = v;
      }
    }
  }
  return out;
}

/**
 * Filters profile claims strictly to the subset explicitly requested and approved by the user.
 * Never discloses claims automatically simply because they exist in the profile.
 */
export function selectDisclosedClaims(
  claims: ProfileClaims,
  requestedClaims: readonly string[],
  approvedClaims: readonly string[],
): DisclosedClaims {
  const requestedSet = new Set(requestedClaims);
  const approvedSet = new Set(approvedClaims);
  const flat = flattenProfileClaims(claims);
  const disclosed: DisclosedClaims = {};

  for (const key of approvedSet) {
    if (!requestedSet.has(key)) {
      continue;
    }
    const val = flat[key];
    if (val !== undefined) {
      disclosed[key] = val;
    }
  }

  return disclosed;
}
