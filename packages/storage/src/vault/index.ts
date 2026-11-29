import {
  type Argon2Params,
  type EncryptedVault,
  EncryptedVaultSchema,
  type OriginPublicIdentity,
  base64UrlDecode,
  base64UrlEncode,
  bytesToUtf8,
  canonicalizeOrigin,
  decryptVault,
  deriveOriginPublicIdentity,
  deriveProfilePublicIdentity,
  deriveRootPublicIdentity,
  encryptVault,
  generateStrongPassword,
  isValidMnemonic,
  mnemonicToMasterSeed,
  randomBytes,
  signWithRootKey,
  utf8ToBytes,
  zeroize,
} from '@sauth/crypto';
import {
  type ConsentClaimRow,
  type PermissionAuditEntry,
  type SitePermission,
  buildConsentClaimRows,
  deleteProfileClaim,
  selectDisclosedClaims,
  setProfileClaim,
} from '@sauth/identity';
import {
  type Sap1SignedPresentation,
  createSignedPresentation,
} from '@sauth/protocol';
import { z } from 'zod';
import {
  type EncryptedPayload,
  EncryptedPayloadSchema,
  type ProfileKind,
  ProfileKindSchema,
  type PublicProfileSummary,
  type StorageBackend,
  type VaultPayload,
  VaultPayloadSchema,
  type WalletPublicSummary,
} from '../types';

const WRAPPED_KEY_STORAGE_KEY = 'sauth.vault.wrappedKey.v1';
const ENCRYPTED_PAYLOAD_STORAGE_KEY = 'sauth.vault.payload.v1';
const SESSION_STATE_STORAGE_KEY = 'sauth.vault.session.v1';
const PAYLOAD_AAD = utf8ToBytes('sauth-vault-payload-v1');
const MAX_PERMISSION_HISTORY = 200;

const SessionStateSchema = z.object({
  vaultKeyBase64: z.string().min(32),
  payload: VaultPayloadSchema,
  lastActivityAt: z.number().int().nonnegative(),
});

type SessionState = z.infer<typeof SessionStateSchema>;

export interface VaultManagerOptions {
  persistentStore: StorageBackend;
  sessionStore: StorageBackend;
  kdfParams?: Partial<Argon2Params>;
  now?: () => number;
}

export interface ConsentPreparation {
  canonicalOrigin: string;
  selectedProfileId: string;
  existingPermission: SitePermission | null;
  claimRows: ConsentClaimRow[];
  originIdentity: OriginPublicIdentity;
}

export interface RecordConsentInput {
  origin: string;
  profileId: string;
  requestedClaims: string[];
  approvedClaims: string[];
  persistent: boolean;
  decision: 'approved' | 'rejected';
}

export interface RecordConsentResult {
  canonicalOrigin: string;
  decision: 'approved' | 'rejected';
  disclosedClaims: Record<string, string>;
  summary: WalletPublicSummary;
}

export type AutofillFieldName = 'full_name' | 'username' | 'email' | 'password';

export interface AutofillPreparation {
  canonicalOrigin: string;
  selectedProfileId: string;
  hasSavedPassword: boolean;
  availableFields: {
    full_name: string | null;
    username: string | null;
    email: string | null;
    passwordSource: 'site' | 'profile' | 'generate';
  };
}

export interface ApproveAutofillInput {
  origin: string;
  profileId: string;
  selectedFields: AutofillFieldName[];
  generateNewPassword?: boolean;
}

export interface ApproveAutofillResult {
  canonicalOrigin: string;
  fields: Partial<Record<AutofillFieldName, string>>;
  generatedNewPassword: boolean;
}

async function encryptPayloadWithVaultKey(
  payload: VaultPayload,
  vaultKey: Uint8Array,
): Promise<EncryptedPayload> {
  const iv = randomBytes(12);
  const key = await crypto.subtle.importKey(
    'raw',
    new Uint8Array(vaultKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const plaintext = utf8ToBytes(JSON.stringify(payload));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: new Uint8Array(iv), additionalData: new Uint8Array(PAYLOAD_AAD) },
    key,
    new Uint8Array(plaintext),
  );
  zeroize(plaintext);
  return {
    version: 1,
    iv: base64UrlEncode(iv),
    ciphertext: base64UrlEncode(new Uint8Array(encrypted)),
  };
}

async function decryptPayloadWithVaultKey(
  envelope: EncryptedPayload,
  vaultKey: Uint8Array,
): Promise<VaultPayload> {
  const parsed = EncryptedPayloadSchema.parse(envelope);
  const iv = base64UrlDecode(parsed.iv);
  const ciphertext = base64UrlDecode(parsed.ciphertext);
  const key = await crypto.subtle.importKey(
    'raw',
    new Uint8Array(vaultKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: new Uint8Array(iv), additionalData: new Uint8Array(PAYLOAD_AAD) },
    key,
    new Uint8Array(ciphertext),
  );
  const raw = new Uint8Array(decrypted);
  try {
    return VaultPayloadSchema.parse(JSON.parse(bytesToUtf8(raw)));
  } finally {
    zeroize(raw);
  }
}

function validatePassword(password: string): void {
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('Vault password must be at least 8 characters');
  }
}

function buildDefaultProfiles(createdAt: string) {
  return [
    { id: 'personal', index: 0, name: 'Personal', kind: 'personal' as const, claims: {}, createdAt },
    {
      id: 'professional',
      index: 1,
      name: 'Professional',
      kind: 'professional' as const,
      claims: {},
      createdAt,
    },
    {
      id: 'anonymous',
      index: 2,
      name: 'Anonymous',
      kind: 'anonymous' as const,
      claims: {},
      createdAt,
    },
  ];
}

function appendAuditEntry(
  history: PermissionAuditEntry[],
  entry: Omit<PermissionAuditEntry, 'id'>,
): PermissionAuditEntry[] {
  const id = `${entry.timestamp}-${base64UrlEncode(randomBytes(6))}`;
  return [{ ...entry, id }, ...history].slice(0, MAX_PERMISSION_HISTORY);
}

export class VaultManager {
  private readonly persistentStore: StorageBackend;
  private readonly sessionStore: StorageBackend;
  private readonly kdfParams: Partial<Argon2Params>;
  private readonly now: () => number;

  constructor(options: VaultManagerOptions) {
    this.persistentStore = options.persistentStore;
    this.sessionStore = options.sessionStore;
    this.kdfParams = options.kdfParams ?? {};
    this.now = options.now ?? (() => Date.now());
  }

  async isInitialized(): Promise<boolean> {
    const wrapped = await this.persistentStore.get<EncryptedVault>(WRAPPED_KEY_STORAGE_KEY);
    const payload = await this.persistentStore.get<EncryptedPayload>(ENCRYPTED_PAYLOAD_STORAGE_KEY);
    return Boolean(wrapped && payload);
  }

  /**
   * Initializes a brand-new or restored wallet from a validated BIP-39 mnemonic.
   * Never persists the mnemonic or password in plaintext.
   */
  async initializeWallet(
    mnemonic: string,
    password: string,
    autoLockMinutes = 15,
  ): Promise<WalletPublicSummary> {
    validatePassword(password);
    if (!isValidMnemonic(mnemonic)) {
      throw new Error('Invalid BIP-39 recovery phrase');
    }

    const masterSeed = await mnemonicToMasterSeed(mnemonic);
    const vaultKey = randomBytes(32);

    try {
      const nowIso = new Date(this.now()).toISOString();
      const payload: VaultPayload = {
        version: 1,
        masterSeedBase64: base64UrlEncode(masterSeed),
        nextProfileIndex: 3,
        activeProfileId: 'personal',
        profiles: buildDefaultProfiles(nowIso),
        sitePermissions: {},
        permissionHistory: [],
        legacyCredentials: {},
        autoLockMinutes: z.number().int().min(1).max(240).parse(autoLockMinutes),
      };

      const wrappedKey = await encryptVault(vaultKey, password, this.kdfParams);
      const encryptedPayload = await encryptPayloadWithVaultKey(payload, vaultKey);

      await this.persistentStore.set(WRAPPED_KEY_STORAGE_KEY, wrappedKey);
      await this.persistentStore.set(ENCRYPTED_PAYLOAD_STORAGE_KEY, encryptedPayload);

      const session: SessionState = {
        vaultKeyBase64: base64UrlEncode(vaultKey),
        payload,
        lastActivityAt: this.now(),
      };
      await this.sessionStore.set(SESSION_STATE_STORAGE_KEY, session);

      return this.toPublicSummary(true, session);
    } finally {
      zeroize(masterSeed);
      zeroize(vaultKey);
    }
  }

  async unlock(password: string): Promise<WalletPublicSummary> {
    if (!password) {
      throw new Error('Password is required');
    }

    const wrappedRaw = await this.persistentStore.get<unknown>(WRAPPED_KEY_STORAGE_KEY);
    const payloadRaw = await this.persistentStore.get<unknown>(ENCRYPTED_PAYLOAD_STORAGE_KEY);
    if (!wrappedRaw || !payloadRaw) {
      throw new Error('Wallet is not initialized');
    }

    const wrappedKey = EncryptedVaultSchema.parse(wrappedRaw);
    const encryptedPayload = EncryptedPayloadSchema.parse(payloadRaw);
    const vaultKey = await decryptVault(wrappedKey, password);

    try {
      const payload = await decryptPayloadWithVaultKey(encryptedPayload, vaultKey);
      const session: SessionState = {
        vaultKeyBase64: base64UrlEncode(vaultKey),
        payload,
        lastActivityAt: this.now(),
      };
      await this.sessionStore.set(SESSION_STATE_STORAGE_KEY, session);
      return this.toPublicSummary(true, session);
    } finally {
      zeroize(vaultKey);
    }
  }

  async lock(): Promise<void> {
    await this.sessionStore.remove(SESSION_STATE_STORAGE_KEY);
  }

  async checkAutoLock(): Promise<boolean> {
    const raw = await this.sessionStore.get<unknown>(SESSION_STATE_STORAGE_KEY);
    if (!raw) {
      return true;
    }
    const parsed = SessionStateSchema.safeParse(raw);
    if (!parsed.success) {
      await this.lock();
      return true;
    }
    const elapsedMs = this.now() - parsed.data.lastActivityAt;
    const limitMs = parsed.data.payload.autoLockMinutes * 60_000;
    if (elapsedMs >= limitMs) {
      await this.lock();
      return true;
    }
    return false;
  }

  async getPublicSummary(): Promise<WalletPublicSummary> {
    const initialized = await this.isInitialized();
    if (!initialized) {
      return {
        initialized: false,
        unlocked: false,
        activeProfileId: null,
        autoLockMinutes: 15,
        lastActivityAt: null,
        profiles: [],
        sitePermissions: [],
        permissionHistory: [],
      };
    }

    const session = await this.getActiveSession(false);
    if (!session) {
      return {
        initialized: true,
        unlocked: false,
        activeProfileId: null,
        autoLockMinutes: 15,
        lastActivityAt: null,
        profiles: [],
        sitePermissions: [],
        permissionHistory: [],
      };
    }

    return this.toPublicSummary(true, session);
  }

  async createProfile(name: string, kind: ProfileKind = 'custom'): Promise<WalletPublicSummary> {
    const cleanName = z.string().trim().min(1).max(64).parse(name);
    const parsedKind = ProfileKindSchema.parse(kind);
    const session = await this.requireActiveSession();

    const index = session.payload.nextProfileIndex;
    const slug =
      cleanName
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '') || 'identity';
    const id = `${slug}-${index}`;

    const updatedPayload: VaultPayload = {
      ...session.payload,
      nextProfileIndex: index + 1,
      activeProfileId: id,
      profiles: [
        ...session.payload.profiles,
        {
          id,
          index,
          name: cleanName,
          kind: parsedKind,
          claims: {},
          createdAt: new Date(this.now()).toISOString(),
        },
      ],
    };

    const nextSession = await this.saveUpdatedPayload(session.vaultKeyBase64, updatedPayload);
    return this.toPublicSummary(true, nextSession);
  }

  async switchProfile(profileId: string): Promise<WalletPublicSummary> {
    const session = await this.requireActiveSession();
    const exists = session.payload.profiles.some((p) => p.id === profileId);
    if (!exists) {
      throw new Error(`Profile not found: ${profileId}`);
    }

    const updatedPayload: VaultPayload = {
      ...session.payload,
      activeProfileId: profileId,
    };
    const nextSession = await this.saveUpdatedPayload(session.vaultKeyBase64, updatedPayload);
    return this.toPublicSummary(true, nextSession);
  }

  async setClaim(profileId: string, key: string, value: string): Promise<WalletPublicSummary> {
    const session = await this.requireActiveSession();
    const idx = session.payload.profiles.findIndex((p) => p.id === profileId);
    if (idx === -1) {
      throw new Error(`Profile not found: ${profileId}`);
    }

    const current = session.payload.profiles[idx]!;
    const updatedClaims = setProfileClaim(current.claims, key, value);
    const updatedProfiles = session.payload.profiles.map((p, i) =>
      i === idx ? { ...p, claims: updatedClaims } : p,
    );

    const nextSession = await this.saveUpdatedPayload(session.vaultKeyBase64, {
      ...session.payload,
      profiles: updatedProfiles,
    });
    return this.toPublicSummary(true, nextSession);
  }

  /**
   * Stores or clears a local-only legacy password for a profile inside the encrypted vault.
   * This value is strictly isolated from SAP-1 claims and never disclosed to websites.
   */
  async setLocalPassword(
    profileId: string,
    password: string | null,
  ): Promise<WalletPublicSummary> {
    const session = await this.requireActiveSession();
    const idx = session.payload.profiles.findIndex((p) => p.id === profileId);
    if (idx === -1) {
      throw new Error(`Profile not found: ${profileId}`);
    }

    const cleaned = password === null ? undefined : z.string().min(1).max(256).parse(password);
    const updatedProfiles = session.payload.profiles.map((p, i) => {
      if (i !== idx) return p;
      const copy = { ...p };
      if (cleaned === undefined) {
        delete copy.localPassword;
      } else {
        copy.localPassword = cleaned;
      }
      return copy;
    });

    const nextSession = await this.saveUpdatedPayload(session.vaultKeyBase64, {
      ...session.payload,
      profiles: updatedProfiles,
    });
    return this.toPublicSummary(true, nextSession);
  }

  async getLocalPassword(profileId: string): Promise<string | null> {
    const session = await this.requireActiveSession();
    const profile = session.payload.profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile not found: ${profileId}`);
    }
    return profile.localPassword ?? null;
  }

  async deleteClaim(profileId: string, key: string): Promise<WalletPublicSummary> {
    const session = await this.requireActiveSession();
    const idx = session.payload.profiles.findIndex((p) => p.id === profileId);
    if (idx === -1) {
      throw new Error(`Profile not found: ${profileId}`);
    }

    const current = session.payload.profiles[idx]!;
    const updatedClaims = deleteProfileClaim(current.claims, key);
    const updatedProfiles = session.payload.profiles.map((p, i) =>
      i === idx ? { ...p, claims: updatedClaims } : p,
    );

    const nextSession = await this.saveUpdatedPayload(session.vaultKeyBase64, {
      ...session.payload,
      profiles: updatedProfiles,
    });
    return this.toPublicSummary(true, nextSession);
  }

  async updateProfileClaims(
    profileId: string,
    updates: Record<string, string | null>,
  ): Promise<WalletPublicSummary> {
    const session = await this.requireActiveSession();
    const idx = session.payload.profiles.findIndex((p) => p.id === profileId);
    if (idx === -1) {
      throw new Error(`Profile not found: ${profileId}`);
    }

    let nextClaims = session.payload.profiles[idx]!.claims;
    for (const [key, value] of Object.entries(updates)) {
      if (value === null || value.trim() === '') {
        nextClaims = deleteProfileClaim(nextClaims, key);
      } else {
        nextClaims = setProfileClaim(nextClaims, key, value);
      }
    }

    const updatedProfiles = session.payload.profiles.map((p, i) =>
      i === idx ? { ...p, claims: nextClaims } : p,
    );

    const nextSession = await this.saveUpdatedPayload(session.vaultKeyBase64, {
      ...session.payload,
      profiles: updatedProfiles,
    });
    return this.toPublicSummary(true, nextSession);
  }

  async prepareConsent(
    origin: string,
    requestedClaims: readonly string[],
    overrideProfileId?: string,
  ): Promise<ConsentPreparation> {
    const session = await this.requireActiveSession();
    const canonicalOrigin = canonicalizeOrigin(origin);
    const existingPermission = session.payload.sitePermissions[canonicalOrigin] ?? null;

    const targetProfileId =
      overrideProfileId ?? existingPermission?.profileId ?? session.payload.activeProfileId;
    const profile = session.payload.profiles.find((p) => p.id === targetProfileId);
    if (!profile) {
      throw new Error(`Profile not found: ${targetProfileId}`);
    }

    const claimRows = buildConsentClaimRows(
      requestedClaims,
      profile.claims,
      existingPermission && existingPermission.profileId === profile.id
        ? existingPermission
        : undefined,
    );

    const masterSeed = base64UrlDecode(session.payload.masterSeedBase64);
    try {
      const originIdentity = deriveOriginPublicIdentity(masterSeed, profile.index, canonicalOrigin);
      return {
        canonicalOrigin,
        selectedProfileId: profile.id,
        existingPermission,
        claimRows,
        originIdentity,
      };
    } finally {
      zeroize(masterSeed);
    }
  }

  async recordConsentDecision(input: RecordConsentInput): Promise<RecordConsentResult> {
    const session = await this.requireActiveSession();
    const canonicalOrigin = canonicalizeOrigin(input.origin);
    const profile = session.payload.profiles.find((p) => p.id === input.profileId);
    if (!profile) {
      throw new Error(`Profile not found: ${input.profileId}`);
    }

    const timestamp = new Date(this.now()).toISOString();
    const disclosedClaims =
      input.decision === 'approved'
        ? selectDisclosedClaims(profile.claims, input.requestedClaims, input.approvedClaims)
        : {};
    const disclosedKeys = Object.keys(disclosedClaims);

    const nextSitePermissions = { ...session.payload.sitePermissions };
    if (input.decision === 'approved' && input.persistent) {
      const existing = nextSitePermissions[canonicalOrigin];
      nextSitePermissions[canonicalOrigin] = {
        canonicalOrigin,
        profileId: profile.id,
        approvedClaims: disclosedKeys,
        persistent: true,
        grantedAt: existing?.grantedAt ?? timestamp,
        updatedAt: timestamp,
        lastUsedAt: timestamp,
      };
    }

    const nextHistory = appendAuditEntry(session.payload.permissionHistory, {
      canonicalOrigin,
      profileId: profile.id,
      disclosedClaims: disclosedKeys,
      decision: input.decision,
      timestamp,
    });

    const nextSession = await this.saveUpdatedPayload(session.vaultKeyBase64, {
      ...session.payload,
      sitePermissions: nextSitePermissions,
      permissionHistory: nextHistory,
    });

    return {
      canonicalOrigin,
      decision: input.decision,
      disclosedClaims,
      summary: this.toPublicSummary(true, nextSession),
    };
  }

  async prepareAutofill(
    origin: string,
    overrideProfileId?: string,
  ): Promise<AutofillPreparation> {
    const session = await this.requireActiveSession();
    const canonicalOrigin = canonicalizeOrigin(origin);
    const targetProfileId = overrideProfileId ?? session.payload.activeProfileId;
    const profile = session.payload.profiles.find((p) => p.id === targetProfileId);
    if (!profile) {
      throw new Error(`Profile not found: ${targetProfileId}`);
    }

    const credKey = `${canonicalOrigin}::${profile.id}`;
    const siteCred = session.payload.legacyCredentials[credKey];
    const passwordSource: 'site' | 'profile' | 'generate' = siteCred
      ? 'site'
      : profile.localPassword
        ? 'profile'
        : 'generate';

    return {
      canonicalOrigin,
      selectedProfileId: profile.id,
      hasSavedPassword: Boolean(siteCred || profile.localPassword),
      availableFields: {
        full_name: profile.claims.full_name ?? null,
        username: profile.claims.username ?? null,
        email: profile.claims.email ?? null,
        passwordSource,
      },
    };
  }

  /**
   * Resolves user-approved registration/login autofill values for a non-SAuth legacy website.
   * Generates and saves a unique site password encrypted at rest when needed.
   */
  async approveAutofill(input: ApproveAutofillInput): Promise<ApproveAutofillResult> {
    const session = await this.requireActiveSession();
    const canonicalOrigin = canonicalizeOrigin(input.origin);
    const profile = session.payload.profiles.find((p) => p.id === input.profileId);
    if (!profile) {
      throw new Error(`Profile not found: ${input.profileId}`);
    }

    const selected = new Set(input.selectedFields);
    const fields: Partial<Record<AutofillFieldName, string>> = {};

    if (selected.has('full_name') && profile.claims.full_name) {
      fields.full_name = profile.claims.full_name;
    }
    if (selected.has('username') && profile.claims.username) {
      fields.username = profile.claims.username;
    }
    if (selected.has('email') && profile.claims.email) {
      fields.email = profile.claims.email;
    }

    let generatedNewPassword = false;

    if (selected.has('password')) {
      const credKey = `${canonicalOrigin}::${profile.id}`;
      const existingSite = session.payload.legacyCredentials[credKey];
      let passwordToFill: string;

      if (input.generateNewPassword) {
        passwordToFill = generateStrongPassword(20);
        generatedNewPassword = true;
      } else if (existingSite) {
        passwordToFill = existingSite.password;
      } else if (profile.localPassword) {
        passwordToFill = profile.localPassword;
      } else {
        passwordToFill = generateStrongPassword(20);
        generatedNewPassword = true;
      }

      fields.password = passwordToFill;

      if (generatedNewPassword || !existingSite) {
        const nextLegacy = {
          ...session.payload.legacyCredentials,
          [credKey]: {
            canonicalOrigin,
            profileId: profile.id,
            password: passwordToFill,
            updatedAt: new Date(this.now()).toISOString(),
          },
        };
        await this.saveUpdatedPayload(session.vaultKeyBase64, {
          ...session.payload,
          legacyCredentials: nextLegacy,
        });
      }
    }

    return {
      canonicalOrigin,
      fields,
      generatedNewPassword,
    };
  }

  async revokeSitePermission(origin: string): Promise<WalletPublicSummary> {
    const session = await this.requireActiveSession();
    const canonicalOrigin = canonicalizeOrigin(origin);
    const existing = session.payload.sitePermissions[canonicalOrigin];

    const nextSitePermissions = { ...session.payload.sitePermissions };
    delete nextSitePermissions[canonicalOrigin];

    const timestamp = new Date(this.now()).toISOString();
    const nextHistory = appendAuditEntry(session.payload.permissionHistory, {
      canonicalOrigin,
      profileId: existing?.profileId ?? session.payload.activeProfileId,
      disclosedClaims: [],
      decision: 'revoked',
      timestamp,
    });

    const nextSession = await this.saveUpdatedPayload(session.vaultKeyBase64, {
      ...session.payload,
      sitePermissions: nextSitePermissions,
      permissionHistory: nextHistory,
    });
    return this.toPublicSummary(true, nextSession);
  }

  async setAutoLockMinutes(minutes: number): Promise<WalletPublicSummary> {
    const parsedMinutes = z.number().int().min(1).max(240).parse(minutes);
    const session = await this.requireActiveSession();
    const updatedPayload: VaultPayload = {
      ...session.payload,
      autoLockMinutes: parsedMinutes,
    };
    const nextSession = await this.saveUpdatedPayload(session.vaultKeyBase64, updatedPayload);
    return this.toPublicSummary(true, nextSession);
  }

  async getOriginPublicIdentity(origin: string, profileId?: string): Promise<OriginPublicIdentity> {
    const session = await this.requireActiveSession();
    const targetId = profileId ?? session.payload.activeProfileId;
    const profile = session.payload.profiles.find((p) => p.id === targetId);
    if (!profile) {
      throw new Error(`Profile not found: ${targetId}`);
    }

    const masterSeed = base64UrlDecode(session.payload.masterSeedBase64);
    try {
      return deriveOriginPublicIdentity(masterSeed, profile.index, origin);
    } finally {
      zeroize(masterSeed);
    }
  }

  /**
   * Returns the root identity public key (`m/44'/501'/0'/0'`) for optional Solana registry operations.
   * Never exposed automatically to websites.
   */
  async getRootPublicKeyBytes(): Promise<Uint8Array> {
    const session = await this.requireActiveSession();
    const masterSeed = base64UrlDecode(session.payload.masterSeedBase64);
    try {
      return deriveRootPublicIdentity(masterSeed).publicKey;
    } finally {
      zeroize(masterSeed);
    }
  }

  /**
   * Signs a serialized Solana transaction message using the root identity key inside the vault boundary.
   */
  async signRootTransactionMessage(
    messageBytes: Uint8Array,
  ): Promise<{ signature: Uint8Array; publicKey: Uint8Array }> {
    const session = await this.requireActiveSession();
    const masterSeed = base64UrlDecode(session.payload.masterSeedBase64);
    try {
      return signWithRootKey(masterSeed, messageBytes);
    } finally {
      zeroize(masterSeed);
    }
  }

  /**
   * Records explicit user consent and creates a signed SAP-1 presentation inside the vault boundary.
   * Never exposes masterSeed or derived private keys outside the boundary.
   */
  async approveAndSignSap1Presentation(input: {
    origin: string;
    profileId: string;
    nonce: string;
    requestedClaims: string[];
    approvedClaims: string[];
    persistent: boolean;
    issuedAt: number;
    expiresAt: number;
  }): Promise<{ presentation: Sap1SignedPresentation; summary: WalletPublicSummary }> {
    const consentResult = await this.recordConsentDecision({
      origin: input.origin,
      profileId: input.profileId,
      requestedClaims: input.requestedClaims,
      approvedClaims: input.approvedClaims,
      persistent: input.persistent,
      decision: 'approved',
    });

    const session = await this.requireActiveSession();
    const profile = session.payload.profiles.find((p) => p.id === input.profileId);
    if (!profile) {
      throw new Error(`Profile not found: ${input.profileId}`);
    }

    const masterSeed = base64UrlDecode(session.payload.masterSeedBase64);
    try {
      const presentation = createSignedPresentation({
        masterSeed,
        profileIndex: profile.index,
        origin: consentResult.canonicalOrigin,
        nonce: input.nonce,
        disclosedClaims: consentResult.disclosedClaims,
        issuedAt: Math.floor(this.now() / 1000),
        expiresAt: input.expiresAt,
      });

      return { presentation, summary: consentResult.summary };
    } finally {
      zeroize(masterSeed);
    }
  }

  private async getActiveSession(touchActivity: boolean): Promise<SessionState | null> {
    const locked = await this.checkAutoLock();
    if (locked) {
      return null;
    }
    const raw = await this.sessionStore.get<unknown>(SESSION_STATE_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const session = SessionStateSchema.parse(raw);
    if (touchActivity) {
      const refreshed: SessionState = {
        ...session,
        lastActivityAt: this.now(),
      };
      await this.sessionStore.set(SESSION_STATE_STORAGE_KEY, refreshed);
      return refreshed;
    }
    return session;
  }

  private async requireActiveSession(): Promise<SessionState> {
    const session = await this.getActiveSession(true);
    if (!session) {
      throw new Error('Wallet is locked');
    }
    return session;
  }

  private async saveUpdatedPayload(
    vaultKeyBase64: string,
    payload: VaultPayload,
  ): Promise<SessionState> {
    const vaultKey = base64UrlDecode(vaultKeyBase64);
    try {
      const encryptedPayload = await encryptPayloadWithVaultKey(payload, vaultKey);
      await this.persistentStore.set(ENCRYPTED_PAYLOAD_STORAGE_KEY, encryptedPayload);
      const nextSession: SessionState = {
        vaultKeyBase64,
        payload,
        lastActivityAt: this.now(),
      };
      await this.sessionStore.set(SESSION_STATE_STORAGE_KEY, nextSession);
      return nextSession;
    } finally {
      zeroize(vaultKey);
    }
  }

  private toPublicSummary(initialized: boolean, session: SessionState): WalletPublicSummary {
    const masterSeed = base64UrlDecode(session.payload.masterSeedBase64);
    try {
      const profiles: PublicProfileSummary[] = session.payload.profiles.map((profile) => {
        const pub = deriveProfilePublicIdentity(masterSeed, profile.index);
        return {
          id: profile.id,
          index: profile.index,
          name: profile.name,
          kind: profile.kind,
          did: pub.did,
          publicKeyBase64Url: pub.publicKeyBase64Url,
          claims: profile.claims,
          hasLocalPassword: Boolean(profile.localPassword),
          createdAt: profile.createdAt,
        };
      });

      const sitePermissions = Object.values(session.payload.sitePermissions).sort((a, b) =>
        b.lastUsedAt.localeCompare(a.lastUsedAt),
      );

      return {
        initialized,
        unlocked: true,
        activeProfileId: session.payload.activeProfileId,
        autoLockMinutes: session.payload.autoLockMinutes,
        lastActivityAt: session.lastActivityAt,
        profiles,
        sitePermissions,
        permissionHistory: session.payload.permissionHistory,
      };
    } finally {
      zeroize(masterSeed);
    }
  }
}
