import {
  type Argon2Params,
  type EncryptedVault,
  EncryptedVaultSchema,
  base64UrlDecode,
  base64UrlEncode,
  bytesToUtf8,
  decryptVault,
  deriveOriginPublicIdentity,
  deriveProfilePublicIdentity,
  encryptVault,
  isValidMnemonic,
  mnemonicToMasterSeed,
  randomBytes,
  utf8ToBytes,
  zeroize,
  type OriginPublicIdentity,
} from '@sauth/crypto';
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
    { id: 'personal', index: 0, name: 'Personal', kind: 'personal' as const, createdAt },
    { id: 'professional', index: 1, name: 'Professional', kind: 'professional' as const, createdAt },
    { id: 'anonymous', index: 2, name: 'Anonymous', kind: 'anonymous' as const, createdAt },
  ];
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
      };
    }

    return this.toPublicSummary(true, session);
  }

  async createProfile(name: string, kind: ProfileKind = 'custom'): Promise<WalletPublicSummary> {
    const cleanName = z.string().trim().min(1).max(64).parse(name);
    const parsedKind = ProfileKindSchema.parse(kind);
    const session = await this.requireActiveSession();

    const index = session.payload.nextProfileIndex;
    const slug = cleanName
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
          createdAt: profile.createdAt,
        };
      });

      return {
        initialized,
        unlocked: true,
        activeProfileId: session.payload.activeProfileId,
        autoLockMinutes: session.payload.autoLockMinutes,
        lastActivityAt: session.lastActivityAt,
        profiles,
      };
    } finally {
      zeroize(masterSeed);
    }
  }
}
