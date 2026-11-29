import { argon2idAsync } from '@noble/hashes/argon2.js';
import { z } from 'zod';
import { base64UrlDecode, base64UrlEncode, randomBytes, utf8ToBytes, zeroize } from '../encoding';

const VAULT_AAD = utf8ToBytes('sauth-vault-v1');

export const Argon2ParamsSchema = z.object({
  m: z.number().int().min(8).max(1_048_576),
  t: z.number().int().min(1).max(32),
  p: z.number().int().min(1).max(16),
  dkLen: z.literal(32),
});

export type Argon2Params = z.infer<typeof Argon2ParamsSchema>;

export const DEFAULT_ARGON2_PARAMS: Argon2Params = {
  m: 32_768, // 32 MiB
  t: 2,
  p: 1,
  dkLen: 32,
};

export const EncryptedVaultSchema = z.object({
  version: z.literal(1),
  kdf: z.literal('argon2id'),
  kdfParams: Argon2ParamsSchema,
  salt: z.string().min(16),
  iv: z.string().min(12),
  ciphertext: z.string().min(16),
});

export type EncryptedVault = z.infer<typeof EncryptedVaultSchema>;

async function importAesGcmKey(rawKey: Uint8Array, usage: KeyUsage[]): Promise<CryptoKey> {
  const keyCopy = new Uint8Array(rawKey);
  return crypto.subtle.importKey('raw', keyCopy, { name: 'AES-GCM', length: 256 }, false, usage);
}

/**
 * Encrypts raw vault bytes using an Argon2id-derived key and AES-256-GCM.
 */
export async function encryptVault(
  plaintext: Uint8Array,
  password: string,
  params: Partial<Argon2Params> = {},
): Promise<EncryptedVault> {
  if (!password) {
    throw new Error('Vault password cannot be empty');
  }

  const kdfParams = Argon2ParamsSchema.parse({
    ...DEFAULT_ARGON2_PARAMS,
    ...params,
    dkLen: 32,
  });

  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const passwordBytes = utf8ToBytes(password);

  let derivedKey: Uint8Array | undefined;
  try {
    derivedKey = await argon2idAsync(passwordBytes, salt, kdfParams);
    const aesKey = await importAesGcmKey(derivedKey, ['encrypt']);
    const ptCopy = new Uint8Array(plaintext);
    const encrypted = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: new Uint8Array(iv), additionalData: new Uint8Array(VAULT_AAD) },
      aesKey,
      ptCopy,
    );

    return {
      version: 1,
      kdf: 'argon2id',
      kdfParams,
      salt: base64UrlEncode(salt),
      iv: base64UrlEncode(iv),
      ciphertext: base64UrlEncode(new Uint8Array(encrypted)),
    };
  } finally {
    zeroize(passwordBytes);
    zeroize(derivedKey);
  }
}

/**
 * Decrypts an encrypted vault envelope using the user's unlock password.
 */
export async function decryptVault(
  envelope: EncryptedVault,
  password: string,
): Promise<Uint8Array> {
  if (!password) {
    throw new Error('Vault password cannot be empty');
  }

  const parsed = EncryptedVaultSchema.parse(envelope);
  const salt = base64UrlDecode(parsed.salt);
  const iv = base64UrlDecode(parsed.iv);
  const ciphertext = base64UrlDecode(parsed.ciphertext);
  const passwordBytes = utf8ToBytes(password);

  let derivedKey: Uint8Array | undefined;
  try {
    derivedKey = await argon2idAsync(passwordBytes, salt, parsed.kdfParams);
    const aesKey = await importAesGcmKey(derivedKey, ['decrypt']);
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(iv), additionalData: new Uint8Array(VAULT_AAD) },
      aesKey,
      new Uint8Array(ciphertext),
    );
    return new Uint8Array(decrypted);
  } finally {
    zeroize(passwordBytes);
    zeroize(derivedKey);
  }
}
