import { describe, expect, it } from 'vitest';
import {
  bytesToUtf8,
  decryptVault,
  encryptVault,
  utf8ToBytes,
} from '../src';

const TEST_KDF_PARAMS = { m: 1024, t: 1, p: 1, dkLen: 32 as const };

describe('vault encryption (Argon2id + AES-256-GCM)', () => {
  it('encrypts and decrypts vault data cleanly', async () => {
    const payload = utf8ToBytes(JSON.stringify({ secret: 'sauth-master-seed', count: 3 }));
    const encrypted = await encryptVault(payload, 'correct-horse-battery-staple', TEST_KDF_PARAMS);

    expect(encrypted.version).toBe(1);
    expect(encrypted.kdf).toBe('argon2id');

    const decrypted = await decryptVault(encrypted, 'correct-horse-battery-staple');
    expect(bytesToUtf8(decrypted)).toBe(bytesToUtf8(payload));
  });

  it('encrypts with production default Argon2id parameters (32 MiB)', async () => {
    const payload = utf8ToBytes('production-kdf-check');
    const encrypted = await encryptVault(payload, 'strong-vault-passphrase');
    expect(encrypted.kdfParams).toEqual({ m: 32768, t: 2, p: 1, dkLen: 32 });

    const decrypted = await decryptVault(encrypted, 'strong-vault-passphrase');
    expect(bytesToUtf8(decrypted)).toBe('production-kdf-check');
  }, 15_000);

  it('rejects wrong password and tampered ciphertext', async () => {
    const encrypted = await encryptVault(
      utf8ToBytes('sensitive-vault-data'),
      'vault-pass-123',
      TEST_KDF_PARAMS,
    );

    await expect(decryptVault(encrypted, 'wrong-password')).rejects.toThrow();

    const tampered = {
      ...encrypted,
      ciphertext:
        encrypted.ciphertext.slice(0, -2) +
        (encrypted.ciphertext.endsWith('AA') ? 'BB' : 'AA'),
    };
    await expect(decryptVault(tampered, 'vault-pass-123')).rejects.toThrow();
  });
});
