import { createMnemonic } from '@sauth/crypto';
import { describe, expect, it } from 'vitest';
import { MemoryStorageBackend, VaultManager } from '../src';

const TEST_KDF = { m: 1024, t: 1, p: 1, dkLen: 32 as const };

describe('VaultManager', () => {
  it('initializes encrypted wallet with 3 default profiles without storing plaintext secrets', async () => {
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({ persistentStore, sessionStore, kdfParams: TEST_KDF });

    expect(await vault.isInitialized()).toBe(false);

    const mnemonic = createMnemonic(128);
    const summary = await vault.initializeWallet(mnemonic, 'vault-pass-123');

    expect(summary.initialized).toBe(true);
    expect(summary.unlocked).toBe(true);
    expect(summary.activeProfileId).toBe('personal');
    expect(summary.profiles.map((p) => p.name)).toEqual(['Personal', 'Professional', 'Anonymous']);
    expect(new Set(summary.profiles.map((p) => p.did)).size).toBe(3);

    // Ensure mnemonic and password do not appear in persistent encrypted entries
    const wrapped = await persistentStore.get('sauth.vault.wrappedKey.v1');
    const payload = await persistentStore.get('sauth.vault.payload.v1');
    const serialized = JSON.stringify({ wrapped, payload });
    expect(serialized).not.toContain(mnemonic.split(' ')[0]!);
    expect(serialized).not.toContain('vault-pass-123');
  });

  it('locks, rejects wrong password, and unlocks with right password', async () => {
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({ persistentStore, sessionStore, kdfParams: TEST_KDF });

    await vault.initializeWallet(createMnemonic(128), 'super-secret-pass');
    await vault.lock();

    const lockedSummary = await vault.getPublicSummary();
    expect(lockedSummary.initialized).toBe(true);
    expect(lockedSummary.unlocked).toBe(false);
    expect(lockedSummary.profiles).toEqual([]);

    await expect(vault.unlock('wrong-pass')).rejects.toThrow();
    await expect(vault.createProfile('Gaming')).rejects.toThrow('Wallet is locked');

    const unlocked = await vault.unlock('super-secret-pass');
    expect(unlocked.unlocked).toBe(true);
    expect(unlocked.profiles).toHaveLength(3);
  });

  it('auto-locks after configured inactivity timeout', async () => {
    let clock = 1_000_000;
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({
      persistentStore,
      sessionStore,
      kdfParams: TEST_KDF,
      now: () => clock,
    });

    await vault.initializeWallet(createMnemonic(128), 'vault-pass-123', 5);
    expect((await vault.getPublicSummary()).unlocked).toBe(true);

    clock += 4 * 60_000;
    expect(await vault.checkAutoLock()).toBe(false);

    clock += 60_000;
    expect(await vault.checkAutoLock()).toBe(true);
    expect((await vault.getPublicSummary()).unlocked).toBe(false);
  });

  it('creates and switches profiles and persists across lock/unlock', async () => {
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({ persistentStore, sessionStore, kdfParams: TEST_KDF });

    await vault.initializeWallet(createMnemonic(128), 'vault-pass-123');
    const created = await vault.createProfile('Gaming', 'custom');
    expect(created.profiles).toHaveLength(4);
    expect(created.activeProfileId).toBe('gaming-3');

    const switched = await vault.switchProfile('anonymous');
    expect(switched.activeProfileId).toBe('anonymous');

    await vault.lock();
    const unlocked = await vault.unlock('vault-pass-123');
    expect(unlocked.activeProfileId).toBe('anonymous');
    expect(unlocked.profiles.map((p) => p.name)).toEqual([
      'Personal',
      'Professional',
      'Anonymous',
      'Gaming',
    ]);
  });

  it('derives unlinkable per-origin keys and restores identical hierarchy from mnemonic', async () => {
    const mnemonic = createMnemonic(128);
    const v1 = new VaultManager({
      persistentStore: new MemoryStorageBackend(),
      sessionStore: new MemoryStorageBackend(),
      kdfParams: TEST_KDF,
    });
    const s1 = await v1.initializeWallet(mnemonic, 'pass-one-123');
    const siteA1 = await v1.getOriginPublicIdentity('https://alpha.example');
    const siteB1 = await v1.getOriginPublicIdentity('https://beta.example');

    expect(siteA1.did).not.toBe(siteB1.did);

    // Restore on fresh device
    const v2 = new VaultManager({
      persistentStore: new MemoryStorageBackend(),
      sessionStore: new MemoryStorageBackend(),
      kdfParams: TEST_KDF,
    });
    const s2 = await v2.initializeWallet(mnemonic, 'different-pass-456');
    const siteA2 = await v2.getOriginPublicIdentity('https://alpha.example');

    expect(s2.profiles.map((p) => p.did)).toEqual(s1.profiles.map((p) => p.did));
    expect(siteA2.did).toBe(siteA1.did);
  });
});
