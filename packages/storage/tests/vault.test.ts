import { createMnemonic, verifySignature } from '@sauth/crypto';
import { InMemoryNonceStore, createAuthRequest, verifySap1Presentation } from '@sauth/protocol';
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

  it('adds, edits, and deletes profile claims inside encrypted vault', async () => {
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({ persistentStore, sessionStore, kdfParams: TEST_KDF });

    await vault.initializeWallet(createMnemonic(128), 'vault-pass-123');
    await vault.setClaim('personal', 'username', 'aldrid');
    await vault.setClaim('personal', 'email', 'aldrid@example.com');
    const summary = await vault.setClaim('personal', 'github', 'Aru-D-Rizz');

    const personal = summary.profiles.find((p) => p.id === 'personal');
    expect(personal?.claims).toEqual({
      username: 'aldrid',
      email: 'aldrid@example.com',
      custom: { github: 'Aru-D-Rizz' },
    });

    // Ensure claims are encrypted at rest
    const rawPayload = JSON.stringify(await persistentStore.get('sauth.vault.payload.v1'));
    expect(rawPayload).not.toContain('aldrid@example.com');

    await vault.deleteClaim('personal', 'email');
    await vault.lock();
    const unlocked = await vault.unlock('vault-pass-123');
    expect(unlocked.profiles.find((p) => p.id === 'personal')?.claims).toEqual({
      username: 'aldrid',
      custom: { github: 'Aru-D-Rizz' },
    });
  });

  it('prepares consent, records persistent permissions/history, and revokes per-site access', async () => {
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({ persistentStore, sessionStore, kdfParams: TEST_KDF });

    await vault.initializeWallet(createMnemonic(128), 'vault-pass-123');
    await vault.setClaim('personal', 'username', 'aldrid');
    await vault.setClaim('personal', 'email', 'aldrid@example.com');
    await vault.setClaim('personal', 'full_name', 'Aldrid Ferns');

    const prep = await vault.prepareConsent('https://demo.example/login', [
      'username',
      'email',
      'full_name',
    ]);
    expect(prep.canonicalOrigin).toBe('https://demo.example');
    expect(prep.selectedProfileId).toBe('personal');
    expect(prep.claimRows.map((r) => r.key)).toEqual(['username', 'email', 'full_name']);

    // Approve only username + email persistently
    const approved = await vault.recordConsentDecision({
      origin: 'https://demo.example/login',
      profileId: 'personal',
      requestedClaims: ['username', 'email', 'full_name'],
      approvedClaims: ['username', 'email'],
      persistent: true,
      decision: 'approved',
    });

    expect(approved.disclosedClaims).toEqual({
      username: 'aldrid',
      email: 'aldrid@example.com',
    });
    expect(approved.summary.sitePermissions).toHaveLength(1);
    expect(approved.summary.sitePermissions[0]?.approvedClaims).toEqual(['username', 'email']);
    expect(approved.summary.permissionHistory).toHaveLength(1);
    expect(approved.summary.permissionHistory[0]?.decision).toBe('approved');

    // Subsequent consent preparation remembers mapped profile & prior approved claims
    const prep2 = await vault.prepareConsent('https://demo.example', ['username', 'full_name']);
    expect(prep2.existingPermission?.profileId).toBe('personal');
    expect(prep2.claimRows.find((r) => r.key === 'username')?.defaultSelected).toBe(true);
    expect(prep2.claimRows.find((r) => r.key === 'full_name')?.defaultSelected).toBe(false);

    // Revoke site permission
    const revoked = await vault.revokeSitePermission('https://demo.example');
    expect(revoked.sitePermissions).toHaveLength(0);
    expect(revoked.permissionHistory).toHaveLength(2);
    expect(revoked.permissionHistory[0]?.decision).toBe('revoked');
  });

  it('signs a verifiable SAP-1 presentation inside the vault boundary after consent', async () => {
    const nowMs = 1_800_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({
      persistentStore,
      sessionStore,
      kdfParams: TEST_KDF,
      now: () => nowMs,
    });

    await vault.initializeWallet(createMnemonic(128), 'vault-pass-123');
    await vault.setClaim('personal', 'username', 'aldrid');
    await vault.setClaim('personal', 'email', 'aldrid@example.com');

    const nonceStore = new InMemoryNonceStore(() => nowSec);
    const { request, transaction } = createAuthRequest({
      origin: 'http://localhost:3000',
      requestedClaims: ['username', 'email'],
      nowSeconds: nowSec,
    });
    await nonceStore.save(transaction);

    const { presentation } = await vault.approveAndSignSap1Presentation({
      origin: request.client_id,
      profileId: 'personal',
      nonce: request.nonce,
      requestedClaims: request.requested_claims,
      approvedClaims: ['username'], // withhold email
      persistent: false,
      issuedAt: request.issued_at,
      expiresAt: request.expires_at,
    });

    const verified = await verifySap1Presentation({
      rawPresentation: presentation,
      expectedAudience: 'http://localhost:3000',
      nonceStore,
      nowSeconds: nowSec,
    });

    expect(verified.claims).toEqual({ username: 'aldrid' });
    expect(verified.audience).toBe('http://localhost:3000');
  });

  it('stores per-profile localPassword encrypted at rest and never leaks it into SAP-1 claims', async () => {
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({ persistentStore, sessionStore, kdfParams: TEST_KDF });

    await vault.initializeWallet(createMnemonic(128), 'vault-pass-123');
    const summary = await vault.setLocalPassword('personal', 'G3n3rated!Pass#2026');
    const personal = summary.profiles.find((p) => p.id === 'personal');
    expect(personal?.hasLocalPassword).toBe(true);
    expect((personal?.claims as Record<string, unknown>).password).toBeUndefined();

    // Encrypted at rest
    const rawPayload = JSON.stringify(await persistentStore.get('sauth.vault.payload.v1'));
    expect(rawPayload).not.toContain('G3n3rated!Pass#2026');

    expect(await vault.getLocalPassword('personal')).toBe('G3n3rated!Pass#2026');

    await vault.setLocalPassword('personal', null);
    expect(await vault.getLocalPassword('personal')).toBeNull();
  });

  it('prepares and approves site-specific legacy autofill credentials encrypted at rest', async () => {
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({ persistentStore, sessionStore, kdfParams: TEST_KDF });

    await vault.initializeWallet(createMnemonic(128), 'vault-pass-123');
    await vault.setClaim('personal', 'full_name', 'Aldrid Ferns');
    await vault.setClaim('personal', 'email', 'aldrid@example.com');

    const prep1 = await vault.prepareAutofill('https://legacy-app.example/signup');
    expect(prep1.availableFields.passwordSource).toBe('generate');

    const fill1 = await vault.approveAutofill({
      origin: 'https://legacy-app.example/signup',
      profileId: 'personal',
      selectedFields: ['full_name', 'email', 'password'],
    });
    expect(fill1.generatedNewPassword).toBe(true);
    expect(fill1.fields.full_name).toBe('Aldrid Ferns');
    expect(fill1.fields.email).toBe('aldrid@example.com');
    expect(fill1.fields.password).toHaveLength(20);

    // Repeat visit reuses the saved site password
    const prep2 = await vault.prepareAutofill('https://legacy-app.example/login');
    expect(prep2.availableFields.passwordSource).toBe('site');

    const fill2 = await vault.approveAutofill({
      origin: 'https://legacy-app.example/login',
      profileId: 'personal',
      selectedFields: ['email', 'password'],
    });
    expect(fill2.generatedNewPassword).toBe(false);
    expect(fill2.fields.password).toBe(fill1.fields.password);

    // A different site gets a completely different generated password
    const otherFill = await vault.approveAutofill({
      origin: 'https://another-app.example/signup',
      profileId: 'personal',
      selectedFields: ['password'],
    });
    expect(otherFill.fields.password).not.toBe(fill1.fields.password);
  });

  it('signs Solana registry messages with root identity key inside vault boundary', async () => {
    const persistentStore = new MemoryStorageBackend();
    const sessionStore = new MemoryStorageBackend();
    const vault = new VaultManager({ persistentStore, sessionStore, kdfParams: TEST_KDF });

    await vault.initializeWallet(createMnemonic(128), 'vault-pass-123');
    const rootPub = await vault.getRootPublicKeyBytes();
    const msg = new TextEncoder().encode('solana-tx-message-bytes');
    const signed = await vault.signRootTransactionMessage(msg);

    expect(signed.publicKey).toEqual(rootPub);
    expect(verifySignature(signed.signature, msg, rootPub)).toBe(true);
  });
});
