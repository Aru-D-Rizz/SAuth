import { VaultManager } from '@sauth/storage';
import { ChromeStorageBackend } from '../lib/chromeStorage';
import { VaultRequestSchema, type VaultResponse } from '../lib/messages';

const AUTOLOCK_ALARM_NAME = 'sauth-autolock-check';

function createVaultManager(): VaultManager {
  const persistentStore = new ChromeStorageBackend(browser.storage.local);
  const sessionStore = new ChromeStorageBackend(browser.storage.session);
  return new VaultManager({ persistentStore, sessionStore });
}

function isTrustedExtensionUiSender(sender: Browser.runtime.MessageSender): boolean {
  return sender.id === browser.runtime.id && !sender.tab;
}

async function handleVaultMessage(
  rawMessage: unknown,
  sender: Browser.runtime.MessageSender,
): Promise<VaultResponse> {
  if (!isTrustedExtensionUiSender(sender)) {
    return { ok: false, error: 'Unauthorized sender for vault operation' };
  }

  const parsed = VaultRequestSchema.safeParse(rawMessage);
  if (!parsed.success) {
    return { ok: false, error: 'Invalid vault request payload' };
  }

  const vault = createVaultManager();
  const req = parsed.data;

  try {
    switch (req.type) {
      case 'SAUTH_GET_STATUS': {
        return { ok: true, data: await vault.getPublicSummary() };
      }
      case 'SAUTH_CREATE_WALLET': {
        const summary = await vault.initializeWallet(
          req.mnemonic,
          req.password,
          req.autoLockMinutes ?? 15,
        );
        return { ok: true, data: summary };
      }
      case 'SAUTH_UNLOCK_WALLET': {
        return { ok: true, data: await vault.unlock(req.password) };
      }
      case 'SAUTH_LOCK_WALLET': {
        await vault.lock();
        return { ok: true, data: await vault.getPublicSummary() };
      }
      case 'SAUTH_CREATE_PROFILE': {
        return { ok: true, data: await vault.createProfile(req.name, req.kind) };
      }
      case 'SAUTH_SWITCH_PROFILE': {
        return { ok: true, data: await vault.switchProfile(req.profileId) };
      }
      case 'SAUTH_SET_AUTOLOCK': {
        return { ok: true, data: await vault.setAutoLockMinutes(req.minutes) };
      }
      case 'SAUTH_PREVIEW_ORIGIN_KEY': {
        const identity = await vault.getOriginPublicIdentity(req.origin, req.profileId);
        return {
          ok: true,
          data: {
            did: identity.did,
            publicKeyBase64Url: identity.publicKeyBase64Url,
            canonicalOrigin: identity.canonicalOrigin,
            path: identity.path,
          },
        };
      }
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Vault operation failed';
    return { ok: false, error: message };
  }
}

export default defineBackground(() => {
  browser.alarms.create(AUTOLOCK_ALARM_NAME, { periodInMinutes: 1 });

  browser.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === AUTOLOCK_ALARM_NAME) {
      const vault = createVaultManager();
      void vault.checkAutoLock();
    }
  });

  browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
    void handleVaultMessage(message, sender).then(sendResponse);
    return true;
  });
});
