import { base64UrlEncode, canonicalizeOrigin, randomBytes } from '@sauth/crypto';
import { VaultManager } from '@sauth/storage';
import { z } from 'zod';
import { ChromeStorageBackend } from '../lib/chromeStorage';
import { VaultRequestSchema, type VaultResponse } from '../lib/messages';

const AUTOLOCK_ALARM_NAME = 'sauth-autolock-check';
const PENDING_CONSENT_PREFIX = 'sauth.consent.pending.';

const PendingConsentSchema = z.object({
  requestId: z.string().min(1),
  canonicalOrigin: z.string().min(1),
  requestedClaims: z.array(z.string().min(1)).min(1),
  createdAt: z.number().int().nonnegative(),
});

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
      case 'SAUTH_SET_CLAIM': {
        return {
          ok: true,
          data: await vault.setClaim(req.profileId, req.key, req.value),
        };
      }
      case 'SAUTH_DELETE_CLAIM': {
        return {
          ok: true,
          data: await vault.deleteClaim(req.profileId, req.key),
        };
      }
      case 'SAUTH_REVOKE_SITE': {
        return {
          ok: true,
          data: await vault.revokeSitePermission(req.origin),
        };
      }
      case 'SAUTH_OPEN_CONSENT_PREVIEW': {
        const canonicalOrigin = canonicalizeOrigin(req.origin);
        const requestId = base64UrlEncode(randomBytes(12));
        await browser.storage.session.set({
          [`${PENDING_CONSENT_PREFIX}${requestId}`]: {
            requestId,
            canonicalOrigin,
            requestedClaims: req.requestedClaims,
            createdAt: Date.now(),
          },
        });
        const consentUrl = browser.runtime.getURL(`/consent.html?requestId=${requestId}`);
        await browser.windows.create({
          url: consentUrl,
          type: 'popup',
          width: 420,
          height: 620,
        });
        return { ok: true, data: { requestId, canonicalOrigin } };
      }
      case 'SAUTH_GET_CONSENT_SESSION': {
        const storageKey = `${PENDING_CONSENT_PREFIX}${req.requestId}`;
        const raw = (await browser.storage.session.get(storageKey))[storageKey];
        const pending = PendingConsentSchema.safeParse(raw);
        if (!pending.success) {
          return { ok: false, error: 'Consent request expired or not found' };
        }
        const summary = await vault.getPublicSummary();
        if (!summary.unlocked) {
          return { ok: false, error: 'Unlock your SAuth wallet before reviewing consent' };
        }
        const prep = await vault.prepareConsent(
          pending.data.canonicalOrigin,
          pending.data.requestedClaims,
          req.profileId,
        );
        return {
          ok: true,
          data: {
            requestId: pending.data.requestId,
            canonicalOrigin: prep.canonicalOrigin,
            selectedProfileId: prep.selectedProfileId,
            profiles: summary.profiles.map((p) => ({
              id: p.id,
              name: p.name,
              kind: p.kind,
            })),
            claimRows: prep.claimRows,
            originDid: prep.originIdentity.did,
            persistentRecommended: Boolean(prep.existingPermission?.persistent),
          },
        };
      }
      case 'SAUTH_SUBMIT_CONSENT': {
        const storageKey = `${PENDING_CONSENT_PREFIX}${req.requestId}`;
        const raw = (await browser.storage.session.get(storageKey))[storageKey];
        const pending = PendingConsentSchema.safeParse(raw);
        if (!pending.success) {
          return { ok: false, error: 'Consent request expired or not found' };
        }
        const result = await vault.recordConsentDecision({
          origin: pending.data.canonicalOrigin,
          profileId: req.profileId,
          requestedClaims: pending.data.requestedClaims,
          approvedClaims: req.approvedClaims,
          persistent: req.persistent,
          decision: req.decision,
        });
        await browser.storage.session.remove(storageKey);
        return {
          ok: true,
          data: {
            canonicalOrigin: result.canonicalOrigin,
            decision: result.decision,
            disclosedClaims: result.disclosedClaims,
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
