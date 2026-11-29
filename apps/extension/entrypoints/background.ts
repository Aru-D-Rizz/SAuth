import {
  base64UrlDecode,
  base64UrlEncode,
  canonicalizeOrigin,
  randomBytes,
} from '@sauth/crypto';
import { validateIncomingAuthRequest } from '@sauth/protocol';
import { VaultManager } from '@sauth/storage';
import bs58 from 'bs58';
import { z } from 'zod';
import { ChromeStorageBackend } from '../lib/chromeStorage';
import { VaultRequestSchema, type VaultResponse } from '../lib/messages';
import { isTrustedExtensionUiSender } from '../lib/senderGuard';

const AUTOLOCK_ALARM_NAME = 'sauth-autolock-check';
const PENDING_CONSENT_PREFIX = 'sauth.consent.pending.';
const PENDING_AUTOFILL_PREFIX = 'sauth.autofill.pending.';

const PendingConsentSchema = z.object({
  requestId: z.string().min(1),
  canonicalOrigin: z.string().min(1),
  requestedClaims: z.array(z.string().min(1)),
  nonce: z.string().min(1).optional(),
  issuedAt: z.number().int().positive().optional(),
  expiresAt: z.number().int().positive().optional(),
  windowId: z.number().int().optional(),
  createdAt: z.number().int().nonnegative(),
});

const PendingAutofillSchema = z.object({
  requestId: z.string().min(1),
  canonicalOrigin: z.string().min(1),
  detectedFields: z.array(z.enum(['full_name', 'username', 'email', 'password'])).min(1),
  windowId: z.number().int().optional(),
  createdAt: z.number().int().nonnegative(),
});

const BridgeAuthRequestSchema = z.object({
  type: z.literal('SAUTH_BRIDGE_AUTH_REQUEST'),
  payload: z.unknown(),
});

const BridgeAutofillRequestSchema = z.object({
  type: z.literal('SAUTH_BRIDGE_AUTOFILL_REQUEST'),
  detectedFields: z.array(z.enum(['full_name', 'username', 'email', 'password'])).min(1),
});

type PendingBridgeEntry = {
  resolve: (response: VaultResponse) => void;
  windowId?: number;
};

const pendingBridgeResolvers = new Map<string, PendingBridgeEntry>();

function createVaultManager(): VaultManager {
  const persistentStore = new ChromeStorageBackend(browser.storage.local);
  const sessionStore = new ChromeStorageBackend(browser.storage.session);
  return new VaultManager({ persistentStore, sessionStore });
}

function checkTrustedExtensionUiSender(sender: Browser.runtime.MessageSender): boolean {
  return isTrustedExtensionUiSender(sender, browser.runtime.id, [
    browser.runtime.getURL('/popup.html'),
    browser.runtime.getURL('/consent.html'),
  ]);
}

function getVerifiedTabOrigin(sender: Browser.runtime.MessageSender): string {
  const rawOrigin = sender.origin ?? (sender.url ? new URL(sender.url).origin : '');
  if (!rawOrigin) {
    throw new Error('Unable to verify sender origin');
  }
  return canonicalizeOrigin(rawOrigin);
}

function resolveBridgeRequest(requestId: string, response: VaultResponse): void {
  const entry = pendingBridgeResolvers.get(requestId);
  if (!entry) return;
  pendingBridgeResolvers.delete(requestId);
  entry.resolve(response);
}

async function handleBridgeAuthRequest(
  rawMessage: unknown,
  sender: Browser.runtime.MessageSender,
): Promise<VaultResponse> {
  if (sender.id !== browser.runtime.id || !sender.tab || sender.tab.id === undefined) {
    return { ok: false, error: 'Unauthorized sender tab' };
  }
  if (sender.frameId !== 0) {
    return { ok: false, error: 'SAuth authentication is only permitted from top-level frames' };
  }

  const parsed = BridgeAuthRequestSchema.safeParse(rawMessage);
  if (!parsed.success) {
    return { ok: false, error: 'Invalid SAP-1 bridge message' };
  }

  let verifiedOrigin: string;
  let validAuthReq;
  try {
    verifiedOrigin = getVerifiedTabOrigin(sender);
    validAuthReq = validateIncomingAuthRequest({
      rawRequest: parsed.data.payload,
      verifiedOrigin,
      isTopFrame: true,
    });
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Invalid SAP-1 request' };
  }

  const vault = createVaultManager();
  if (!(await vault.isInitialized())) {
    return { ok: false, error: 'SAuth wallet is not set up yet. Open the SAuth extension first.' };
  }

  const requestId = base64UrlEncode(randomBytes(12));
  const consentUrl = browser.runtime.getURL(`/consent.html?requestId=${requestId}`);

  return new Promise<VaultResponse>((resolve) => {
    pendingBridgeResolvers.set(requestId, { resolve });

    void (async () => {
      try {
        const win = await browser.windows.create({
          url: consentUrl,
          type: 'popup',
          width: 420,
          height: 640,
        });
        const entry = pendingBridgeResolvers.get(requestId);
        if (entry && win?.id !== undefined) {
          entry.windowId = win.id;
        }
        await browser.storage.session.set({
          [`${PENDING_CONSENT_PREFIX}${requestId}`]: {
            requestId,
            canonicalOrigin: validAuthReq.client_id,
            requestedClaims: validAuthReq.requested_claims,
            nonce: validAuthReq.nonce,
            issuedAt: validAuthReq.issued_at,
            expiresAt: validAuthReq.expires_at,
            windowId: win?.id,
            createdAt: Date.now(),
          },
        });
      } catch {
        await browser.storage.session.remove(`${PENDING_CONSENT_PREFIX}${requestId}`);
        resolveBridgeRequest(requestId, { ok: false, error: 'Failed to open SAuth consent window' });
      }
    })();
  });
}

async function handleBridgeAutofillRequest(
  rawMessage: unknown,
  sender: Browser.runtime.MessageSender,
): Promise<VaultResponse> {
  if (sender.id !== browser.runtime.id || !sender.tab || sender.tab.id === undefined) {
    return { ok: false, error: 'Unauthorized sender tab' };
  }
  if (sender.frameId !== 0) {
    return { ok: false, error: 'SAuth autofill is only permitted on top-level frames' };
  }

  const parsed = BridgeAutofillRequestSchema.safeParse(rawMessage);
  if (!parsed.success) {
    return { ok: false, error: 'Invalid autofill request' };
  }

  let verifiedOrigin: string;
  try {
    verifiedOrigin = getVerifiedTabOrigin(sender);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Invalid sender origin' };
  }

  const vault = createVaultManager();
  if (!(await vault.isInitialized())) {
    return { ok: false, error: 'SAuth wallet is not initialized yet' };
  }

  const requestId = base64UrlEncode(randomBytes(12));
  const consentUrl = browser.runtime.getURL(`/consent.html?mode=autofill&requestId=${requestId}`);

  return new Promise<VaultResponse>((resolve) => {
    pendingBridgeResolvers.set(requestId, { resolve });

    void (async () => {
      try {
        const win = await browser.windows.create({
          url: consentUrl,
          type: 'popup',
          width: 420,
          height: 620,
        });
        const entry = pendingBridgeResolvers.get(requestId);
        if (entry && win?.id !== undefined) {
          entry.windowId = win.id;
        }
        await browser.storage.session.set({
          [`${PENDING_AUTOFILL_PREFIX}${requestId}`]: {
            requestId,
            canonicalOrigin: verifiedOrigin,
            detectedFields: parsed.data.detectedFields,
            windowId: win?.id,
            createdAt: Date.now(),
          },
        });
      } catch {
        await browser.storage.session.remove(`${PENDING_AUTOFILL_PREFIX}${requestId}`);
        resolveBridgeRequest(requestId, { ok: false, error: 'Failed to open SAuth autofill window' });
      }
    })();
  });
}

async function handleVaultMessage(
  rawMessage: unknown,
  sender: Browser.runtime.MessageSender,
): Promise<VaultResponse> {
  if (!checkTrustedExtensionUiSender(sender)) {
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
      case 'SAUTH_UPDATE_PROFILE_CLAIMS': {
        return {
          ok: true,
          data: await vault.updateProfileClaims(req.profileId, req.updates),
        };
      }
      case 'SAUTH_SET_LOCAL_PASSWORD': {
        return {
          ok: true,
          data: await vault.setLocalPassword(req.profileId, req.password),
        };
      }
      case 'SAUTH_GET_LOCAL_PASSWORD': {
        return {
          ok: true,
          data: { password: await vault.getLocalPassword(req.profileId) },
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
          return { ok: false, error: 'WALLET_LOCKED' };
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
            isLiveAuthRequest: Boolean(pending.data.nonce),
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

        const isLive = Boolean(pending.data.nonce && pending.data.issuedAt && pending.data.expiresAt);

        if (isLive && req.decision === 'approved') {
          const { presentation } = await vault.approveAndSignSap1Presentation({
            origin: pending.data.canonicalOrigin,
            profileId: req.profileId,
            nonce: pending.data.nonce!,
            requestedClaims: pending.data.requestedClaims,
            approvedClaims: req.approvedClaims,
            persistent: req.persistent,
            issuedAt: pending.data.issuedAt!,
            expiresAt: pending.data.expiresAt!,
          });
          await browser.storage.session.remove(storageKey);
          resolveBridgeRequest(req.requestId, { ok: true, data: presentation });
          return {
            ok: true,
            data: {
              canonicalOrigin: pending.data.canonicalOrigin,
              decision: 'approved',
              disclosedClaims: presentation.claims,
              isLiveAuthRequest: true,
            },
          };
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

        if (isLive) {
          resolveBridgeRequest(req.requestId, {
            ok: false,
            error: 'User rejected SAuth authentication request',
          });
        }

        return {
          ok: true,
          data: {
            canonicalOrigin: result.canonicalOrigin,
            decision: result.decision,
            disclosedClaims: result.disclosedClaims,
            isLiveAuthRequest: isLive,
          },
        };
      }
      case 'SAUTH_GET_AUTOFILL_SESSION': {
        const storageKey = `${PENDING_AUTOFILL_PREFIX}${req.requestId}`;
        const raw = (await browser.storage.session.get(storageKey))[storageKey];
        const pending = PendingAutofillSchema.safeParse(raw);
        if (!pending.success) {
          return { ok: false, error: 'Autofill request expired or not found' };
        }
        const summary = await vault.getPublicSummary();
        if (!summary.unlocked) {
          return { ok: false, error: 'WALLET_LOCKED' };
        }
        const prep = await vault.prepareAutofill(pending.data.canonicalOrigin, req.profileId);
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
            detectedFields: pending.data.detectedFields,
            availableFields: prep.availableFields,
          },
        };
      }
      case 'SAUTH_SUBMIT_AUTOFILL': {
        const storageKey = `${PENDING_AUTOFILL_PREFIX}${req.requestId}`;
        const raw = (await browser.storage.session.get(storageKey))[storageKey];
        const pending = PendingAutofillSchema.safeParse(raw);
        if (!pending.success) {
          return { ok: false, error: 'Autofill request expired or not found' };
        }
        await browser.storage.session.remove(storageKey);

        if (req.decision === 'rejected') {
          resolveBridgeRequest(req.requestId, { ok: false, error: 'User cancelled autofill' });
          return { ok: true, data: { decision: 'rejected' } };
        }

        const result = await vault.approveAutofill({
          origin: pending.data.canonicalOrigin,
          profileId: req.profileId,
          selectedFields: req.selectedFields,
          generateNewPassword: req.generateNewPassword,
        });
        resolveBridgeRequest(req.requestId, { ok: true, data: { fields: result.fields } });
        return { ok: true, data: { decision: 'approved', canonicalOrigin: result.canonicalOrigin } };
      }
      case 'SAUTH_GET_ROOT_SOLANA_ADDRESS': {
        const pubBytes = await vault.getRootPublicKeyBytes();
        return { ok: true, data: { address: bs58.encode(pubBytes) } };
      }
      case 'SAUTH_SIGN_SOLANA_MESSAGE': {
        const msgBytes = base64UrlDecode(req.messageBase64Url);
        const signed = await vault.signRootTransactionMessage(msgBytes);
        return {
          ok: true,
          data: {
            signatureBase64Url: base64UrlEncode(signed.signature),
            publicKeyBase58: bs58.encode(signed.publicKey),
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

  browser.windows.onRemoved.addListener((closedWindowId) => {
    for (const [requestId, entry] of pendingBridgeResolvers.entries()) {
      if (entry.windowId === closedWindowId) {
        void browser.storage.session.remove(`${PENDING_CONSENT_PREFIX}${requestId}`);
        void browser.storage.session.remove(`${PENDING_AUTOFILL_PREFIX}${requestId}`);
        resolveBridgeRequest(requestId, {
          ok: false,
          error: 'Consent window closed before approval',
        });
      }
    }
  });

  browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
    const raw = message as { type?: string } | null;
    if (raw && raw.type === 'SAUTH_BRIDGE_AUTH_REQUEST') {
      void handleBridgeAuthRequest(message, sender).then(sendResponse);
      return true;
    }
    if (raw && raw.type === 'SAUTH_BRIDGE_AUTOFILL_REQUEST') {
      void handleBridgeAutofillRequest(message, sender).then(sendResponse);
      return true;
    }

    void handleVaultMessage(message, sender).then(sendResponse);
    return true;
  });
});
