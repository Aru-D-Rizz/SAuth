import {
  BridgeToPageMessageSchema,
  PageToBridgeMessageSchema,
  SAUTH_BRIDGE_SOURCE,
} from '@sauth/sdk';
import type { AutofillFieldName } from '@sauth/storage';
import {
  type DetectedAuthForm,
  detectAuthForms,
  fillInputElement,
} from '../lib/formDetector';

const attachedContainers = new WeakSet<HTMLElement>();

function attachAutofillBadge(detected: DetectedAuthForm): void {
  if (attachedContainers.has(detected.container)) {
    return;
  }
  attachedContainers.add(detected.container);

  const host = document.createElement('div');
  host.setAttribute('data-sauth-autofill-host', 'true');
  host.style.cssText = 'display:flex;justify-content:flex-end;margin:6px 0;z-index:2147483640;';

  const shadow = host.attachShadow({ mode: 'closed' });
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.textContent = 'Fill with SAuth';
  btn.style.cssText = [
    'all:initial',
    'display:inline-flex',
    'align-items:center',
    'gap:6px',
    'padding:6px 11px',
    'border-radius:8px',
    'background:#131a2e',
    'color:#f1f5f9',
    'border:1px solid rgba(99,102,241,0.55)',
    'font-family:system-ui,-apple-system,Segoe UI,sans-serif',
    'font-size:12px',
    'font-weight:600',
    'cursor:pointer',
    'box-shadow:0 2px 8px rgba(0,0,0,0.25)',
  ].join(';');

  const dot = document.createElement('span');
  dot.textContent = 'S';
  dot.style.cssText = [
    'display:inline-grid',
    'place-items:center',
    'width:16px',
    'height:16px',
    'border-radius:4px',
    'background:linear-gradient(135deg,#6366f1,#10b981)',
    'color:#fff',
    'font-size:10px',
    'font-weight:800',
  ].join(';');

  btn.prepend(dot);

  btn.addEventListener('click', (e) => {
    e.preventDefault();
    e.stopPropagation();

    const freshForms = detectAuthForms(document);
    const activeForm =
      freshForms.find((f) => f.container === detected.container) ?? detected;
    const detectedFields = Array.from(activeForm.fields.keys());

    btn.disabled = true;
    const prevLabel = btn.lastChild?.textContent ?? 'Fill with SAuth';
    if (btn.lastChild) btn.lastChild.textContent = 'Opening SAuth...';

    void browser.runtime
      .sendMessage({
        type: 'SAUTH_BRIDGE_AUTOFILL_REQUEST',
        detectedFields,
      })
      .then(
        (
          response:
            | { ok: true; data: { fields: Partial<Record<AutofillFieldName, string>> } }
            | { ok: false; error: string }
            | undefined,
        ) => {
          if (!response || !response.ok) {
            return;
          }
          for (const [fieldName, value] of Object.entries(response.data.fields)) {
            if (typeof value !== 'string') continue;
            const targets = activeForm.fields.get(fieldName as AutofillFieldName) ?? [];
            for (const inputEl of targets) {
              fillInputElement(inputEl, value);
            }
          }
        },
      )
      .finally(() => {
        btn.disabled = false;
        if (btn.lastChild) btn.lastChild.textContent = prevLabel;
      });
  });

  shadow.appendChild(btn);

  const firstPassword = detected.fields.get('password')?.[0];
  if (firstPassword?.parentElement) {
    firstPassword.parentElement.insertAdjacentElement('afterend', host);
  } else {
    detected.container.prepend(host);
  }
}

function setupSignupLoginDetector(): void {
  let scanTimer: ReturnType<typeof setTimeout> | null = null;

  const scan = () => {
    const forms = detectAuthForms(document);
    for (const form of forms) {
      attachAutofillBadge(form);
    }
  };

  const scheduleScan = () => {
    if (scanTimer !== null) {
      clearTimeout(scanTimer);
    }
    scanTimer = setTimeout(scan, 200);
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', scheduleScan, { once: true });
  } else {
    scheduleScan();
  }

  const observer = new MutationObserver(() => {
    scheduleScan();
  });

  const target = document.documentElement ?? document.body;
  if (target) {
    observer.observe(target, { childList: true, subtree: true });
  }
}

export default defineContentScript({
  matches: ['http://localhost/*', 'http://127.0.0.1/*', 'https://*/*'],
  runAt: 'document_start',
  main() {
    setupSignupLoginDetector();

    window.addEventListener('message', (event: MessageEvent) => {
      if (event.source !== window || event.origin !== window.location.origin) {
        return;
      }

      const parsed = PageToBridgeMessageSchema.safeParse(event.data);
      if (!parsed.success) {
        return;
      }

      const msg = parsed.data;
      if (msg.type === 'SAUTH_PING') {
        const pong = BridgeToPageMessageSchema.parse({
          source: SAUTH_BRIDGE_SOURCE,
          type: 'SAUTH_PONG',
          messageId: msg.messageId,
          version: '0.1.0',
        });
        window.postMessage(pong, window.location.origin);
        return;
      }

      if (msg.type === 'SAUTH_AUTH_REQUEST') {
        void browser.runtime
          .sendMessage({
            type: 'SAUTH_BRIDGE_AUTH_REQUEST',
            payload: msg.payload,
          })
          .then((response: { ok: true; data: unknown } | { ok: false; error: string } | undefined) => {
            const bridgeMsg =
              response && response.ok
                ? BridgeToPageMessageSchema.parse({
                    source: SAUTH_BRIDGE_SOURCE,
                    type: 'SAUTH_AUTH_RESPONSE',
                    messageId: msg.messageId,
                    ok: true,
                    presentation: response.data,
                  })
                : BridgeToPageMessageSchema.parse({
                    source: SAUTH_BRIDGE_SOURCE,
                    type: 'SAUTH_AUTH_RESPONSE',
                    messageId: msg.messageId,
                    ok: false,
                    error: response?.error ?? 'SAuth extension did not respond',
                  });

            window.postMessage(bridgeMsg, window.location.origin);
          })
          .catch(() => {
            const errMsg = BridgeToPageMessageSchema.parse({
              source: SAUTH_BRIDGE_SOURCE,
              type: 'SAUTH_AUTH_RESPONSE',
              messageId: msg.messageId,
              ok: false,
              error: 'Failed to communicate with SAuth extension',
            });
            window.postMessage(errMsg, window.location.origin);
          });
      }
    });
  },
});
