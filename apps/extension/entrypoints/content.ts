import {
  BridgeToPageMessageSchema,
  PageToBridgeMessageSchema,
  SAUTH_BRIDGE_SOURCE,
} from '@sauth/sdk';

export default defineContentScript({
  matches: ['http://localhost/*', 'http://127.0.0.1/*', 'https://*/*'],
  runAt: 'document_start',
  main() {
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
