import { createMnemonic, mnemonicToMasterSeed } from '@sauth/crypto';
import { createAuthRequest, createSignedPresentation } from '@sauth/protocol';
import { describe, expect, it } from 'vitest';
import {
  BridgeToPageMessageSchema,
  PageToBridgeMessageSchema,
  SAUTH_BRIDGE_SOURCE,
  SAuthClient,
} from '../src';

function createMockWindow(origin: string) {
  const listeners = new Set<(event: MessageEvent) => void>();
  const mockWindow = {
    location: { origin },
    addEventListener(_type: string, fn: (event: MessageEvent) => void) {
      listeners.add(fn);
    },
    removeEventListener(_type: string, fn: (event: MessageEvent) => void) {
      listeners.delete(fn);
    },
    postMessage(data: unknown, targetOrigin: string) {
      if (targetOrigin !== origin) {
        throw new Error(`Unexpected targetOrigin: ${targetOrigin}`);
      }
      queueMicrotask(() => {
        for (const fn of listeners) {
          fn({ data, origin, source: mockWindow } as unknown as MessageEvent);
        }
      });
    },
  };
  return mockWindow as unknown as Window;
}

describe('@sauth/sdk', () => {
  it('validates bridge schemas and handles ping + authenticate round-trip', async () => {
    const origin = 'https://demo.sauth.local';
    const mockWin = createMockWindow(origin);
    const seed = await mnemonicToMasterSeed(createMnemonic(128));

    // Simulate extension content script bridge
    mockWin.addEventListener('message', (event: MessageEvent) => {
      const parsed = PageToBridgeMessageSchema.safeParse(event.data);
      if (!parsed.success) return;

      if (parsed.data.type === 'SAUTH_PING') {
        mockWin.postMessage(
          {
            source: SAUTH_BRIDGE_SOURCE,
            type: 'SAUTH_PONG',
            messageId: parsed.data.messageId,
            version: '0.1.0',
          },
          origin,
        );
      } else if (parsed.data.type === 'SAUTH_AUTH_REQUEST') {
        const pres = createSignedPresentation({
          masterSeed: seed,
          profileIndex: 0,
          origin,
          nonce: parsed.data.payload.nonce,
          disclosedClaims: { username: 'aldrid' },
          expiresAt: parsed.data.payload.expires_at,
        });
        const response = BridgeToPageMessageSchema.parse({
          source: SAUTH_BRIDGE_SOURCE,
          type: 'SAUTH_AUTH_RESPONSE',
          messageId: parsed.data.messageId,
          ok: true,
          presentation: pres,
        });
        mockWin.postMessage(response, origin);
      }
    });

    const client = new SAuthClient(mockWin);
    expect(await client.isExtensionAvailable(300)).toBe(true);

    const { request } = createAuthRequest({ origin, requestedClaims: ['username'] });
    const presentation = await client.authenticate(request, 2000);
    expect(presentation.audience).toBe(origin);
    expect(presentation.claims).toEqual({ username: 'aldrid' });
  });
});
