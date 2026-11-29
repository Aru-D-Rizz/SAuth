import {
  type Sap1AuthRequest,
  Sap1AuthRequestSchema,
  type Sap1SignedPresentation,
} from '@sauth/protocol';
import {
  BridgeToPageMessageSchema,
  SAUTH_BRIDGE_SOURCE,
  SAUTH_PAGE_SOURCE,
} from './bridge';

export class SAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SAuthError';
  }
}

function generateMessageId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export class SAuthClient {
  private readonly targetWindow: Window;

  constructor(targetWindow?: Window) {
    if (targetWindow) {
      this.targetWindow = targetWindow;
    } else if (typeof window !== 'undefined') {
      this.targetWindow = window;
    } else {
      throw new SAuthError('SAuthClient requires a browser Window environment');
    }
  }

  /**
   * Checks whether the SAuth Chrome extension bridge is active on this page.
   */
  async isExtensionAvailable(timeoutMs = 800): Promise<boolean> {
    const messageId = generateMessageId();
    const expectedOrigin = this.targetWindow.location.origin;

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.targetWindow.removeEventListener('message', onMessage);
        resolve(false);
      }, timeoutMs);

      const onMessage = (event: MessageEvent) => {
        if (event.source !== this.targetWindow || event.origin !== expectedOrigin) {
          return;
        }
        const raw = event.data as { source?: string } | null;
        if (!raw || raw.source !== SAUTH_BRIDGE_SOURCE) {
          return;
        }
        const parsed = BridgeToPageMessageSchema.safeParse(raw);
        if (!parsed.success || parsed.data.type !== 'SAUTH_PONG' || parsed.data.messageId !== messageId) {
          return;
        }
        clearTimeout(timer);
        this.targetWindow.removeEventListener('message', onMessage);
        resolve(true);
      };

      this.targetWindow.addEventListener('message', onMessage);
      this.targetWindow.postMessage(
        { source: SAUTH_PAGE_SOURCE, type: 'SAUTH_PING', messageId },
        expectedOrigin,
      );
    });
  }

  /**
   * Initiates a SAP-1 authentication request and waits for explicit user approval in the SAuth extension.
   */
  async authenticate(
    rawRequest: Sap1AuthRequest,
    timeoutMs = 120_000,
  ): Promise<Sap1SignedPresentation> {
    const request = Sap1AuthRequestSchema.parse(rawRequest);
    const expectedOrigin = this.targetWindow.location.origin;
    const messageId = generateMessageId();

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.targetWindow.removeEventListener('message', onMessage);
        reject(new SAuthError('SAuth authentication request timed out'));
      }, timeoutMs);

      const onMessage = (event: MessageEvent) => {
        if (event.source !== this.targetWindow || event.origin !== expectedOrigin) {
          return;
        }
        const raw = event.data as { source?: string } | null;
        if (!raw || raw.source !== SAUTH_BRIDGE_SOURCE) {
          return;
        }
        const parsed = BridgeToPageMessageSchema.safeParse(raw);
        if (
          !parsed.success ||
          parsed.data.type !== 'SAUTH_AUTH_RESPONSE' ||
          parsed.data.messageId !== messageId
        ) {
          return;
        }

        clearTimeout(timer);
        this.targetWindow.removeEventListener('message', onMessage);

        if (!parsed.data.ok) {
          reject(new SAuthError(parsed.data.error));
          return;
        }
        resolve(parsed.data.presentation);
      };

      this.targetWindow.addEventListener('message', onMessage);
      this.targetWindow.postMessage(
        {
          source: SAUTH_PAGE_SOURCE,
          type: 'SAUTH_AUTH_REQUEST',
          messageId,
          payload: request,
        },
        expectedOrigin,
      );
    });
  }
}
