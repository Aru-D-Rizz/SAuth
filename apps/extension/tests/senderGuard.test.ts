import { describe, expect, it } from 'vitest';
import { isTrustedExtensionUiSender } from '../lib/senderGuard';

const RUNTIME_ID = 'abcdefghijklmnop';
const ALLOWED = [
  `chrome-extension://${RUNTIME_ID}/popup.html`,
  `chrome-extension://${RUNTIME_ID}/consent.html`,
];

describe('isTrustedExtensionUiSender', () => {
  it('allows popup.html and consent.html (even with sender.tab populated)', () => {
    expect(
      isTrustedExtensionUiSender(
        {
          id: RUNTIME_ID,
          origin: `chrome-extension://${RUNTIME_ID}`,
          url: `chrome-extension://${RUNTIME_ID}/popup.html`,
        },
        RUNTIME_ID,
        ALLOWED,
      ),
    ).toBe(true);

    expect(
      isTrustedExtensionUiSender(
        {
          id: RUNTIME_ID,
          origin: `chrome-extension://${RUNTIME_ID}`,
          url: `chrome-extension://${RUNTIME_ID}/consent.html?requestId=abc123`,
        },
        RUNTIME_ID,
        ALLOWED,
      ),
    ).toBe(true);
  });

  it('rejects content scripts, web origins, other extensions, and spoofed paths', () => {
    expect(
      isTrustedExtensionUiSender(
        {
          id: RUNTIME_ID,
          origin: 'https://evil.example',
          url: 'https://evil.example/popup.html',
        },
        RUNTIME_ID,
        ALLOWED,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionUiSender(
        {
          id: RUNTIME_ID,
          origin: 'http://localhost:3000',
          url: 'http://localhost:3000/',
        },
        RUNTIME_ID,
        ALLOWED,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionUiSender(
        {
          id: 'other-extension-id',
          origin: `chrome-extension://${RUNTIME_ID}`,
          url: `chrome-extension://${RUNTIME_ID}/popup.html`,
        },
        RUNTIME_ID,
        ALLOWED,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionUiSender(
        {
          id: RUNTIME_ID,
          origin: 'https://evil.example',
          url: `chrome-extension://${RUNTIME_ID}/popup.html`,
        },
        RUNTIME_ID,
        ALLOWED,
      ),
    ).toBe(false);
  });
});
