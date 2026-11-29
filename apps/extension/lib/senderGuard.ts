export interface SenderCheckInput {
  id?: string | undefined;
  url?: string | undefined;
  origin?: string | undefined;
}

function getExtensionUrlOrigin(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (
      (parsed.protocol !== 'chrome-extension:' && parsed.protocol !== 'moz-extension:') ||
      !parsed.host
    ) {
      return null;
    }
    return `${parsed.protocol}//${parsed.host.toLowerCase()}`;
  } catch {
    return null;
  }
}

/**
 * Verifies that a runtime message originated from one of SAuth's own isolated extension UI pages
 * (`popup.html` or `consent.html`) and NOT from a website or content script.
 *
 * Note: `consent.html` opened via `browser.windows.create({ type: 'popup' })` still has
 * `sender.tab` populated by Chrome, so we validate `sender.id`, `sender.origin`, and `sender.url`
 * against the extension's own `chrome-extension://<id>/` origin.
 */
export function isTrustedExtensionUiSender(
  sender: SenderCheckInput,
  runtimeId: string,
  allowedPageUrls: readonly string[],
): boolean {
  if (!runtimeId || sender.id !== runtimeId || !sender.url) {
    return false;
  }

  const senderUrlOrigin = getExtensionUrlOrigin(sender.url);
  if (!senderUrlOrigin) {
    return false;
  }

  const expectedOrigin = allowedPageUrls[0] ? getExtensionUrlOrigin(allowedPageUrls[0]) : null;
  if (!expectedOrigin || senderUrlOrigin !== expectedOrigin) {
    return false;
  }

  if (sender.origin && sender.origin.toLowerCase() !== expectedOrigin) {
    return false;
  }

  return allowedPageUrls.some((allowed) => sender.url!.startsWith(allowed));
}
