import type { AutofillFieldName } from '@sauth/storage';

export interface DetectedAuthForm {
  container: HTMLElement;
  fields: Map<AutofillFieldName, HTMLInputElement[]>;
}

const IGNORED_TYPES = new Set([
  'hidden',
  'submit',
  'button',
  'reset',
  'checkbox',
  'radio',
  'file',
  'image',
  'range',
  'color',
]);

function isElementVisible(el: HTMLElement): boolean {
  if (el.hidden) return false;
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

export function classifyInputField(input: HTMLInputElement): AutofillFieldName | null {
  const type = (input.type || 'text').toLowerCase();
  if (IGNORED_TYPES.has(type) || input.disabled || input.readOnly) {
    return null;
  }

  const autocomplete = (input.getAttribute('autocomplete') || '').toLowerCase();
  if (type === 'password' || autocomplete === 'new-password' || autocomplete === 'current-password') {
    return 'password';
  }

  if (type === 'email' || autocomplete === 'email') {
    return 'email';
  }

  const hint = [
    input.name,
    input.id,
    input.placeholder,
    input.getAttribute('aria-label') || '',
    autocomplete,
  ]
    .join(' ')
    .toLowerCase();

  if (/\b(e-?mail)\b/.test(hint)) {
    return 'email';
  }
  if (/\b(full[_ -]?name|your[_ -]?name|display[_ -]?name)\b/.test(hint) || autocomplete === 'name') {
    return 'full_name';
  }
  if (/\b(user[_ -]?name|user|handle|login|account)\b/.test(hint) || autocomplete === 'username') {
    return 'username';
  }

  return null;
}

export function detectAuthForms(doc: Document): DetectedAuthForm[] {
  const passwordInputs = Array.from(
    doc.querySelectorAll<HTMLInputElement>('input[type="password"]'),
  ).filter((el) => isElementVisible(el));

  if (passwordInputs.length === 0) {
    return [];
  }

  const seenContainers = new Set<HTMLElement>();
  const results: DetectedAuthForm[] = [];

  for (const pwInput of passwordInputs) {
    const container =
      pwInput.form ??
      pwInput.closest<HTMLElement>('section, main, [role="dialog"], div') ??
      doc.body;

    if (!container || seenContainers.has(container)) {
      continue;
    }
    seenContainers.add(container);

    const inputs = Array.from(container.querySelectorAll<HTMLInputElement>('input')).filter((el) =>
      isElementVisible(el),
    );

    const fields = new Map<AutofillFieldName, HTMLInputElement[]>();
    for (const input of inputs) {
      const kind = classifyInputField(input);
      if (!kind) continue;
      const list = fields.get(kind) ?? [];
      list.push(input);
      fields.set(kind, list);
    }

    if (fields.has('password')) {
      results.push({ container, fields });
    }
  }

  return results;
}

/**
 * Sets an input value in a framework-compatible way (React/Vue/plain DOM) and dispatches input/change events.
 */
export function fillInputElement(input: HTMLInputElement, value: string): void {
  const descriptor = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
  if (descriptor?.set) {
    descriptor.set.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
}
