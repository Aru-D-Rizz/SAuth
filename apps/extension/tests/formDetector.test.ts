import { describe, expect, it } from 'vitest';
import { classifyInputField } from '../lib/formDetector';

function mockInput(props: {
  type?: string;
  name?: string;
  id?: string;
  placeholder?: string;
  autocomplete?: string;
  disabled?: boolean;
  readOnly?: boolean;
}): HTMLInputElement {
  return {
    type: props.type ?? 'text',
    name: props.name ?? '',
    id: props.id ?? '',
    placeholder: props.placeholder ?? '',
    disabled: props.disabled ?? false,
    readOnly: props.readOnly ?? false,
    getAttribute(attr: string) {
      if (attr === 'autocomplete') return props.autocomplete ?? null;
      if (attr === 'aria-label') return null;
      return null;
    },
  } as unknown as HTMLInputElement;
}

describe('formDetector classifyInputField', () => {
  it('classifies password, email, username, and full_name inputs accurately', () => {
    expect(classifyInputField(mockInput({ type: 'password', name: 'pass' }))).toBe('password');
    expect(classifyInputField(mockInput({ type: 'text', autocomplete: 'new-password' }))).toBe(
      'password',
    );
    expect(classifyInputField(mockInput({ type: 'email', name: 'user_email' }))).toBe('email');
    expect(classifyInputField(mockInput({ type: 'text', placeholder: 'Your email address' }))).toBe(
      'email',
    );
    expect(classifyInputField(mockInput({ type: 'text', name: 'username' }))).toBe('username');
    expect(classifyInputField(mockInput({ type: 'text', name: 'full_name' }))).toBe('full_name');
  });

  it('ignores hidden, disabled, readonly, and non-auth inputs', () => {
    expect(classifyInputField(mockInput({ type: 'hidden', name: 'password' }))).toBeNull();
    expect(classifyInputField(mockInput({ type: 'password', disabled: true }))).toBeNull();
    expect(classifyInputField(mockInput({ type: 'email', readOnly: true }))).toBeNull();
    expect(classifyInputField(mockInput({ type: 'text', name: 'search_query' }))).toBeNull();
  });
});
