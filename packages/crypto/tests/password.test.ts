import { describe, expect, it } from 'vitest';
import { generateStrongPassword } from '../src';

describe('generateStrongPassword', () => {
  it('generates passwords of requested length with all character classes', () => {
    const pw = generateStrongPassword(20);
    expect(pw).toHaveLength(20);
    expect(/[A-Z]/.test(pw)).toBe(true);
    expect(/[a-z]/.test(pw)).toBe(true);
    expect(/[0-9]/.test(pw)).toBe(true);
    expect(/[!@#$%^&*\-_=+?]/.test(pw)).toBe(true);
  });

  it('produces distinct passwords and rejects invalid lengths', () => {
    expect(generateStrongPassword(16)).not.toBe(generateStrongPassword(16));
    expect(() => generateStrongPassword(8)).toThrow();
    expect(() => generateStrongPassword(200)).toThrow();
  });
});
