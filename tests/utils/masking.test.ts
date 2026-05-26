import { describe, expect, it } from 'vitest';
import { isPlaceholder, looksLikeRealSecret, maskSecret, shannonEntropy } from '@/lib/utils/masking';

describe('maskSecret', () => {
  it('returns short masks for very short input', () => {
    expect(maskSecret('abc')).toBe('***');
  });
  it('preserves prefix and suffix', () => {
    const m = maskSecret('sk-proj-abcdefghijklmnopqrstuvwxyz1234');
    expect(m.startsWith('sk-pro')).toBe(true);
    expect(m.endsWith('1234')).toBe(true);
    expect(m).toContain('…');
  });
});

describe('shannonEntropy', () => {
  it('zero for empty', () => {
    expect(shannonEntropy('')).toBe(0);
  });
  it('low for repetitive', () => {
    expect(shannonEntropy('aaaaaaaaaa')).toBe(0);
  });
  it('high for random-looking', () => {
    expect(shannonEntropy('aB3kQ9zP1xN7vM2c')).toBeGreaterThan(3.5);
  });
});

describe('isPlaceholder', () => {
  it.each([
    'YOUR_API_KEY',
    'your-api-key',
    'sk-proj-xxxxxxxx',
    'example_key',
    'CHANGEME',
    '<your-token>',
    'placeholder',
  ])('flags %s', (v) => {
    expect(isPlaceholder(v)).toBe(true);
  });

  it('does not flag plausible secrets', () => {
    expect(isPlaceholder('aB3kQ9zP1xN7vM2c8sL4dF6gH')).toBe(false);
  });
});

describe('looksLikeRealSecret', () => {
  it('rejects placeholders', () => {
    expect(looksLikeRealSecret('YOUR_API_KEY')).toBe(false);
  });
  it('rejects low-entropy strings', () => {
    expect(looksLikeRealSecret('aaaaaaaaaaaaaaaa')).toBe(false);
  });
  it('accepts high-entropy non-placeholder strings', () => {
    expect(looksLikeRealSecret('aB3kQ9zP1xN7vM2c8sL4dF6gH')).toBe(true);
  });
});
