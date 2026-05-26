import { describe, expect, it } from 'vitest';
import { createHostLimiter } from '@/lib/security/host-limiter';

describe('host limiter', () => {
  it('applies per-host cooldown', () => {
    let now = 0;
    const hl = createHostLimiter({ capacity: 2, windowMs: 60_000, now: () => now });
    const url = new URL('https://target.example.com/');
    expect(hl.check(url).allowed).toBe(true);
    expect(hl.check(url).allowed).toBe(true);
    expect(hl.check(url).allowed).toBe(false);
  });

  it('isolates different hosts', () => {
    let now = 0;
    const hl = createHostLimiter({ capacity: 1, windowMs: 60_000, now: () => now });
    expect(hl.check(new URL('https://a.example.com/')).allowed).toBe(true);
    expect(hl.check(new URL('https://b.example.com/')).allowed).toBe(true);
    expect(hl.check(new URL('https://a.example.com/')).allowed).toBe(false);
  });

  it('treats different ports as separate keys', () => {
    let now = 0;
    const hl = createHostLimiter({ capacity: 1, windowMs: 60_000, now: () => now });
    expect(hl.check(new URL('https://a.example.com:8443/')).allowed).toBe(true);
    expect(hl.check(new URL('https://a.example.com/')).allowed).toBe(true);
  });
});
