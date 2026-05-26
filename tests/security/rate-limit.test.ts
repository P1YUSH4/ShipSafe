import { describe, expect, it } from 'vitest';
import { createRateLimiter, clientIp } from '@/lib/security/rate-limit';

describe('rate limiter', () => {
  it('allows requests up to capacity then blocks', () => {
    let now = 0;
    const rl = createRateLimiter({ capacity: 3, windowMs: 60_000, now: () => now });
    expect(rl.check('ip-a').allowed).toBe(true);
    expect(rl.check('ip-a').allowed).toBe(true);
    expect(rl.check('ip-a').allowed).toBe(true);
    const blocked = rl.check('ip-a');
    expect(blocked.allowed).toBe(false);
    expect(blocked.remaining).toBe(0);
    expect(blocked.limit).toBe(3);
    expect(blocked.resetAt).toBeGreaterThan(now);
  });

  it('isolates per key', () => {
    let now = 0;
    const rl = createRateLimiter({ capacity: 1, windowMs: 60_000, now: () => now });
    expect(rl.check('a').allowed).toBe(true);
    expect(rl.check('a').allowed).toBe(false);
    expect(rl.check('b').allowed).toBe(true);
  });

  it('refills over time', () => {
    let now = 0;
    const rl = createRateLimiter({ capacity: 2, windowMs: 2_000, now: () => now });
    expect(rl.check('a').allowed).toBe(true);
    expect(rl.check('a').allowed).toBe(true);
    expect(rl.check('a').allowed).toBe(false);
    now += 1_000;
    expect(rl.check('a').allowed).toBe(true);
  });
});

describe('clientIp', () => {
  it('ignores x-forwarded-for when proxy is not trusted', () => {
    const h = new Headers({ 'x-forwarded-for': '1.2.3.4, 5.6.7.8' });
    expect(clientIp(h, { trustProxy: false, fallback: 'anon' })).toBe('anon');
  });
  it('uses x-forwarded-for when proxy is trusted', () => {
    const h = new Headers({ 'x-forwarded-for': '1.2.3.4, 5.6.7.8' });
    expect(clientIp(h, { trustProxy: true })).toBe('1.2.3.4');
  });
  it('falls back to x-real-ip under trusted proxy', () => {
    const h = new Headers({ 'x-real-ip': '9.9.9.9' });
    expect(clientIp(h, { trustProxy: true })).toBe('9.9.9.9');
  });
  it('falls back to default', () => {
    expect(clientIp(new Headers(), { trustProxy: true, fallback: 'anon' })).toBe('anon');
  });
});
