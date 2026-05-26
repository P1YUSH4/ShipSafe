/**
 * Per-target cooldown limiter.
 *
 * Prevents the scanner from being used to hammer one external host. Each
 * (host, port) gets at most `capacity` scans per `windowMs`; further scans
 * are rejected until the cooldown elapses.
 */

import { createRateLimiter, type RateLimitResult, type RateLimiter } from './rate-limit';

export interface HostLimiterOptions {
  capacity?: number;
  windowMs?: number;
  now?: () => number;
}

export interface HostLimiter {
  check(url: URL): RateLimitResult;
}

const DEFAULT_CAPACITY = 6;
const DEFAULT_WINDOW = 10 * 60 * 1000;

export function createHostLimiter(opts: HostLimiterOptions = {}): HostLimiter {
  const limiter: RateLimiter = createRateLimiter({
    capacity: opts.capacity ?? DEFAULT_CAPACITY,
    windowMs: opts.windowMs ?? DEFAULT_WINDOW,
    ...(opts.now ? { now: opts.now } : {}),
  });
  return {
    check(url: URL) {
      const key = `${url.hostname.toLowerCase()}:${url.port || (url.protocol === 'https:' ? '443' : '80')}`;
      return limiter.check(key);
    },
  };
}

export const defaultHostLimiter = createHostLimiter();
