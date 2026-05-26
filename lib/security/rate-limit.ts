export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAt: number;
}

export interface RateLimiter {
  check(key: string): RateLimitResult;
}

interface Bucket {
  tokens: number;
  lastRefill: number;
}

export interface RateLimitOptions {
  capacity: number;
  windowMs: number;
  now?: () => number;
}

export function createRateLimiter(opts: RateLimitOptions): RateLimiter {
  const buckets = new Map<string, Bucket>();
  const now = opts.now ?? Date.now;
  const refillRate = opts.capacity / opts.windowMs;

  return {
    check(key: string): RateLimitResult {
      const t = now();
      let b = buckets.get(key);
      if (!b) {
        b = { tokens: opts.capacity, lastRefill: t };
        buckets.set(key, b);
      }
      const elapsed = t - b.lastRefill;
      b.tokens = Math.min(opts.capacity, b.tokens + elapsed * refillRate);
      b.lastRefill = t;

      const allowed = b.tokens >= 1;
      if (allowed) b.tokens -= 1;

      const tokensNeeded = Math.max(0, 1 - b.tokens);
      const msUntilNext = allowed ? 0 : Math.ceil(tokensNeeded / refillRate);

      return {
        allowed,
        limit: opts.capacity,
        remaining: Math.max(0, Math.floor(b.tokens)),
        resetAt: t + msUntilNext,
      };
    },
  };
}

export const defaultRateLimiter = createRateLimiter({
  capacity: 10,
  windowMs: 60 * 60 * 1000,
});

/**
 * Resolve the client IP for rate-limiting purposes.
 *
 * Only honors X-Forwarded-For / X-Real-IP when `trustProxy` is true — typically
 * gated on a TRUST_PROXY=1 env var so the app cannot be bypassed by sending a
 * spoofed header when running without a known reverse proxy in front.
 */
export function clientIp(
  headers: Headers,
  opts: { trustProxy?: boolean; fallback?: string } = {},
): string {
  const trustProxy = opts.trustProxy ?? process.env.TRUST_PROXY === '1';
  const fallback = opts.fallback ?? 'unknown';
  if (trustProxy) {
    const fwd = headers.get('x-forwarded-for');
    if (fwd) {
      const first = fwd.split(',')[0]?.trim();
      if (first) return first;
    }
    const real = headers.get('x-real-ip');
    if (real) return real;
  }
  return fallback;
}
