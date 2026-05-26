import { NextResponse } from 'next/server';
import { randomUUID } from 'node:crypto';
import { ScanRequestSchema, normalizeUrl } from '@/lib/security/url-validator';
import { defaultRateLimiter, clientIp } from '@/lib/security/rate-limit';
import { defaultHostLimiter } from '@/lib/security/host-limiter';
import { SSRFError } from '@/lib/security/ssrf-guard';
import { assertRequestAllowed, readBodyCapped, RequestRejectedError } from '@/lib/security/request-guard';
import { scanUrl, ScanTimeoutError } from '@/lib/scanner';
import { logger } from '@/lib/utils/logger';

export const runtime = 'nodejs';
export const maxDuration = 60;

const MAX_BODY_BYTES = 4 * 1024;

function applyHeaders(res: NextResponse, headers: Record<string, string>): NextResponse {
  for (const [k, v] of Object.entries(headers)) res.headers.set(k, v);
  return res;
}

function jsonError(status: number, payload: Record<string, unknown>, headers: Record<string, string>): NextResponse {
  return applyHeaders(NextResponse.json(payload, { status }), headers);
}

/**
 * Map an internal error to a sanitized public message.
 * Never let raw error.message reach the client unless it's a known type.
 */
function sanitize(err: unknown): { status: number; error: string; reason?: string } {
  if (err instanceof RequestRejectedError) {
    return { status: err.status, error: err.message, reason: err.reason };
  }
  if (err instanceof SSRFError) {
    return { status: 400, error: 'Blocked target', reason: err.reason };
  }
  if (err instanceof ScanTimeoutError) {
    return { status: 504, error: 'Scan timed out' };
  }
  return { status: 500, error: 'Internal scan error' };
}

const COMMON_RESPONSE_HEADERS = {
  // Defensive headers on every API response. (next.config.js already applies the
  // same set globally but we re-apply on JSON responses in case Vercel/Next.js
  // doesn't propagate them through NextResponse.json.)
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
  Pragma: 'no-cache',
};

export async function POST(req: Request): Promise<Response> {
  const scanId = randomUUID();
  const log = logger.child({ scanId });

  // ① Front-door request shape checks.
  try {
    assertRequestAllowed(req, { maxBodyBytes: MAX_BODY_BYTES });
  } catch (err) {
    const s = sanitize(err);
    log.warn('api.request_rejected', { reason: s.reason });
    return jsonError(s.status, { error: s.error, reason: s.reason, scanId }, COMMON_RESPONSE_HEADERS);
  }

  // ② Per-client rate limit (token bucket).
  const ip = clientIp(req.headers);
  const rl = defaultRateLimiter.check(ip);
  const rateHeaders = {
    ...COMMON_RESPONSE_HEADERS,
    'X-RateLimit-Limit': String(rl.limit),
    'X-RateLimit-Remaining': String(rl.remaining),
    'X-RateLimit-Reset': String(rl.resetAt),
  };
  if (!rl.allowed) {
    log.warn('api.rate_limited', { ip });
    return jsonError(
      429,
      { error: 'Rate limit exceeded', scanId },
      { ...rateHeaders, 'Retry-After': String(Math.max(1, Math.ceil((rl.resetAt - Date.now()) / 1000))) },
    );
  }

  // ③ Read body with hard size cap.
  let raw: string;
  try {
    raw = await readBodyCapped(req, MAX_BODY_BYTES);
  } catch (err) {
    const s = sanitize(err);
    return jsonError(s.status, { error: s.error, reason: s.reason, scanId }, rateHeaders);
  }

  // ④ Parse + validate body.
  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    return jsonError(400, { error: 'Invalid JSON body', scanId }, rateHeaders);
  }
  const parsed = ScanRequestSchema.safeParse(body);
  if (!parsed.success) {
    return jsonError(400, { error: 'Invalid URL', scanId }, rateHeaders);
  }
  const target = normalizeUrl(parsed.data.url);

  // ⑤ Per-target cooldown (don't let our scanner be used to hammer one host).
  let targetUrl: URL;
  try {
    targetUrl = new URL(target);
  } catch {
    return jsonError(400, { error: 'Invalid URL', scanId }, rateHeaders);
  }
  const hostRl = defaultHostLimiter.check(targetUrl);
  if (!hostRl.allowed) {
    log.warn('api.host_rate_limited', { host: targetUrl.host });
    return jsonError(
      429,
      { error: 'Target host cooldown active', scanId },
      { ...rateHeaders, 'Retry-After': String(Math.max(1, Math.ceil((hostRl.resetAt - Date.now()) / 1000))) },
    );
  }

  // ⑥ Run the scan (SSRF guard, fetch, detectors, scoring inside).
  try {
    const result = await scanUrl(target, { scanId, logger: log });
    return applyHeaders(NextResponse.json(result, { status: 200 }), rateHeaders);
  } catch (err) {
    const s = sanitize(err);
    log.warn('api.scan_failed', { reason: s.reason, errorClass: err instanceof Error ? err.name : 'unknown' });
    return jsonError(s.status, { error: s.error, reason: s.reason, scanId }, rateHeaders);
  }
}

export function GET(): Response {
  return new NextResponse('Method Not Allowed', { status: 405, headers: { Allow: 'POST' } });
}
