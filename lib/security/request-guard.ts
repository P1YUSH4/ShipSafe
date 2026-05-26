/**
 * Request-level guards applied before any expensive work runs.
 * Encodes: method allowlist, content-type allowlist, body-size cap,
 * and a CSRF defense via Origin / Sec-Fetch-Site checks.
 */

export class RequestRejectedError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly reason: string,
  ) {
    super(message);
    this.name = 'RequestRejectedError';
  }
}

export interface RequestGuardOptions {
  allowedMethods?: ReadonlySet<string>;
  allowedContentTypes?: ReadonlyArray<string>;
  maxBodyBytes?: number;
  /**
   * Allowed origins for state-changing requests. Pass an empty list to
   * accept only same-origin requests (the default).
   */
  trustedOrigins?: ReadonlyArray<string>;
}

const DEFAULTS: Required<RequestGuardOptions> = {
  allowedMethods: new Set(['POST']),
  allowedContentTypes: ['application/json'],
  maxBodyBytes: 4 * 1024,
  trustedOrigins: [],
};

function getHost(req: Request): string | null {
  const u = (() => {
    try {
      return new URL(req.url);
    } catch {
      return null;
    }
  })();
  if (!u) return null;
  return u.host.toLowerCase();
}

/**
 * Check that `req` is allowed past the front door. Throws RequestRejectedError
 * with an appropriate HTTP status if anything looks off.
 */
export function assertRequestAllowed(req: Request, opts: RequestGuardOptions = {}): void {
  const cfg: Required<RequestGuardOptions> = { ...DEFAULTS, ...opts };

  // 1. Method allowlist.
  if (!cfg.allowedMethods.has(req.method.toUpperCase())) {
    throw new RequestRejectedError('Method not allowed', 405, 'method_not_allowed');
  }

  // 2. Content-type allowlist (only meaningful when there's a body).
  const ct = (req.headers.get('content-type') ?? '').split(';')[0]?.trim().toLowerCase() ?? '';
  if (!cfg.allowedContentTypes.includes(ct)) {
    throw new RequestRejectedError('Unsupported Content-Type', 415, 'unsupported_media_type');
  }

  // 3. Body-size cap (we still need to read body, but a Content-Length lie
  //    will be caught when we actually parse; this gates obvious abuse early).
  const len = Number(req.headers.get('content-length') ?? '0');
  if (Number.isFinite(len) && len > cfg.maxBodyBytes) {
    throw new RequestRejectedError('Request body too large', 413, 'body_too_large');
  }

  // 4. CSRF defense.
  //    Modern browsers send Sec-Fetch-Site on cross-site requests.
  //    Same-origin / same-site / none → allowed. cross-site → must be in the trust list.
  const sfs = (req.headers.get('sec-fetch-site') ?? '').toLowerCase();
  if (sfs === 'cross-site') {
    const origin = (req.headers.get('origin') ?? '').toLowerCase();
    if (!cfg.trustedOrigins.map((o) => o.toLowerCase()).includes(origin)) {
      throw new RequestRejectedError('Cross-site request blocked', 403, 'csrf_blocked');
    }
  } else {
    // Older / non-browser clients without Sec-Fetch-Site: fall back to Origin === Host.
    const origin = req.headers.get('origin');
    if (origin) {
      const originHost = (() => {
        try {
          return new URL(origin).host.toLowerCase();
        } catch {
          return null;
        }
      })();
      const requestHost = getHost(req);
      if (originHost && requestHost && originHost !== requestHost) {
        if (!cfg.trustedOrigins.map((o) => o.toLowerCase()).includes(origin.toLowerCase())) {
          throw new RequestRejectedError('Cross-origin request blocked', 403, 'csrf_blocked');
        }
      }
    }
  }
}

/**
 * Read the request body with a hard byte cap. Use this instead of req.json()
 * directly so a giant payload cannot exhaust memory.
 */
export async function readBodyCapped(req: Request, maxBytes: number): Promise<string> {
  const reader = req.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let read = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    read += value.byteLength;
    if (read > maxBytes) {
      try {
        await reader.cancel();
      } catch {
        /* ignore */
      }
      throw new RequestRejectedError('Request body too large', 413, 'body_too_large');
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(read);
  let off = 0;
  for (const c of chunks) {
    buf.set(c, off);
    off += c.byteLength;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(buf);
}
