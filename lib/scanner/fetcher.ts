import { assertSafeUrl, SSRFError } from '../security/ssrf-guard';
import { getSafeDispatcher } from '../security/safe-dispatcher';

export interface FetchOptions {
  method?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  body?: string;
  /** External abort signal (used to honor a parent scan-level timeout). */
  signal?: AbortSignal;
}

export interface FetchResult {
  url: string;
  status: number;
  headers: Headers;
  body: string;
  bytesRead: number;
  redirectChain: string[];
  durationMs: number;
  truncated: boolean;
}

export class FetchError extends Error {
  constructor(
    message: string,
    public readonly reason: string,
  ) {
    super(message);
    this.name = 'FetchError';
  }
}

const DEFAULT_UA = 'ShipSafe-Scanner/1.0 (+security audit)';
const DEFAULT_TIMEOUT = 10_000;
const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;
const DEFAULT_MAX_REDIRECTS = 5;

async function readBodyCapped(res: Response, maxBytes: number): Promise<{ body: string; bytesRead: number; truncated: boolean }> {
  const reader = res.body?.getReader();
  if (!reader) {
    const text = await res.text();
    if (text.length > maxBytes) {
      return { body: text.slice(0, maxBytes), bytesRead: maxBytes, truncated: true };
    }
    return { body: text, bytesRead: text.length, truncated: false };
  }
  const chunks: Uint8Array[] = [];
  let bytesRead = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    bytesRead += value.byteLength;
    if (bytesRead > maxBytes) {
      truncated = true;
      try { await reader.cancel(); } catch { /* ignore */ }
      const remaining = maxBytes - (bytesRead - value.byteLength);
      if (remaining > 0) chunks.push(value.slice(0, remaining));
      bytesRead = maxBytes;
      break;
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(bytesRead);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  const body = new TextDecoder('utf-8', { fatal: false }).decode(merged);
  return { body, bytesRead, truncated };
}

/**
 * Safe outbound HTTP fetch:
 *  - SSRF-guards every URL (initial + redirects)
 *  - Per-request timeout (AbortController)
 *  - Response body capped at maxBytes; stream is cancelled when exceeded
 *  - Manual redirect handling with maxRedirects
 *  - Never throws for HTTP error status codes; only for network/timeout/SSRF
 */
export async function safeFetch(input: string | URL, opts: FetchOptions = {}): Promise<FetchResult> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT;
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxRedirects = opts.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const method = opts.method ?? 'GET';

  const startedAt = Date.now();
  const redirectChain: string[] = [];
  let current = typeof input === 'string' ? input : input.toString();

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const safe = await assertSafeUrl(current);
    redirectChain.push(safe.toString());

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const parentAbort = () => controller.abort();
    if (opts.signal) {
      if (opts.signal.aborted) controller.abort();
      else opts.signal.addEventListener('abort', parentAbort, { once: true });
    }

    let res: Response;
    try {
      res = await fetch(safe, {
        method,
        headers: { 'User-Agent': DEFAULT_UA, Accept: '*/*', ...(opts.headers ?? {}) },
        redirect: 'manual',
        signal: controller.signal,
        // @ts-expect-error undici Dispatcher is not in lib.dom.d.ts but is accepted by Node fetch.
        dispatcher: getSafeDispatcher(),
        ...(opts.body !== undefined ? { body: opts.body } : {}),
      });
    } catch (err) {
      clearTimeout(timer);
      opts.signal?.removeEventListener('abort', parentAbort);
      if (opts.signal?.aborted) {
        throw new FetchError('Aborted by parent', 'aborted');
      }
      if (controller.signal.aborted) {
        throw new FetchError(`Timeout after ${timeoutMs}ms`, 'timeout');
      }
      const message = err instanceof Error ? err.message : String(err);
      // ESSRF_BLOCKED comes from the safe dispatcher refusing to connect.
      if (/ESSRF_BLOCKED/.test(message) || /private address/i.test(message)) {
        throw new SSRFError('Refused to connect to private address (DNS rebinding defense)', 'private_ip');
      }
      throw new FetchError(`Network error: ${message}`, 'network');
    }
    clearTimeout(timer);
    opts.signal?.removeEventListener('abort', parentAbort);

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) {
        const { body, bytesRead, truncated } = await readBodyCapped(res, maxBytes);
        return { url: safe.toString(), status: res.status, headers: res.headers, body, bytesRead, redirectChain, durationMs: Date.now() - startedAt, truncated };
      }
      current = new URL(location, safe).toString();
      continue;
    }

    const { body, bytesRead, truncated } = await readBodyCapped(res, maxBytes);
    return {
      url: safe.toString(),
      status: res.status,
      headers: res.headers,
      body,
      bytesRead,
      redirectChain,
      durationMs: Date.now() - startedAt,
      truncated,
    };
  }

  throw new FetchError(`Too many redirects (>${maxRedirects})`, 'too_many_redirects');
}

export { SSRFError };
