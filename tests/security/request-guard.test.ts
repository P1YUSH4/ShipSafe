import { describe, expect, it } from 'vitest';
import { assertRequestAllowed, readBodyCapped, RequestRejectedError } from '@/lib/security/request-guard';

function req(init: { method?: string; headers?: Record<string, string>; url?: string }): Request {
  return new Request(init.url ?? 'https://shipsafe.local/api/scan', {
    method: init.method ?? 'POST',
    headers: init.headers ?? {},
  });
}

describe('assertRequestAllowed', () => {
  it('rejects GET', () => {
    expect(() => assertRequestAllowed(req({ method: 'GET', headers: { 'content-type': 'application/json' } }))).toThrowError(RequestRejectedError);
  });

  it('rejects wrong content-type', () => {
    expect(() => assertRequestAllowed(req({ headers: { 'content-type': 'text/plain' } }))).toThrowError(/Content-Type/);
  });

  it('accepts application/json with charset', () => {
    expect(() => assertRequestAllowed(req({ headers: { 'content-type': 'application/json; charset=utf-8' } }))).not.toThrow();
  });

  it('rejects content-length over cap', () => {
    expect(() =>
      assertRequestAllowed(req({ headers: { 'content-type': 'application/json', 'content-length': String(1024 * 1024) } })),
    ).toThrowError(/too large/);
  });

  it('rejects cross-site requests by default (Sec-Fetch-Site)', () => {
    expect(() =>
      assertRequestAllowed(
        req({ headers: { 'content-type': 'application/json', 'sec-fetch-site': 'cross-site', origin: 'https://evil.example.com' } }),
      ),
    ).toThrowError(/Cross-site/);
  });

  it('allows same-origin Sec-Fetch-Site', () => {
    expect(() =>
      assertRequestAllowed(req({ headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' } })),
    ).not.toThrow();
  });

  it('allows cross-site when origin is in the trust list', () => {
    expect(() =>
      assertRequestAllowed(
        req({
          headers: {
            'content-type': 'application/json',
            'sec-fetch-site': 'cross-site',
            origin: 'https://friend.example.com',
          },
        }),
        { trustedOrigins: ['https://friend.example.com'] },
      ),
    ).not.toThrow();
  });

  it('without Sec-Fetch-Site, rejects mismatched Origin host', () => {
    expect(() =>
      assertRequestAllowed(
        req({
          url: 'https://shipsafe.local/api/scan',
          headers: { 'content-type': 'application/json', origin: 'https://evil.example.com' },
        }),
      ),
    ).toThrowError(/Cross-origin/);
  });

  it('without Sec-Fetch-Site, allows same-host Origin', () => {
    expect(() =>
      assertRequestAllowed(
        req({
          url: 'https://shipsafe.local/api/scan',
          headers: { 'content-type': 'application/json', origin: 'https://shipsafe.local' },
        }),
      ),
    ).not.toThrow();
  });
});

describe('readBodyCapped', () => {
  it('reads small bodies in full', async () => {
    const r = new Request('https://x/y', { method: 'POST', body: 'hello' });
    expect(await readBodyCapped(r, 1024)).toBe('hello');
  });

  it('throws on oversize bodies', async () => {
    const big = 'x'.repeat(100);
    const r = new Request('https://x/y', { method: 'POST', body: big });
    await expect(readBodyCapped(r, 50)).rejects.toThrowError(/too large/);
  });
});
