import { describe, expect, it } from 'vitest';
import headersDetector from '@/lib/scanner/detectors/headers';
import type { ScanContext } from '@/lib/scanner/types';
import { createLogger } from '@/lib/utils/logger';

function ctx(headers: Record<string, string>, urlStr = 'https://example.com'): ScanContext {
  return {
    url: new URL(urlStr),
    html: '',
    responseHeaders: new Headers(headers),
    scripts: [],
    inlineScripts: [],
    startedAt: Date.now(),
    logger: createLogger({}),
    meta: { scriptsScanned: 0, totalBytesScanned: 0, pathsProbed: 0 },
  };
}

describe('headers detector', () => {
  it('flags everything missing', async () => {
    const f = await headersDetector.run(ctx({}));
    const titles = f.map((x) => x.title);
    expect(titles).toContain('Content-Security-Policy header is missing');
    expect(titles).toContain('Strict-Transport-Security header is missing');
    expect(titles).toContain('X-Frame-Options header is missing');
    expect(titles).toContain('X-Content-Type-Options header is missing');
    expect(titles).toContain('Referrer-Policy header is missing');
  });

  it('flags HTTP scheme', async () => {
    const f = await headersDetector.run(ctx({}, 'http://example.com'));
    expect(f.some((x) => x.title.includes('plain HTTP'))).toBe(true);
  });

  it('flags CSP with unsafe-inline + unsafe-eval as high', async () => {
    const f = await headersDetector.run(
      ctx({ 'content-security-policy': "default-src 'self' 'unsafe-inline' 'unsafe-eval'" }),
    );
    const csp = f.find((x) => x.title.includes('content-security-policy'));
    expect(csp?.severity).toBe('high');
  });

  it('flags HSTS with short max-age as low', async () => {
    const f = await headersDetector.run(ctx({ 'strict-transport-security': 'max-age=3600' }));
    expect(f.some((x) => x.title.includes('strict-transport-security') && x.severity === 'low')).toBe(true);
  });

  it('flags X-Content-Type-Options that is not nosniff', async () => {
    const f = await headersDetector.run(ctx({ 'x-content-type-options': 'allow' }));
    expect(f.some((x) => x.title.includes('x-content-type-options'))).toBe(true);
  });

  it('passes a fully configured site without findings', async () => {
    const f = await headersDetector.run(
      ctx({
        'content-security-policy': "default-src 'self'",
        'strict-transport-security': 'max-age=63072000',
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=()',
      }),
    );
    expect(f).toHaveLength(0);
  });
});
