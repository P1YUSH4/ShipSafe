import { describe, expect, it } from 'vitest';
import cookies from '@/lib/scanner/detectors/cookies';
import type { ScanContext } from '@/lib/scanner/types';
import { createLogger } from '@/lib/utils/logger';

function ctx(setCookies: string[], proto: 'http' | 'https' = 'https'): ScanContext {
  const h = new Headers();
  for (const c of setCookies) h.append('set-cookie', c);
  return {
    url: new URL(`${proto}://example.com`),
    html: '',
    responseHeaders: h,
    scripts: [],
    inlineScripts: [],
    startedAt: Date.now(),
    logger: createLogger({}),
    meta: { scriptsScanned: 0, totalBytesScanned: 0, pathsProbed: 0 },
  };
}

describe('cookies detector', () => {
  it('flags session cookie missing HttpOnly', async () => {
    const f = await cookies.run(ctx(['sessionId=abc; Secure; SameSite=Lax']));
    expect(f.some((x) => x.title.includes('HttpOnly'))).toBe(true);
  });

  it('flags missing Secure on HTTPS', async () => {
    const f = await cookies.run(ctx(['foo=bar; SameSite=Lax']));
    expect(f.some((x) => x.title.includes('Secure'))).toBe(true);
  });

  it('flags missing SameSite', async () => {
    const f = await cookies.run(ctx(['foo=bar; Secure']));
    expect(f.some((x) => x.title.includes('SameSite'))).toBe(true);
  });

  it('clean cookies emit no findings', async () => {
    const f = await cookies.run(ctx(['sessionId=abc; Secure; HttpOnly; SameSite=Lax']));
    expect(f).toHaveLength(0);
  });
});
