import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import cors from '@/lib/scanner/detectors/cors';
import type { ScanContext } from '@/lib/scanner/types';
import { createLogger } from '@/lib/utils/logger';
import { installFetchMock, restoreFetch } from '../_helpers/fetch-mock';

vi.mock('node:dns/promises', () => ({
  default: { lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]) },
}));

function ctx(): ScanContext {
  return {
    url: new URL('https://example.com'),
    html: '',
    responseHeaders: new Headers(),
    scripts: [],
    inlineScripts: [],
    startedAt: Date.now(),
    logger: createLogger({}),
    meta: { scriptsScanned: 0, totalBytesScanned: 0, pathsProbed: 0 },
  };
}

describe('cors detector', () => {
  beforeEach(() => installFetchMock());
  afterEach(() => restoreFetch());

  it('flags wildcard + credentials as critical', async () => {
    installFetchMock(async () =>
      new Response(null, {
        status: 204,
        headers: {
          'access-control-allow-origin': '*',
          'access-control-allow-credentials': 'true',
        },
      }),
    );
    const f = await cors.run(ctx());
    expect(f[0]!.severity).toBe('critical');
  });

  it('flags origin reflection as high', async () => {
    installFetchMock(async () =>
      new Response(null, {
        status: 204,
        headers: { 'access-control-allow-origin': 'https://evil.example.com' },
      }),
    );
    const f = await cors.run(ctx());
    expect(f[0]!.severity).toBe('high');
  });

  it('flags lone wildcard as medium', async () => {
    installFetchMock(async () =>
      new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*' } }),
    );
    const f = await cors.run(ctx());
    expect(f[0]!.severity).toBe('medium');
  });

  it('returns empty when CORS is not exposed', async () => {
    installFetchMock(async () => new Response(null, { status: 204 }));
    const f = await cors.run(ctx());
    expect(f).toHaveLength(0);
  });
});
