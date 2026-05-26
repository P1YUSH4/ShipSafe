import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import exposedPaths from '@/lib/scanner/detectors/exposed-paths';
import type { ScanContext } from '@/lib/scanner/types';
import { createLogger } from '@/lib/utils/logger';
import { installFetchMock, restoreFetch } from '../_helpers/fetch-mock';

vi.mock('node:dns/promises', () => ({
  default: { lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]) },
}));

const ORIGIN = 'https://target.example.com';

function makeContext(): ScanContext {
  return {
    url: new URL(ORIGIN),
    html: '',
    responseHeaders: new Headers(),
    scripts: [],
    inlineScripts: [],
    startedAt: Date.now(),
    logger: createLogger({}),
    meta: { scriptsScanned: 0, totalBytesScanned: 0, pathsProbed: 0 },
  };
}

function mockResponse(body: string, status = 200, contentType = 'text/plain'): Response {
  return new Response(body, { status, headers: { 'content-type': contentType } });
}

describe('exposed-paths detector', () => {
  beforeEach(() => installFetchMock());
  afterEach(() => restoreFetch());

  it('finds .env when content matches', async () => {
    installFetchMock(async (input) => {
      const u = typeof input === 'string' ? input : (input as URL).toString();
      if (u.endsWith('/.env')) return mockResponse('DATABASE_URL=postgres://x\nAPI_KEY=abc\n');
      return mockResponse('not found', 404);
    });
    const f = await exposedPaths.run(makeContext());
    expect(f.some((x) => x.title.includes('Environment file'))).toBe(true);
  });

  it('suppresses findings when site has SPA fallback', async () => {
    const SPA_BODY = '<!doctype html><html><body>app shell</body></html>';
    installFetchMock(async () => mockResponse(SPA_BODY, 200, 'text/html'));
    const f = await exposedPaths.run(makeContext());
    expect(f).toHaveLength(0);
  });

  it('flags backup archive', async () => {
    installFetchMock(async (input) => {
      const u = typeof input === 'string' ? input : (input as URL).toString();
      if (u.endsWith('/backup.zip')) return mockResponse('PK\x03\x04...');
      return mockResponse('not found', 404);
    });
    const f = await exposedPaths.run(makeContext());
    expect(f.some((x) => x.title.includes('backup.zip'))).toBe(true);
  });
});
