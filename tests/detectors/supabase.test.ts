import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import supabase from '@/lib/scanner/detectors/supabase';
import type { ScanContext } from '@/lib/scanner/types';
import { createLogger } from '@/lib/utils/logger';
import { installFetchMock, restoreFetch } from '../_helpers/fetch-mock';

vi.mock('node:dns/promises', () => ({
  default: { lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]) },
}));

function ctx(text: string): ScanContext {
  return {
    url: new URL('https://example.com'),
    html: text,
    responseHeaders: new Headers(),
    scripts: [],
    inlineScripts: [],
    startedAt: Date.now(),
    logger: createLogger({}),
    meta: { scriptsScanned: 0, totalBytesScanned: 0, pathsProbed: 0 },
  };
}

const PROJECT = 'https://abcdefghijklmnopqrst.supabase.co';
const JWT =
  'ey' + 'JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'ey' + 'Jpc3MiOiJzdXBhYmFzZSJ9.' +
  'aBcDeFgHiJkLmNoP_qRsTuVwXyZ-0123456789';

describe('supabase detector', () => {
  beforeEach(() => installFetchMock());
  afterEach(() => restoreFetch());

  it('flags public REST listing', async () => {
    installFetchMock(async (input) => {
      const u = typeof input === 'string' ? input : (input as URL).toString();
      if (u.endsWith('/rest/v1/')) {
        return new Response('{"users":"...","accounts":"..."}', {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(null, { status: 404 });
    });
    const f = await supabase.run(ctx(`fetch('${PROJECT}/rest/v1', {apikey:'${JWT}'})`));
    expect(f.some((x) => x.title.includes('publicly enumerable'))).toBe(true);
  });

  it('returns nothing when no supabase URL is present', async () => {
    installFetchMock(async () => new Response(null, { status: 404 }));
    const f = await supabase.run(ctx('hello world'));
    expect(f).toHaveLength(0);
  });
});
