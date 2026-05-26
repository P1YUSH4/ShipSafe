import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { safeFetch, FetchError } from '@/lib/scanner/fetcher';
import { SSRFError } from '@/lib/security/ssrf-guard';
import { installFetchMock, restoreFetch } from '../_helpers/fetch-mock';

vi.mock('node:dns/promises', () => ({
  default: {
    lookup: vi.fn(async (host: string) => {
      if (host === 'public.example.com') return [{ address: '93.184.216.34', family: 4 }];
      if (host === 'private.example.com') return [{ address: '10.0.0.1', family: 4 }];
      return [{ address: '93.184.216.34', family: 4 }];
    }),
  },
}));

describe('safeFetch', () => {
  beforeEach(() => installFetchMock());
  afterEach(() => restoreFetch());

  it('returns body for a 200', async () => {
    installFetchMock(async () => new Response('hello', { status: 200 }));
    const r = await safeFetch('https://public.example.com/');
    expect(r.status).toBe(200);
    expect(r.body).toBe('hello');
  });

  it('rejects private hosts via SSRF', async () => {
    await expect(safeFetch('https://private.example.com/')).rejects.toBeInstanceOf(SSRFError);
  });

  it('throws timeout when AbortController fires', async () => {
    installFetchMock(async (_input, init) =>
      new Promise((_res, rej) => {
        (init as RequestInit | undefined)?.signal?.addEventListener('abort', () =>
          rej(Object.assign(new Error('aborted'), { name: 'AbortError' })),
        );
      }),
    );
    await expect(safeFetch('https://public.example.com/', { timeoutMs: 5 })).rejects.toBeInstanceOf(FetchError);
  });

  it('follows redirects but re-checks safety', async () => {
    let call = 0;
    installFetchMock(async () => {
      call++;
      if (call === 1) {
        return new Response(null, { status: 302, headers: { location: 'https://public.example.com/next' } });
      }
      return new Response('done', { status: 200 });
    });
    const r = await safeFetch('https://public.example.com/');
    expect(r.body).toBe('done');
    expect(r.redirectChain.length).toBe(2);
  });

  it('rejects when redirects exceed limit', async () => {
    installFetchMock(async () =>
      new Response(null, { status: 302, headers: { location: 'https://public.example.com/loop' } }),
    );
    await expect(safeFetch('https://public.example.com/', { maxRedirects: 2 })).rejects.toBeInstanceOf(FetchError);
  });
});
