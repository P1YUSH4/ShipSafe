import { vi } from 'vitest';

export function installFetchMock(impl?: (input: unknown, init?: unknown) => Promise<Response>): ReturnType<typeof vi.fn> {
  const fn = vi.fn(impl ?? (async () => new Response('', { status: 200 })));
  vi.stubGlobal('fetch', fn);
  return fn;
}

export function restoreFetch(): void {
  vi.unstubAllGlobals();
}
