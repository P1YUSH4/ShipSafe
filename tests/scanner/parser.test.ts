import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fetchAndParse } from '@/lib/scanner/parser';
import { createLogger } from '@/lib/utils/logger';
import { installFetchMock, restoreFetch } from '../_helpers/fetch-mock';

vi.mock('node:dns/promises', () => ({
  default: { lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]) },
}));

describe('fetchAndParse', () => {
  beforeEach(() => installFetchMock());
  afterEach(() => restoreFetch());

  it('extracts inline + external scripts', async () => {
    installFetchMock(async (input) => {
      const u = typeof input === 'string' ? input : (input as URL).toString();
      if (u === 'https://example.com/' || u === 'https://example.com') {
        return new Response(
          `<html><head>
            <script>console.log("inline")</script>
            <script src="/static/app.js"></script>
          </head></html>`,
          { status: 200, headers: { 'content-type': 'text/html' } },
        );
      }
      if (u.endsWith('/static/app.js')) return new Response('var X=1;', { status: 200 });
      return new Response('', { status: 404 });
    });
    const parsed = await fetchAndParse(new URL('https://example.com/'), createLogger({}));
    expect(parsed.inlineScripts).toHaveLength(1);
    expect(parsed.scripts).toHaveLength(1);
    expect(parsed.scripts[0]!.content).toContain('var X=1');
  });
});
