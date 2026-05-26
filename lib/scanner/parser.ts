import * as cheerio from 'cheerio';
import { safeFetch, FetchError } from './fetcher';
import { SSRFError } from '../security/ssrf-guard';
import { pool } from '../utils/concurrent';
import type { Logger } from '../utils/logger';
import type { ScriptResource } from './types';

export interface ParsedDocument {
  html: string;
  headers: Headers;
  scripts: ScriptResource[];
  inlineScripts: string[];
  scriptSrcs: string[];
  totalBytesScanned: number;
}

const MAX_SCRIPTS = 25;
const SCRIPT_CONCURRENCY = 6;

export async function fetchAndParse(
  target: URL,
  logger: Logger,
  signal?: AbortSignal,
): Promise<ParsedDocument> {
  const root = await safeFetch(target, signal ? { signal } : {});
  const html = root.body;
  const $ = cheerio.load(html);

  const inlineScripts: string[] = [];
  const externalSrcs: string[] = [];

  $('script').each((_, el) => {
    const src = $(el).attr('src');
    if (src) {
      externalSrcs.push(src);
    } else {
      const content = $(el).text();
      if (content.trim().length > 0) inlineScripts.push(content);
    }
  });

  const resolved = externalSrcs
    .map((src) => {
      try {
        return new URL(src, target).toString();
      } catch {
        return null;
      }
    })
    .filter((u): u is string => u !== null)
    .slice(0, MAX_SCRIPTS);

  const settled = await pool(
    resolved.map((u) => async () => {
      try {
        const r = await safeFetch(u, {
          timeoutMs: 8_000,
          maxBytes: 3 * 1024 * 1024,
          ...(signal ? { signal } : {}),
        });
        return { url: u, content: r.body, bytes: r.bytesRead } as const;
      } catch (err) {
        if (err instanceof FetchError || err instanceof SSRFError) {
          logger.debug('script.fetch_failed', { url: u, reason: err.message });
          return null;
        }
        throw err;
      }
    }),
    SCRIPT_CONCURRENCY,
  );

  const scripts: ScriptResource[] = [];
  let totalBytesScanned = root.bytesRead;
  for (const s of settled) {
    if (s.ok && s.value) {
      scripts.push({ url: s.value.url, content: s.value.content });
      totalBytesScanned += s.value.bytes;
    }
  }

  return {
    html,
    headers: root.headers,
    scripts,
    inlineScripts,
    scriptSrcs: resolved,
    totalBytesScanned,
  };
}
