import type { Detector, RawFinding } from './base';
import type { ScanContext } from '../types';
import { safeFetch, FetchError } from '../fetcher';
import { SSRFError } from '../../security/ssrf-guard';
import { pool } from '../../utils/concurrent';
import { FIXES } from '../../fixes/database';

const SOURCEMAP_RE = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/;

const sourceMapsDetector: Detector = {
  id: 'source-maps',
  name: 'Source maps',
  description: 'Detects production-served source maps that leak original code.',

  async run(context: ScanContext): Promise<RawFinding[]> {
    const candidates: { scriptUrl: string; mapUrl: string }[] = [];

    for (const s of context.scripts) {
      const lastChunk = s.content.slice(-512);
      const m = lastChunk.match(SOURCEMAP_RE);
      if (m && m[1]) {
        try {
          const mapUrl = new URL(m[1], s.url).toString();
          if (!mapUrl.startsWith('data:')) candidates.push({ scriptUrl: s.url, mapUrl });
        } catch {
          /* ignore */
        }
      }
    }

    if (candidates.length === 0) return [];

    const settled = await pool(
      candidates.map((c) => async () => {
        try {
          const res = await safeFetch(c.mapUrl, { timeoutMs: 5_000, maxBytes: 1024 * 1024 });
          if (res.status === 200 && /"version"\s*:|"sources"\s*:/.test(res.body)) {
            return c;
          }
        } catch (err) {
          if (!(err instanceof FetchError) && !(err instanceof SSRFError)) throw err;
        }
        return null;
      }),
      4,
    );

    const findings: RawFinding[] = [];
    for (const s of settled) {
      if (s.ok && s.value) {
        findings.push({
          detectorId: 'source-maps',
          severity: 'medium',
          category: 'Source Code Disclosure',
          title: 'Source map exposed in production',
          description:
            'A JavaScript source map was publicly accessible. Source maps reveal the original source code, including comments, internal API paths, and developer file structure. Strip source maps from production builds or restrict access.',
          evidence: s.value.mapUrl,
          location: s.value.scriptUrl,
          fix: FIXES['source-maps:strip']!,
        });
      }
    }
    return findings;
  },
};

export default sourceMapsDetector;
