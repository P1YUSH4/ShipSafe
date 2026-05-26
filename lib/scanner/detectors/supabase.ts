import type { Detector, RawFinding } from './base';
import type { ScanContext } from '../types';
import { safeFetch, FetchError } from '../fetcher';
import { SSRFError } from '../../security/ssrf-guard';
import { FIXES } from '../../fixes/database';

const SUPABASE_URL_RE = /https:\/\/([a-z0-9]{20})\.supabase\.co/g;
const JWT_RE = /eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g;

function collectAllText(context: ScanContext): string {
  return [context.html, ...context.inlineScripts, ...context.scripts.map((s) => s.content)].join('\n');
}

const supabaseDetector: Detector = {
  id: 'supabase',
  name: 'Supabase exposure',
  description: 'Probes Supabase REST/auth/storage endpoints for misconfigured RLS.',

  async run(context: ScanContext): Promise<RawFinding[]> {
    const text = collectAllText(context);
    const urls = new Set<string>();
    SUPABASE_URL_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = SUPABASE_URL_RE.exec(text)) !== null) urls.add(m[0]);

    const jwts = new Set<string>();
    JWT_RE.lastIndex = 0;
    while ((m = JWT_RE.exec(text)) !== null) jwts.add(m[0]);
    const jwt = jwts.values().next().value as string | undefined;
    if (!jwt || urls.size === 0) return [];

    const findings: RawFinding[] = [];
    let probesRun = 0;
    const MAX_PROBES = 3;

    for (const base of urls) {
      if (probesRun >= MAX_PROBES) break;

      try {
        probesRun++;
        const res = await safeFetch(`${base}/rest/v1/`, {
          headers: { apikey: jwt, Authorization: `Bearer ${jwt}` },
          timeoutMs: 3_000,
          maxBytes: 256 * 1024,
        });
        context.meta.pathsProbed++;
        if (res.status === 200 && res.body.length > 0 && /[{\[]/.test(res.body.charAt(0))) {
          findings.push({
            detectorId: 'supabase',
            severity: 'critical',
            category: 'Database Misconfiguration',
            title: 'Supabase database schema is publicly enumerable',
            description:
              'The Supabase REST endpoint returned table information using the anon key. This typically means Row Level Security is disabled or misconfigured on at least one table, allowing public read access.',
            evidence: res.body.slice(0, 200),
            location: `${base}/rest/v1/`,
            fix: FIXES['supabase:rls']!,
            references: ['https://supabase.com/docs/guides/auth/row-level-security'],
            cwe: 'CWE-284',
          });
        }
      } catch (err) {
        if (!(err instanceof FetchError) && !(err instanceof SSRFError)) throw err;
      }

      if (probesRun >= MAX_PROBES) break;
      try {
        probesRun++;
        const res = await safeFetch(`${base}/storage/v1/bucket`, {
          headers: { apikey: jwt, Authorization: `Bearer ${jwt}` },
          timeoutMs: 3_000,
          maxBytes: 64 * 1024,
        });
        context.meta.pathsProbed++;
        if (res.status === 200 && /^\s*\[/.test(res.body)) {
          findings.push({
            detectorId: 'supabase',
            severity: 'high',
            category: 'Storage Misconfiguration',
            title: 'Supabase storage buckets listable with anon key',
            description:
              'Storage bucket listing succeeded with the public anon key. Verify that bucket policies require auth and that public buckets do not contain sensitive files.',
            evidence: res.body.slice(0, 200),
            location: `${base}/storage/v1/bucket`,
            fix: FIXES['supabase:storage']!,
            cwe: 'CWE-284',
          });
        }
      } catch (err) {
        if (!(err instanceof FetchError) && !(err instanceof SSRFError)) throw err;
      }

      if (probesRun >= MAX_PROBES) break;
      try {
        probesRun++;
        const res = await safeFetch(`${base}/auth/v1/settings`, {
          headers: { apikey: jwt },
          timeoutMs: 3_000,
          maxBytes: 64 * 1024,
        });
        context.meta.pathsProbed++;
        if (res.status === 200 && res.body.includes('external')) {
          findings.push({
            detectorId: 'supabase',
            severity: 'info',
            category: 'Information Disclosure',
            title: 'Supabase auth settings publicly readable',
            description:
              'The /auth/v1/settings endpoint discloses enabled providers. This is normal Supabase behavior but listed for completeness.',
            evidence: res.body.slice(0, 200),
            location: `${base}/auth/v1/settings`,
            fix: FIXES['supabase:settings']!,
          });
        }
      } catch (err) {
        if (!(err instanceof FetchError) && !(err instanceof SSRFError)) throw err;
      }
    }

    return findings;
  },
};

export default supabaseDetector;
