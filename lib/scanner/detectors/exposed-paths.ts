import type { Detector, RawFinding } from './base';
import type { ScanContext, Severity } from '../types';
import { safeFetch, FetchError } from '../fetcher';
import { SSRFError } from '../../security/ssrf-guard';
import { pool } from '../../utils/concurrent';
import { FIXES } from '../../fixes/database';

interface PathRule {
  path: string;
  severity: Severity;
  fixId: string;
  category: string;
  title: string;
  description: string;
  matchContent?: (body: string, contentType: string) => boolean;
}

const PATHS: PathRule[] = [
  {
    path: '/.env',
    severity: 'critical',
    fixId: 'paths:env',
    category: 'Exposed Configuration File',
    title: 'Environment file (.env) is publicly accessible',
    description: '.env files contain secrets. They must never be served to the public.',
    matchContent: (b, ct) => /text|octet|plain/.test(ct) && /^[A-Z_]+=/m.test(b),
  },
  { path: '/.env.local', severity: 'critical', fixId: 'paths:env', category: 'Exposed Configuration File', title: '.env.local is publicly accessible', description: 'Local env file should never be deployed.', matchContent: (b, ct) => /text|octet|plain/.test(ct) && /^[A-Z_]+=/m.test(b) },
  { path: '/.env.production', severity: 'critical', fixId: 'paths:env', category: 'Exposed Configuration File', title: '.env.production is publicly accessible', description: 'Production env file is exposed.', matchContent: (b, ct) => /text|octet|plain/.test(ct) && /^[A-Z_]+=/m.test(b) },
  { path: '/.git/config', severity: 'critical', fixId: 'paths:git', category: 'Exposed VCS Metadata', title: '.git/config is publicly accessible', description: 'The .git directory exposes your full source history, branch info, and possibly remote URLs.', matchContent: (b) => /\[core\]/i.test(b) },
  { path: '/.git/HEAD', severity: 'critical', fixId: 'paths:git', category: 'Exposed VCS Metadata', title: '.git/HEAD is publicly accessible', description: 'The .git directory is exposed; attackers can reconstruct source code.', matchContent: (b) => /^ref:/i.test(b) },
  { path: '/.DS_Store', severity: 'low', fixId: 'paths:dsstore', category: 'Exposed Metadata', title: '.DS_Store is publicly accessible', description: 'macOS metadata file leaks file/directory names from the developer machine.' },
  { path: '/package.json', severity: 'medium', fixId: 'paths:package-json', category: 'Exposed Metadata', title: 'package.json is publicly accessible', description: 'package.json reveals dependencies and their versions, aiding attackers in CVE targeting.', matchContent: (b) => { try { const j = JSON.parse(b); return typeof j === 'object' && j !== null && 'dependencies' in j; } catch { return false; } } },
  { path: '/package-lock.json', severity: 'low', fixId: 'paths:package-json', category: 'Exposed Metadata', title: 'package-lock.json is publicly accessible', description: 'Lockfile reveals exact dependency versions.', matchContent: (b) => /"lockfileVersion"/.test(b) },
  { path: '/next.config.js', severity: 'medium', fixId: 'paths:configs', category: 'Exposed Configuration', title: 'next.config.js is publicly accessible', description: 'Next.js config file should not be served.', matchContent: (b) => /module\.exports|export default/i.test(b) },
  { path: '/.next/build-manifest.json', severity: 'low', fixId: 'paths:configs', category: 'Exposed Build Artifact', title: 'Next.js build manifest is publicly accessible', description: 'Build manifest reveals internal routing structure.' },
  { path: '/admin', severity: 'high', fixId: 'paths:admin', category: 'Exposed Admin Interface', title: 'Admin route returns 200 without redirect', description: '/admin returned a 200 response. Confirm it requires authentication.' },
  { path: '/admin/', severity: 'high', fixId: 'paths:admin', category: 'Exposed Admin Interface', title: '/admin/ route returns 200 without redirect', description: '/admin/ returned a 200 response.' },
  { path: '/api/admin', severity: 'high', fixId: 'paths:admin', category: 'Exposed Admin API', title: 'Admin API endpoint reachable', description: '/api/admin returned a 200 response without redirecting to login.' },
  { path: '/phpinfo.php', severity: 'high', fixId: 'paths:phpinfo', category: 'Exposed Diagnostic', title: 'phpinfo.php is publicly accessible', description: 'phpinfo() output leaks server config, env vars, and module versions.' },
  { path: '/.well-known/security.txt', severity: 'info', fixId: 'paths:security-txt', category: 'Good Practice', title: 'security.txt is present', description: 'A security.txt file is published — good practice for vulnerability disclosure.' },
  { path: '/robots.txt', severity: 'info', fixId: 'paths:robots', category: 'Information', title: 'robots.txt is present', description: 'robots.txt was found. Review for sensitive Disallow entries that hint at hidden paths.' },
  { path: '/sitemap.xml', severity: 'info', fixId: 'paths:sitemap', category: 'Information', title: 'sitemap.xml is present', description: 'sitemap.xml is publicly accessible.' },
  { path: '/backup.zip', severity: 'critical', fixId: 'paths:backup', category: 'Exposed Backup', title: 'backup.zip is publicly accessible', description: 'A backup archive is publicly downloadable.' },
  { path: '/backup.tar.gz', severity: 'critical', fixId: 'paths:backup', category: 'Exposed Backup', title: 'backup.tar.gz is publicly accessible', description: 'A backup archive is publicly downloadable.' },
  { path: '/db.sql', severity: 'critical', fixId: 'paths:backup', category: 'Exposed Backup', title: 'db.sql is publicly accessible', description: 'A database dump is publicly downloadable.' },
  { path: '/dump.sql', severity: 'critical', fixId: 'paths:backup', category: 'Exposed Backup', title: 'dump.sql is publicly accessible', description: 'A database dump is publicly downloadable.' },
];

const CANARY = '/this-path-definitely-does-not-exist-shipsafe-canary-9f2a';

async function probe(base: URL, path: string): Promise<{ status: number; body: string; ct: string } | null> {
  try {
    const r = await safeFetch(new URL(path, base), { timeoutMs: 5_000, maxBytes: 256 * 1024 });
    return { status: r.status, body: r.body, ct: r.headers.get('content-type') ?? '' };
  } catch (err) {
    if (err instanceof FetchError || err instanceof SSRFError) return null;
    throw err;
  }
}

const exposedPathsDetector: Detector = {
  id: 'exposed-paths',
  name: 'Exposed paths',
  description: 'Probes common sensitive paths (.env, .git, /admin, backups, etc.).',

  async run(context: ScanContext): Promise<RawFinding[]> {
    const base = context.url;

    const canary = await probe(base, CANARY);
    context.meta.pathsProbed++;
    const spaFallback = canary !== null && canary.status === 200;
    const canaryBodyLen = canary?.body.length ?? -1;

    const results = await pool(
      PATHS.map((rule) => async () => {
        const r = await probe(base, rule.path);
        context.meta.pathsProbed++;
        return { rule, result: r } as const;
      }),
      6,
    );

    const findings: RawFinding[] = [];
    for (const s of results) {
      if (!s.ok || !s.value.result) continue;
      const { rule, result } = s.value;

      if (rule.severity === 'info' && result.status !== 200) continue;
      if (result.status < 200 || result.status >= 400) continue;

      if (spaFallback && Math.abs(result.body.length - canaryBodyLen) < 32) continue;

      if (rule.matchContent) {
        if (!rule.matchContent(result.body, result.ct)) continue;
      }

      findings.push({
        detectorId: 'exposed-paths',
        severity: rule.severity,
        category: rule.category,
        title: rule.title,
        description: rule.description,
        evidence: result.body.slice(0, 160),
        location: new URL(rule.path, base).toString(),
        fix: FIXES[rule.fixId] ?? FIXES['paths:generic']!,
      });
    }

    return findings;
  },
};

export default exposedPathsDetector;
