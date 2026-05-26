import type { Detector, RawFinding } from './base';
import type { ScanContext } from '../types';
import { safeFetch, FetchError } from '../fetcher';
import { SSRFError } from '../../security/ssrf-guard';
import { FIXES } from '../../fixes/database';

const EVIL_ORIGIN = 'https://evil.example.com';

const corsDetector: Detector = {
  id: 'cors',
  name: 'CORS misconfiguration',
  description: 'Sends a cross-origin preflight to check for permissive CORS.',

  async run(context: ScanContext): Promise<RawFinding[]> {
    let res;
    try {
      res = await safeFetch(context.url, {
        method: 'OPTIONS',
        headers: {
          Origin: EVIL_ORIGIN,
          'Access-Control-Request-Method': 'GET',
          'Access-Control-Request-Headers': 'authorization,content-type',
        },
        timeoutMs: 5_000,
        maxBytes: 16 * 1024,
      });
    } catch (err) {
      if (err instanceof FetchError || err instanceof SSRFError) return [];
      throw err;
    }

    const allowOrigin = res.headers.get('access-control-allow-origin');
    const allowCreds = (res.headers.get('access-control-allow-credentials') ?? '').toLowerCase() === 'true';

    if (!allowOrigin) return [];

    const findings: RawFinding[] = [];

    if (allowOrigin === '*' && allowCreds) {
      findings.push({
        detectorId: 'cors',
        severity: 'critical',
        category: 'CORS Misconfiguration',
        title: 'Wildcard CORS origin with credentials',
        description:
          'The server returned Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. Browsers reject this combination, but the server policy itself indicates a broken CORS configuration that may also reflect arbitrary origins.',
        evidence: `Access-Control-Allow-Origin: ${allowOrigin}; Access-Control-Allow-Credentials: ${allowCreds}`,
        location: context.url.toString(),
        fix: FIXES['cors:wildcard-credentials']!,
        cwe: 'CWE-942',
      });
    } else if (allowOrigin === '*') {
      findings.push({
        detectorId: 'cors',
        severity: 'medium',
        category: 'CORS Misconfiguration',
        title: 'Wildcard CORS origin',
        description:
          'Access-Control-Allow-Origin: * allows any site to read responses. Acceptable for fully public APIs but dangerous for anything that returns user-specific data.',
        evidence: `Access-Control-Allow-Origin: ${allowOrigin}`,
        location: context.url.toString(),
        fix: FIXES['cors:wildcard']!,
      });
    } else if (allowOrigin.toLowerCase() === EVIL_ORIGIN.toLowerCase()) {
      findings.push({
        detectorId: 'cors',
        severity: 'high',
        category: 'CORS Misconfiguration',
        title: 'CORS origin reflection',
        description:
          'The server reflected an attacker-controlled Origin header back as Access-Control-Allow-Origin. Combined with credentials, this lets any malicious site read authenticated responses.',
        evidence: `Sent Origin: ${EVIL_ORIGIN}; got Access-Control-Allow-Origin: ${allowOrigin}`,
        location: context.url.toString(),
        fix: FIXES['cors:reflection']!,
        cwe: 'CWE-942',
      });
    }

    return findings;
  },
};

export default corsDetector;
