import type { Detector, RawFinding } from './base';
import type { ScanContext } from '../types';
import { FIXES } from '../../fixes/database';

interface ParsedCookie {
  name: string;
  attrs: Map<string, string | true>;
  raw: string;
}

function parseSetCookies(headers: Headers): ParsedCookie[] {
  // Headers.getSetCookie is the only reliable way to get all Set-Cookie values.
  const getter = (headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const values: string[] = typeof getter === 'function'
    ? getter.call(headers)
    : (headers.get('set-cookie') ? [headers.get('set-cookie') as string] : []);

  return values.map((raw) => {
    const parts = raw.split(';').map((p) => p.trim()).filter(Boolean);
    const head = parts[0] ?? '';
    const eq = head.indexOf('=');
    const name = eq === -1 ? head : head.slice(0, eq);
    const attrs = new Map<string, string | true>();
    for (const p of parts.slice(1)) {
      const i = p.indexOf('=');
      if (i === -1) attrs.set(p.toLowerCase(), true);
      else attrs.set(p.slice(0, i).toLowerCase(), p.slice(i + 1));
    }
    return { name, attrs, raw };
  });
}

const SESSION_HINT = /session|sid|auth|token/i;

const cookiesDetector: Detector = {
  id: 'cookies',
  name: 'Cookie security flags',
  description: 'Checks Set-Cookie headers for Secure, HttpOnly, and SameSite flags.',

  async run(context: ScanContext): Promise<RawFinding[]> {
    const isHttps = context.url.protocol === 'https:';
    const cookies = parseSetCookies(context.responseHeaders);
    const findings: RawFinding[] = [];

    for (const c of cookies) {
      if (isHttps && !c.attrs.has('secure')) {
        findings.push({
          detectorId: 'cookies',
          severity: 'medium',
          category: 'Cookie Misconfiguration',
          title: `Cookie "${c.name}" missing Secure flag`,
          description:
            'The cookie can be transmitted over plaintext HTTP. On HTTPS sites all cookies should set the Secure flag.',
          evidence: c.raw.slice(0, 200),
          location: context.url.toString(),
          fix: FIXES['cookies:secure']!,
        });
      }
      if (SESSION_HINT.test(c.name) && !c.attrs.has('httponly')) {
        findings.push({
          detectorId: 'cookies',
          severity: 'high',
          category: 'Cookie Misconfiguration',
          title: `Session-like cookie "${c.name}" missing HttpOnly flag`,
          description:
            'Session/auth cookies should set HttpOnly so they are inaccessible to JavaScript, mitigating XSS-based session theft.',
          evidence: c.raw.slice(0, 200),
          location: context.url.toString(),
          fix: FIXES['cookies:httponly']!,
          cwe: 'CWE-1004',
        });
      }
      if (!c.attrs.has('samesite')) {
        findings.push({
          detectorId: 'cookies',
          severity: 'low',
          category: 'Cookie Misconfiguration',
          title: `Cookie "${c.name}" missing SameSite attribute`,
          description:
            'Without SameSite=Lax/Strict, the cookie may be sent in cross-site requests, enabling CSRF.',
          evidence: c.raw.slice(0, 200),
          location: context.url.toString(),
          fix: FIXES['cookies:samesite']!,
          cwe: 'CWE-1275',
        });
      }
    }

    return findings;
  },
};

export default cookiesDetector;
