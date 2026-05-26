import type { Detector, RawFinding } from './base';
import type { ScanContext, Severity } from '../types';
import { FIXES } from '../../fixes/database';

interface HeaderRule {
  name: string;
  header: string;
  fixId: string;
  missingSeverity: Severity;
  title: string;
  description: string;
  validate?: (value: string) => { ok: boolean; severity?: Severity; note?: string };
}

const HEADER_RULES: HeaderRule[] = [
  {
    name: 'csp',
    header: 'content-security-policy',
    fixId: 'header:csp',
    missingSeverity: 'medium',
    title: 'Content-Security-Policy header is missing',
    description:
      'Without CSP, browsers cannot help mitigate XSS or data injection. Add a CSP that restricts script-src, style-src, and connect-src to known origins.',
    validate(v) {
      if (/unsafe-inline/i.test(v) && /unsafe-eval/i.test(v)) {
        return { ok: false, severity: 'high', note: 'CSP allows both unsafe-inline and unsafe-eval, defeating most XSS protection.' };
      }
      return { ok: true };
    },
  },
  {
    name: 'hsts',
    header: 'strict-transport-security',
    fixId: 'header:hsts',
    missingSeverity: 'medium',
    title: 'Strict-Transport-Security header is missing',
    description:
      'HSTS instructs browsers to always use HTTPS. Without it, the first request to your site can be downgraded to HTTP and intercepted.',
    validate(v) {
      const m = v.match(/max-age=(\d+)/i);
      const age = m && m[1] ? Number(m[1]) : 0;
      if (age < 31_536_000) return { ok: false, severity: 'low', note: `HSTS max-age=${age} is below 1 year.` };
      return { ok: true };
    },
  },
  {
    name: 'xfo',
    header: 'x-frame-options',
    fixId: 'header:xfo',
    missingSeverity: 'low',
    title: 'X-Frame-Options header is missing',
    description: 'Without X-Frame-Options (or a CSP frame-ancestors directive), your site can be embedded in an iframe, enabling clickjacking attacks.',
  },
  {
    name: 'xcto',
    header: 'x-content-type-options',
    fixId: 'header:xcto',
    missingSeverity: 'low',
    title: 'X-Content-Type-Options header is missing',
    description: 'Without "X-Content-Type-Options: nosniff", browsers may MIME-sniff responses, enabling XSS via mis-typed responses.',
    validate(v) {
      if (v.trim().toLowerCase() !== 'nosniff') {
        return { ok: false, severity: 'low', note: `Value should be "nosniff", got "${v}"` };
      }
      return { ok: true };
    },
  },
  {
    name: 'referrer-policy',
    header: 'referrer-policy',
    fixId: 'header:referrer-policy',
    missingSeverity: 'low',
    title: 'Referrer-Policy header is missing',
    description: 'Without an explicit Referrer-Policy, full URLs (including query strings) may leak to third-party sites via the Referer header.',
  },
  {
    name: 'permissions-policy',
    header: 'permissions-policy',
    fixId: 'header:permissions-policy',
    missingSeverity: 'info',
    title: 'Permissions-Policy header is not set',
    description:
      'Permissions-Policy restricts browser features (camera, microphone, geolocation, payment). Recommended for defense-in-depth.',
  },
];

const headersDetector: Detector = {
  id: 'headers',
  name: 'Security headers',
  description: 'Checks response security headers and HTTPS usage.',

  async run(context: ScanContext): Promise<RawFinding[]> {
    const findings: RawFinding[] = [];
    const h = context.responseHeaders;

    if (context.url.protocol === 'http:') {
      findings.push({
        detectorId: 'headers',
        severity: 'high',
        category: 'Insecure Transport',
        title: 'Site served over plain HTTP',
        description: 'The scanned URL uses http://. All traffic, including any tokens or cookies, travels in plaintext and can be intercepted.',
        evidence: context.url.toString(),
        location: context.url.toString(),
        fix: FIXES['header:https']!,
        references: ['https://web.dev/why-https-matters/'],
      });
    }

    for (const rule of HEADER_RULES) {
      const value = h.get(rule.header);
      if (!value) {
        findings.push({
          detectorId: 'headers',
          severity: rule.missingSeverity,
          category: 'Missing Security Header',
          title: rule.title,
          description: rule.description,
          location: context.url.toString(),
          fix: FIXES[rule.fixId]!,
        });
        continue;
      }
      if (rule.validate) {
        const v = rule.validate(value);
        if (!v.ok && v.severity) {
          findings.push({
            detectorId: 'headers',
            severity: v.severity,
            category: 'Misconfigured Security Header',
            title: `${rule.header} is misconfigured`,
            description: v.note ?? rule.description,
            evidence: value,
            location: context.url.toString(),
            fix: FIXES[rule.fixId]!,
          });
        }
      }
    }

    return findings;
  },
};

export default headersDetector;
