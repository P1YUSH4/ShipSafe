import type { Detector, RawFinding } from './base';
import type { ScanContext, Severity } from '../types';
import { looksLikeRealSecret, maskSecret } from '../../utils/masking';
import { FIXES } from '../../fixes/database';

interface Rule {
  name: string;
  fixId: string;
  re: RegExp;
  severity: Severity;
  cwe?: string;
  category: string;
  title: string;
  description: string;
  references?: string[];
  minEntropy?: number;
}

const RULES: Rule[] = [
  {
    name: 'openai',
    fixId: 'secret:openai',
    re: /sk-(?:proj-)?[a-zA-Z0-9_-]{20,}/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'OpenAI API Key exposed in client code',
    description:
      'An OpenAI API key was found in publicly accessible JavaScript or HTML. Anyone visiting your site can extract this key and use it to make API calls billed to your account.',
    references: ['https://platform.openai.com/api-keys'],
  },
  {
    name: 'anthropic',
    fixId: 'secret:anthropic',
    re: /sk-ant-(?:api03-)?[a-zA-Z0-9_-]{20,}/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'Anthropic API Key exposed in client code',
    description: 'An Anthropic API key was found in publicly accessible code. Rotate immediately.',
    references: ['https://console.anthropic.com/settings/keys'],
  },
  {
    name: 'stripe',
    fixId: 'secret:stripe',
    re: /sk_(?:live|test)_[a-zA-Z0-9]{24,}/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'Stripe secret key exposed',
    description:
      'A Stripe secret key (sk_live_* or sk_test_*) was found in client code. This key grants full access to your Stripe account and must be kept on the backend only.',
    references: ['https://docs.stripe.com/keys'],
  },
  {
    name: 'aws-access-key',
    fixId: 'secret:aws',
    re: /AKIA[0-9A-Z]{16}/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'AWS Access Key ID exposed',
    description: 'An AWS access key ID was found in client code. Rotate it immediately.',
    references: ['https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html'],
    minEntropy: 2.5,
  },
  {
    name: 'aws-secret',
    fixId: 'secret:aws',
    re: /(?:aws_secret|AWS_SECRET)[a-z_]*[\s=:"']+[A-Za-z0-9/+=]{40}/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'AWS Secret Access Key heuristic match',
    description: 'An assignment to an AWS-secret-looking variable was found with a 40-char value.',
  },
  {
    name: 'github',
    fixId: 'secret:github',
    re: /gh[pousr]_[A-Za-z0-9_]{36,}/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'GitHub token exposed',
    description: 'A GitHub personal access / OAuth token was found in client code.',
  },
  {
    name: 'gitlab',
    fixId: 'secret:gitlab',
    re: /glpat-[A-Za-z0-9_-]{20,}/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'GitLab personal access token exposed',
    description: 'A GitLab personal access token was found in client code.',
  },
  {
    name: 'slack-token',
    fixId: 'secret:slack',
    re: /xox[baprs]-[0-9a-zA-Z-]{10,}/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'Slack token exposed',
    description: 'A Slack API token was found. It can be used to read messages or post as your workspace.',
  },
  {
    name: 'slack-webhook',
    fixId: 'secret:slack-webhook',
    re: /https:\/\/hooks\.slack\.com\/services\/[A-Z0-9/]+/g,
    severity: 'high',
    cwe: 'CWE-798',
    category: 'Exposed Webhook',
    title: 'Slack webhook URL exposed',
    description: 'A Slack incoming webhook URL was found. Anyone with this URL can post messages to your channel.',
  },
  {
    name: 'discord-webhook',
    fixId: 'secret:discord-webhook',
    re: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]+/g,
    severity: 'high',
    cwe: 'CWE-798',
    category: 'Exposed Webhook',
    title: 'Discord webhook URL exposed',
    description: 'A Discord webhook URL was found. It can be used to post messages to your channel.',
  },
  {
    name: 'google-api',
    fixId: 'secret:google-api',
    re: /AIza[0-9A-Za-z_-]{35}/g,
    severity: 'high',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'Google API key exposed',
    description:
      'A Google API key was found. If unrestricted, it can be used by anyone to bill your project.',
  },
  {
    name: 'firebase-key',
    fixId: 'secret:firebase-key',
    re: /AIzaSy[A-Za-z0-9_-]{33}/g,
    severity: 'medium',
    cwe: 'CWE-798',
    category: 'Exposed Secret',
    title: 'Firebase API key exposed',
    description:
      'A Firebase API key was found in client code. While intended to be public, exposure increases abuse risk if Firestore/Auth rules are misconfigured.',
  },
  {
    name: 'supabase-url',
    fixId: 'supabase:rls',
    re: /https:\/\/[a-z0-9]{20}\.supabase\.co/g,
    severity: 'info',
    category: 'Backend Reference',
    title: 'Supabase project URL referenced',
    description:
      'A Supabase project URL was found. This is expected for client apps using Supabase, but RLS must be enabled on every table.',
  },
  {
    name: 'supabase-jwt',
    fixId: 'supabase:jwt',
    re: /eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g,
    severity: 'high',
    cwe: 'CWE-200',
    category: 'Exposed Token',
    title: 'JWT token exposed (possible Supabase anon/service key)',
    description:
      'A JWT token was found in client code. If this is a service_role key it grants full database access; if it is the anon key, ensure Row Level Security is enforced on every table.',
  },
  {
    name: 'postgres-conn',
    fixId: 'secret:db-conn',
    re: /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@[^\s'"]+/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Database URL',
    title: 'PostgreSQL connection string exposed',
    description: 'A full database connection string including credentials was found.',
  },
  {
    name: 'mongodb-conn',
    fixId: 'secret:db-conn',
    re: /mongodb(?:\+srv)?:\/\/[^:\s]+:[^@\s]+@[^\s'"]+/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Database URL',
    title: 'MongoDB connection string exposed',
    description: 'A full MongoDB connection string including credentials was found.',
  },
  {
    name: 'mysql-conn',
    fixId: 'secret:db-conn',
    re: /mysql:\/\/[^:\s]+:[^@\s]+@[^\s'"]+/g,
    severity: 'critical',
    cwe: 'CWE-798',
    category: 'Exposed Database URL',
    title: 'MySQL connection string exposed',
    description: 'A full MySQL connection string including credentials was found.',
  },
  {
    name: 'pem-private-key',
    fixId: 'secret:private-key',
    re: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    severity: 'critical',
    cwe: 'CWE-321',
    category: 'Exposed Secret',
    title: 'Private key (PEM) exposed',
    description: 'A PEM-encoded private key block was found in client code. Rotate the key.',
    minEntropy: 0,
  },
  {
    name: 'sentry-dsn',
    fixId: 'secret:sentry-dsn',
    re: /https:\/\/[a-f0-9]+@(?:o\d+\.)?ingest\.sentry\.io\/\d+/g,
    severity: 'low',
    category: 'Exposed Configuration',
    title: 'Sentry DSN exposed',
    description: 'A Sentry DSN was found. This is intended to be public but can be abused for noise.',
  },
  {
    name: 'bearer-token',
    fixId: 'secret:bearer',
    re: /Bearer\s+[a-zA-Z0-9_\-.=]{20,}/gi,
    severity: 'medium',
    cwe: 'CWE-522',
    category: 'Exposed Token',
    title: 'Bearer token literal found',
    description: 'A literal "Bearer <token>" string was found. If this is a real token, rotate it.',
  },
];

interface Hit {
  rule: Rule;
  value: string;
  location: string;
}

function* scanSource(text: string, location: string): Iterable<{ rule: Rule; match: string }> {
  for (const rule of RULES) {
    rule.re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.re.exec(text)) !== null) {
      yield { rule, match: m[0] };
      if (m.index === rule.re.lastIndex) rule.re.lastIndex++;
    }
  }
  void location;
}

const secretsDetector: Detector = {
  id: 'secrets',
  name: 'Secrets scanner',
  description: 'Scans HTML and JavaScript bundles for exposed credentials and tokens.',

  async run(context: ScanContext): Promise<RawFinding[]> {
    const sources: { content: string; location: string }[] = [
      { content: context.html, location: context.url.toString() },
      ...context.inlineScripts.map((c, i) => ({
        content: c,
        location: `${context.url.toString()}#inline-script-${i + 1}`,
      })),
      ...context.scripts.map((s) => ({ content: s.content, location: s.url })),
    ];

    const hits: Hit[] = [];
    for (const { content, location } of sources) {
      for (const { rule, match } of scanSource(content, location)) {
        const minEntropy = rule.minEntropy ?? 3.0;
        // For tokens with structural prefixes, entropy check applies to the variable part.
        const variable = match.replace(/^(sk-(?:proj-|ant-(?:api03-)?)?|gh[pousr]_|glpat-|xox[baprs]-|AKIA|AIza(?:Sy)?|Bearer\s+)/i, '');
        if (rule.minEntropy !== 0 && !looksLikeRealSecret(variable, minEntropy)) continue;
        hits.push({ rule, value: match, location });
      }
    }

    const deduped = new Map<string, Hit & { locations: string[] }>();
    for (const h of hits) {
      const key = `${h.rule.name}:${h.value}`;
      const existing = deduped.get(key);
      if (existing) {
        if (!existing.locations.includes(h.location)) existing.locations.push(h.location);
      } else {
        deduped.set(key, { ...h, locations: [h.location] });
      }
    }

    return Array.from(deduped.values()).map((h) => {
      const location =
        h.locations.length === 1
          ? (h.locations[0] ?? '')
          : `${h.locations.length} locations: ${h.locations.slice(0, 3).join(', ')}`;
      return {
        detectorId: 'secrets' as const,
        severity: h.rule.severity,
        category: h.rule.category,
        title: h.rule.title,
        description: h.rule.description,
        evidence: maskSecret(h.value),
        location,
        fix: FIXES[h.rule.fixId] ?? FIXES['secret:generic']!,
        ...(h.rule.references ? { references: h.rule.references } : {}),
        ...(h.rule.cwe ? { cwe: h.rule.cwe } : {}),
      };
    });
  },
};

export default secretsDetector;
export { RULES as SECRET_RULES };
