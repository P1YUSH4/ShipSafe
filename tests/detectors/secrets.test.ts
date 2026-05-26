import { describe, expect, it } from 'vitest';
import secretsDetector from '@/lib/scanner/detectors/secrets';
import type { ScanContext } from '@/lib/scanner/types';
import { createLogger } from '@/lib/utils/logger';

function ctx(html: string, inline: string[] = [], scripts: { url: string; content: string }[] = []): ScanContext {
  return {
    url: new URL('https://example.com'),
    html,
    responseHeaders: new Headers(),
    scripts,
    inlineScripts: inline,
    startedAt: Date.now(),
    logger: createLogger({}),
    meta: { scriptsScanned: scripts.length, totalBytesScanned: 0, pathsProbed: 0 },
  };
}

describe('secrets detector', () => {
  it('finds OpenAI key in inline script', async () => {
    const fake = 'sk-' + 'proj-' + 'aB3kQ9zP1xN7vM2c8sL4dF6gHjK0lOp';
    const f = await secretsDetector.run(ctx('', [`const k="${fake}"`]));
    expect(f.find((x) => x.title.includes('OpenAI'))).toBeTruthy();
    expect(f[0]!.severity).toBe('critical');
  });

  it('finds Stripe live secret in HTML', async () => {
    const fake = 'sk_' + 'live_' + '51HZabcdef1234567890ABCDEFghijKL';
    const f = await secretsDetector.run(ctx(`window.STRIPE="${fake}";`));
    expect(f.some((x) => x.title.includes('Stripe'))).toBe(true);
  });

  it('finds AWS access key', async () => {
    const fake = 'AKIA' + 'ZK9RQT4HXYJBWMNP';
    const f = await secretsDetector.run(ctx(fake));
    expect(f.some((x) => x.title.includes('AWS'))).toBe(true);
  });

  it('finds GitHub token', async () => {
    const fake = 'ghp_' + 'aB3kQ9zP1xN7vM2c8sL4dF6gHjK0lOp1XyZw';
    const f = await secretsDetector.run(ctx(`var t="${fake}"`));
    expect(f.some((x) => x.title.includes('GitHub'))).toBe(true);
  });

  it('finds Slack webhook', async () => {
    const f = await secretsDetector.run(ctx('https://hooks.slack.com/services/T01ABC/B02DEF/aBcDeFgHiJkL'));
    expect(f.some((x) => x.title.includes('Slack webhook'))).toBe(true);
  });

  it('finds postgres connection string', async () => {
    const f = await secretsDetector.run(ctx('postgres://app_user:hunter2pass@db.prod.internal:5432/app'));
    expect(f.some((x) => x.title.includes('PostgreSQL'))).toBe(true);
  });

  it('finds PEM private key', async () => {
    const f = await secretsDetector.run(ctx('-----BEGIN RSA PRIVATE KEY-----\nfoo\n-----END RSA PRIVATE KEY-----'));
    expect(f.some((x) => x.title.includes('Private key'))).toBe(true);
  });

  it('rejects placeholder OpenAI keys', async () => {
    const f = await secretsDetector.run(ctx('"sk-proj-YOUR_API_KEY_HERE_XXXXXXXXX"'));
    expect(f.filter((x) => x.title.includes('OpenAI'))).toHaveLength(0);
  });

  it('rejects low-entropy near-matches', async () => {
    const f = await secretsDetector.run(ctx('"sk-proj-aaaaaaaaaaaaaaaaaaaaaaaa"'));
    expect(f.filter((x) => x.title.includes('OpenAI'))).toHaveLength(0);
  });

  it('deduplicates the same secret across multiple files', async () => {
    const key = 'sk-proj-aB3kQ9zP1xN7vM2c8sL4dF6gHjK0lOp';
    const f = await secretsDetector.run(
      ctx('', [`const a="${key}"`, `const b="${key}"`], [
        { url: 'https://example.com/a.js', content: `const c="${key}"` },
      ]),
    );
    const openai = f.filter((x) => x.title.includes('OpenAI'));
    expect(openai).toHaveLength(1);
    expect(openai[0]!.location).toContain('locations');
  });

  it('finds supabase URL', async () => {
    const f = await secretsDetector.run(ctx('https://abcdefghijklmnopqrst.supabase.co/rest/v1'));
    expect(f.some((x) => x.title.includes('Supabase'))).toBe(true);
  });
});
