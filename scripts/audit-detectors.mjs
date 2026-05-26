#!/usr/bin/env node
// Audit: build a ScanContext by hand from the local demo files and run
// every detector. Bypasses fetch/SSRF entirely so we can drive localhost.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { DETECTORS, runAllDetectors } from '../lib/scanner/detectors/index.js';
import {
  calculateScore,
  gradeFromScore,
  sortFindings,
  countBySeverity,
} from '../lib/scanner/scoring.js';
import { createLogger } from '../lib/utils/logger.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '..');

function loadHtml(rel) {
  return fs.readFileSync(path.resolve(ROOT, rel), 'utf-8');
}

function extractScripts(html) {
  const inline = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[1] ?? '';
    if (/\bsrc=/i.test(attrs)) continue;
    if (m[2] && m[2].trim()) inline.push(m[2]);
  }
  return inline;
}

async function audit(label, htmlPath, urlStr, headers) {
  const html = loadHtml(htmlPath);
  const inlineScripts = extractScripts(html);

  const ctx = {
    url: new URL(urlStr),
    html,
    responseHeaders: new Headers(headers),
    scripts: [],
    inlineScripts,
    startedAt: Date.now(),
    logger: createLogger({ scanId: label }),
    meta: { scriptsScanned: 0, totalBytesScanned: html.length, pathsProbed: 0 },
  };

  const results = await runAllDetectors(ctx);
  const findings = sortFindings(results.flatMap((r) => r.findings));
  const score = calculateScore(findings);
  const grade = gradeFromScore(score);
  const stats = countBySeverity(findings);
  const detectorsFailed = results.filter((r) => r.error);

  return { findings, score, grade, stats, detectorsFailed, results };
}

function printReport(label, r) {
  console.log(`\n=== ${label} ===`);
  console.log(`score: ${r.score} (${r.grade})  findings: ${r.findings.length}`);
  console.log('stats:', r.stats);
  console.log(
    'detectors run:',
    r.results.map((x) => x.detectorId).join(', '),
  );
  if (r.detectorsFailed.length) {
    console.log('detectors FAILED:');
    for (const f of r.detectorsFailed) console.log('  -', f.detectorId, '→', f.error);
  } else {
    console.log('detectors failed: 0');
  }
  const byDetector = {};
  for (const f of r.findings) byDetector[f.detectorId] = (byDetector[f.detectorId] ?? 0) + 1;
  console.log('per-detector finding counts:', byDetector);
  console.log('findings:');
  for (const f of r.findings) {
    console.log(`  [${f.severity.padEnd(8)}] ${f.detectorId.padEnd(14)} ${f.title}`);
    if (f.evidence) console.log(`              evidence: ${f.evidence}`);
  }
  return byDetector;
}

// Leaky: no security headers, lots of secrets.
const leaky = await audit(
  'leaky',
  'demo-targets/leaky-app/index.html',
  'http://target.example.com/',
  {},
);
const leakyByDetector = printReport('LEAKY DEMO', leaky);

// Secure: tight CSP via meta tag isn't in response headers, but no secrets either.
const secure = await audit(
  'secure',
  'demo-targets/secure-app/index.html',
  'https://target.example.com/',
  {
    'content-security-policy': "default-src 'self'",
    'strict-transport-security': 'max-age=63072000; includeSubDomains',
    'x-frame-options': 'DENY',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=(), microphone=()',
  },
);
const secureByDetector = printReport('SECURE DEMO', secure);

// Assertions
console.log('\n=== AUDIT VERDICT ===');
const expectations = [
  { name: 'leaky has secrets findings',     ok: (leakyByDetector.secrets ?? 0) >= 8 },
  { name: 'leaky has header findings',      ok: (leakyByDetector.headers ?? 0) >= 4 },
  { name: 'leaky has ai-usage findings',    ok: (leakyByDetector['ai-usage'] ?? 0) >= 1 },
  { name: 'leaky scores F (≤24)',           ok: leaky.score <= 24 },
  { name: 'secure has 0 secrets findings',  ok: (secureByDetector.secrets ?? 0) === 0 },
  { name: 'secure has 0 header findings',   ok: (secureByDetector.headers ?? 0) === 0 },
  { name: 'secure has 0 ai-usage findings', ok: (secureByDetector['ai-usage'] ?? 0) === 0 },
  { name: 'secure scores A (≥90)',          ok: secure.score >= 90 },
  { name: 'no detectors crashed (leaky)',   ok: leaky.detectorsFailed.length === 0 },
  { name: 'no detectors crashed (secure)',  ok: secure.detectorsFailed.length === 0 },
];

let pass = 0;
for (const e of expectations) {
  console.log(` ${e.ok ? 'OK  ' : 'FAIL'} ${e.name}`);
  if (e.ok) pass++;
}
console.log(`\n${pass}/${expectations.length} expectations met`);
if (pass !== expectations.length) process.exit(1);
