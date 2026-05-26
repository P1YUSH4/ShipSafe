#!/usr/bin/env node
const API = 'http://localhost:3000/api/scan';

const VALIDATOR_CASES = [
  { label: 'Bad JSON',          body: '{not json' },
  { label: 'Missing url field', body: '{}' },
  { label: 'Empty url',         body: JSON.stringify({ url: '' }) },
  { label: 'Garbage url',       body: JSON.stringify({ url: 'not-a-url' }) },
  { label: 'Wrong protocol',    body: JSON.stringify({ url: 'ftp://example.com/' }) },
  { label: 'Url too long',      body: JSON.stringify({ url: 'https://example.com/' + 'a'.repeat(2100) }) },
  { label: 'url as number',     body: JSON.stringify({ url: 42 }) },
];

for (const c of VALIDATOR_CASES) {
  const r = await fetch(API, { method: 'POST', headers: { 'content-type': 'application/json' }, body: c.body });
  const j = await r.json().catch(() => ({}));
  console.log(`[${r.status === 400 ? 'OK  ' : 'FAIL'}] ${c.label.padEnd(20)}  HTTP ${r.status}  ${j.error ?? ''}`);
}

console.log('\nHappy path: scanning https://example.com');
const t0 = Date.now();
const ok = await fetch(API, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ url: 'https://example.com/' }),
});
const j = await ok.json();
console.log(` HTTP ${ok.status}  score=${j.score} grade=${j.grade}  findings=${j.findings?.length}  detectors=${j.detectorsRun?.length} failed=${j.detectorsFailed?.length}  duration=${j.durationMs}ms  walltime=${Date.now() - t0}ms`);
console.log(' rate-limit headers:', {
  limit: ok.headers.get('x-ratelimit-limit'),
  remaining: ok.headers.get('x-ratelimit-remaining'),
  reset: ok.headers.get('x-ratelimit-reset'),
});
