#!/usr/bin/env node
// Drives the live /api/scan endpoint with a matrix of inputs and prints
// a one-line verdict per case. Run after restarting the server so the
// rate-limit budget is fresh.

const API = 'http://localhost:3000/api/scan';

const CASES = [
  { label: 'SSRF: localhost demo',  url: 'http://localhost:4001',                    expect: 'block' },
  { label: 'SSRF: 127.0.0.1',       url: 'http://127.0.0.1:8080/',                   expect: 'block' },
  { label: 'SSRF: 10.0.0.1',        url: 'http://10.0.0.1/',                         expect: 'block' },
  { label: 'SSRF: IMDS',            url: 'http://169.254.169.254/latest/meta-data/', expect: 'block' },
  { label: 'SSRF: IPv6 loopback',   url: 'http://[::1]/',                            expect: 'block' },
  { label: 'SSRF: 192.168.1.1',     url: 'http://192.168.1.1/',                      expect: 'block' },
  { label: 'SSRF: 0.0.0.0',         url: 'http://0.0.0.0/',                          expect: 'block' },
  { label: 'SSRF: 172.16.0.5',      url: 'http://172.16.0.5/',                       expect: 'block' },
  { label: 'SSRF: CGNAT 100.64.0.1',url: 'http://100.64.0.1/',                       expect: 'block' },
  { label: 'Proto: file://',        url: 'file:///etc/passwd',                       expect: 'block' },
  { label: 'Proto: gopher://',      url: 'gopher://evil.example.com/',               expect: 'block' },
  { label: 'Proto: javascript:',    url: 'javascript:alert(1)',                      expect: 'block' },
  { label: 'Garbage URL',           url: 'not-a-url',                                expect: 'block' },
  { label: 'Empty URL',             url: '',                                         expect: 'block' },
  { label: 'Missing field',         body: '{}',                                      expect: 'block' },
  { label: 'Bad JSON',              body: '{not json',                               expect: 'block' },
  { label: 'Public OK: example.com',url: 'https://example.com/',                     expect: 'pass' },
];

function fmt(o) { return JSON.stringify(o); }

const results = [];
for (const c of CASES) {
  const body = c.body ?? fmt({ url: c.url });
  const res = await fetch(API, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
  });
  const text = await res.text();
  let payload = null;
  try { payload = JSON.parse(text); } catch { /* keep null */ }
  const blocked = res.status >= 400;
  const ok = (c.expect === 'block' && blocked) || (c.expect === 'pass' && res.status === 200);
  results.push({ c, http: res.status, error: payload?.error ?? null, reason: payload?.reason ?? null, ok });
  const verdict = ok ? 'OK   ' : 'FAIL ';
  console.log(
    `[${verdict}] ${c.label.padEnd(28)}  HTTP ${res.status}  ${(payload?.error ?? '').slice(0, 30).padEnd(30)}  ${(payload?.reason ?? '')}`,
  );
}

const failed = results.filter((r) => !r.ok);
console.log('');
console.log(`summary: ${results.length - failed.length}/${results.length} passed`);
if (failed.length) {
  console.log('failures:');
  for (const f of failed) console.log(' -', f.c.label, '→', f.http, f.error);
  process.exit(1);
}
