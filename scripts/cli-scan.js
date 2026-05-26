#!/usr/bin/env node
/* eslint-disable no-console */
/**
 * Minimal CLI wrapper around the scanner.
 * Usage: node scripts/cli-scan.js <url>
 *
 * Requires the project to be built (or run via tsx in dev).
 */
(async () => {
  const url = process.argv[2];
  if (!url) {
    console.error('Usage: node scripts/cli-scan.js <url>');
    process.exit(2);
  }
  let scanUrl;
  try {
    ({ scanUrl } = await import('../lib/scanner/index.js'));
  } catch (e) {
    console.error('Could not import compiled scanner. Run `npm run build` first, or use `npx tsx scripts/cli-scan.js`.');
    console.error(e?.message || e);
    process.exit(1);
  }
  try {
    const result = await scanUrl(url);
    const colour = (s) => (s === 'critical' ? '\x1b[31m' : s === 'high' ? '\x1b[33m' : s === 'medium' ? '\x1b[93m' : s === 'low' ? '\x1b[36m' : '\x1b[37m');
    console.log(`\nShipSafe report — ${result.url}`);
    console.log(`Score: ${result.score} (${result.grade})   findings=${result.findings.length}   duration=${result.durationMs}ms`);
    console.log('-'.repeat(60));
    for (const f of result.findings) {
      console.log(`${colour(f.severity)}[${f.severity.toUpperCase()}]\x1b[0m  ${f.title}`);
      if (f.evidence) console.log(`        ${f.evidence}`);
      if (f.location) console.log(`        @ ${f.location}`);
      console.log('');
    }
  } catch (err) {
    console.error('Scan failed:', err?.message || err);
    process.exit(1);
  }
})();
