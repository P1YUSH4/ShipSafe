# ShipSafe

A local-first security scanner for AI-generated apps (Lovable, Bolt, v0, Cursor, Replit, Vercel, …). Paste a URL, get back a grade + list of exposed credentials, missing security headers, misconfigured Supabase/Firebase, and other footguns common to vibecoded apps.

ShipSafe runs entirely on your machine — no accounts, no third-party APIs, no telemetry. The only outbound HTTP requests are to the target URL being scanned.

## Quick start

```bash
git clone <this repo>
cd Shipsafe
npm install
npm run dev
```

Open http://localhost:3000 and scan a URL.

### Run the demo

In a second terminal:

```bash
npm run demo:serve
```

This boots two static apps:

- `http://localhost:4001` — `leaky-app`, intentionally loaded with fake secrets, no security headers. Scanning it should surface every detector.
- `http://localhost:4002` — `secure-app`, the same UI configured correctly. Scanning it should be nearly clean.

## Detection coverage

| Category          | Examples                                                                            |
| ----------------- | ----------------------------------------------------------------------------------- |
| Exposed secrets   | OpenAI, Anthropic, Stripe, AWS, GitHub/GitLab, Slack, Discord, DB URLs, PEM keys    |
| Security headers  | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Supabase          | Public REST enumeration, listable storage, leaked anon/service JWT                  |
| Firebase          | Publicly readable Realtime Database                                                 |
| Exposed paths     | `.env`, `.git`, `/admin`, backup archives, `package.json`, source maps              |
| AI usage          | Direct client→OpenAI/Anthropic calls, embedded system prompts                       |
| CORS              | Wildcard + credentials, origin reflection                                           |
| Cookies           | Missing Secure / HttpOnly / SameSite                                                |
| Source maps       | Production source maps accessible                                                   |

## Architecture

```
ScanForm → /api/scan → assertSafeUrl (SSRF guard)
                      ↓
                fetchAndParse (cheerio, bounded concurrency)
                      ↓
                runAllDetectors (9 detectors in parallel, isolated try/catch)
                      ↓
                aggregator + scoring + fix DB lookup
                      ↓
                ScanResult (JSON) → UI / CLI / export
```

Everything is in `lib/`. Detectors live in `lib/scanner/detectors/` and conform to a small `Detector` interface. Fix text lives in `lib/fixes/database.ts`.

## Adding a detector

See [docs/ADDING_DETECTORS.md](docs/ADDING_DETECTORS.md).

## Testing

```bash
npm test                  # one-shot
npm run test:watch        # watch mode
npm run test:coverage     # coverage (target: 80% on lib/)
npm run typecheck
npm run lint
```

## Docker

```bash
docker compose up --build
# app:  http://localhost:3000
# demo: http://localhost:4001, http://localhost:4002
```

## CLI mode

```bash
npm run build
node scripts/cli-scan.js https://your-app.example.com
```

## Legal

ShipSafe only performs read-level checks (GET, HEAD, OPTIONS) and never attempts exploitation. Scan only sites you own or have explicit permission to test. SSRF protections block scans of localhost, private IPs, and internal-service ports.

## License

MIT.

## Roadmap

- Streaming progress events via Server-Sent Events
- More detectors: open S3 buckets, JWT alg=none, GraphQL introspection, exposed `metrics`/`/debug` endpoints
- PDF / Markdown export
- Severity policy customization
- GitHub Action wrapper for CI scanning
