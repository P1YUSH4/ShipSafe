# Architecture

## High-level flow

1. The user submits a URL via the `ScanForm`. The browser POSTs `{ url }` to `/api/scan`.
2. The Next.js route handler runs three guards before any outbound request: zod URL validation → per-IP token-bucket rate limiter → SSRF guard.
3. `scanUrl(url)` (in `lib/scanner/index.ts`) is the entry point.
4. The fetcher pulls the main HTML and all referenced external scripts in a bounded pool. Inline scripts are extracted with cheerio.
5. Every detector in `lib/scanner/detectors/` receives the shared `ScanContext` and returns raw findings. Detectors run in parallel inside `runAllDetectors`; each is wrapped in its own try/catch so one failing detector cannot abort the scan.
6. Findings are sorted by severity, scored, mapped to fix database entries, and returned as a `ScanResult`.

## Why detectors are modular

Each detector owns a single concern, a single set of regexes / probes, and contributes findings independently. Adding a new detector means writing one file and registering it — no central monolith to refactor. The shared interface in `lib/scanner/detectors/base.ts` is intentionally tiny.

## Concurrency strategy

- Top-level scan: detectors run via `Promise.all` (each handles its own internal concurrency budget).
- Script fetching during parsing: bounded by a `pool()` helper with concurrency 6, max 25 scripts, 3 MiB cap per script.
- Path probing: pool concurrency 6, ~20 paths, 5 s timeout each.
- Supabase probes: hard cap of 3 sequential probes with 3 s timeouts.

These caps make worst-case scan time bounded (~30 s) and prevent ShipSafe from hammering targets.

## Scoring rationale

```
weights = { critical: 30, high: 15, medium: 7, low: 3, info: 0 }
score   = max(0, 100 - Σ weights[f.severity])
grade   = A ≥ 90, B ≥ 75, C ≥ 50, D ≥ 25, F < 25
```

Why these weights? A single exposed live API key (`critical`) drops the site to 70 (B). Two of them = D. Five missing headers (each `medium` or lower) cannot by themselves push a site below A without an actual leak. This biases the grade toward "money / data exposure" over "policy compliance," matching what AI-generated apps tend to get wrong.

## SSRF protection (layered)

1. URL syntax validation (zod).
2. Protocol allowlist: `http:` and `https:` only.
3. Hostname blocklist (`localhost`, etc.).
4. DNS resolves the host with `dns.lookup({ all: true })` and rejects if *any* returned address falls into a private CIDR — defends against DNS rebinding.
5. Port blocklist for common internal services (3306, 5432, 6379, 27017, 9200, …).
6. Same guard re-runs on every redirect hop.

## Statelessness

There is no database, no cache. Each request opens a fresh scan, returns the full `ScanResult` JSON to the client, and forgets. Rate limiting state lives in-process only.
