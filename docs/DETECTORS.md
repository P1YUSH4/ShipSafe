# Detectors

| ID              | Surface scanned                                | False-positive risk                          | Notes                                          |
| --------------- | ---------------------------------------------- | -------------------------------------------- | ---------------------------------------------- |
| `secrets`       | HTML, inline scripts, every fetched JS bundle  | Medium — filtered via placeholder list + entropy threshold | Deduplicates same secret across files          |
| `headers`       | Main response headers + URL protocol           | Very low                                     | Distinguishes missing vs misconfigured         |
| `supabase`      | `/rest/v1/`, `/storage/v1/bucket`, `/auth/v1/settings` | Low                                          | Only when a Supabase URL + JWT are found       |
| `firebase`      | Realtime DB `/.json`                           | Low                                          | Firestore/Storage rules are flagged as info    |
| `exposed-paths` | 20+ sensitive paths                            | Medium — handled via SPA-fallback canary     | Content-type / body sniff for each path        |
| `ai-usage`      | Client-side JS                                 | Low                                          | Distinguishes endpoint use vs prompt embedding |
| `cors`          | OPTIONS preflight with attacker-controlled Origin | Low                                       | Detects wildcard, wildcard+credentials, reflection |
| `cookies`       | Set-Cookie headers                             | Low                                          | Heuristics on cookie name for HttpOnly check   |
| `source-maps`   | `//# sourceMappingURL=...` in fetched bundles  | Low                                          | Confirms sourcemap content before flagging     |

## Severity assignment

- **Critical** is reserved for "money can be moved or data can be read by anyone with this finding": live credentials, exposed DB connection strings, public databases, public backup archives.
- **High** is for "trivially weaponizable but bounded": wildcard CORS + creds, Slack/Discord webhooks, unauthenticated admin endpoints.
- **Medium** is "raises attack surface meaningfully": broad cookie misconfig on auth, source maps, exposed package.json.
- **Low** is "policy / hygiene": missing XFO, missing SameSite, .DS_Store.
- **Info** is positive findings (security.txt) or context (Supabase URL detected) that does not change the score.

## Performance characteristics

A typical scan touches ~25 URLs total: main page + 10–20 JS bundles + ~20 path probes + ~3 Supabase probes (when applicable). End-to-end runtime is dominated by the slowest target response, typically 4–12 s.
