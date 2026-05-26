# Scoring

Pure-function logic in `lib/scanner/scoring.ts`.

```
weights = { critical: 30, high: 15, medium: 7, low: 3, info: 0 }
penalty = Σ weights[finding.severity]
score   = max(0, 100 - penalty)
```

| Grade | Score      | Meaning                          |
| ----- | ---------- | -------------------------------- |
| A     | 90–100     | Negligible findings              |
| B     | 75–89      | Hygiene gaps                     |
| C     | 50–74      | Real misconfigurations           |
| D     | 25–49      | Live exposure                    |
| F     | 0–24       | Multiple critical exposures      |

The scoring is intentionally aggressive on critical findings: a single live API key drops you to B at best, two to D. Header-only findings can never push you below A.
