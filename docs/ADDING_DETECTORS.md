# Adding a new detector

ShipSafe's detector pipeline is intentionally tiny. To add a detector:

## 1. Implement the interface

Create `lib/scanner/detectors/<id>.ts`:

```ts
import type { Detector, RawFinding } from './base';
import type { ScanContext } from '../types';
import { FIXES } from '../../fixes/database';

const myDetector: Detector = {
  id: 'my-detector',          // add to DetectorId union in types.ts
  name: 'My detector',
  description: 'What it does in one sentence.',

  async run(context: ScanContext): Promise<RawFinding[]> {
    // Inspect context.html, context.scripts, context.inlineScripts,
    // context.responseHeaders, or make additional safeFetch() calls.
    return [];
  },
};

export default myDetector;
```

## 2. Add the union member

Update `DetectorId` in `lib/scanner/types.ts` to include `'my-detector'`.

## 3. Register it

Add the import + entry in `lib/scanner/detectors/index.ts`.

## 4. Add fix entries

Every finding's `fix` field must point to an entry in `lib/fixes/database.ts`. Quality bar:

- Summary in one sentence
- 3–7 specific, actionable steps
- A realistic before/after code example when applicable
- Authoritative documentation references

## 5. Write fixtures + tests

Add `tests/fixtures/my-detector.html` (or similar) and a `tests/detectors/my-detector.test.ts` that asserts:

- Positive case produces the expected finding(s)
- Negative case produces zero findings
- Severity and fix linkage are correct

## 6. Document it

Add a row to `docs/DETECTORS.md` describing surface, false-positive risk, and severity rationale.

## Conventions

- One detector = one file < 150 lines.
- Detectors must never throw on bad input — `runAllDetectors` wraps each in try/catch, but explicit returns keep behaviour predictable.
- All outbound HTTP must go through `safeFetch` (SSRF-guarded).
