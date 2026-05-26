import type { Detector, RawFinding } from './base';
import type { ScanContext } from '../types';
import { safeFetch, FetchError } from '../fetcher';
import { SSRFError } from '../../security/ssrf-guard';
import { FIXES } from '../../fixes/database';

const FIREBASE_DB_RE = /https:\/\/([a-z0-9-]+)\.firebaseio\.com/g;
const FIREBASE_APP_RE = /https:\/\/[a-z0-9-]+\.firebaseapp\.com/g;
const FIREBASE_STORAGE_RE = /https:\/\/firebasestorage\.googleapis\.com/g;
const FIREBASE_KEY_RE = /AIzaSy[A-Za-z0-9_-]{33}/g;

function joinAll(context: ScanContext): string {
  return [context.html, ...context.inlineScripts, ...context.scripts.map((s) => s.content)].join('\n');
}

const firebaseDetector: Detector = {
  id: 'firebase',
  name: 'Firebase exposure',
  description: 'Detects Firebase usage and probes Realtime Database for public read access.',

  async run(context: ScanContext): Promise<RawFinding[]> {
    const text = joinAll(context);
    const dbUrls = new Set<string>();
    let m: RegExpExecArray | null;
    FIREBASE_DB_RE.lastIndex = 0;
    while ((m = FIREBASE_DB_RE.exec(text)) !== null) dbUrls.add(m[0]);

    const hasFirebase =
      dbUrls.size > 0 ||
      FIREBASE_APP_RE.test(text) ||
      FIREBASE_STORAGE_RE.test(text) ||
      FIREBASE_KEY_RE.test(text);

    if (!hasFirebase) return [];

    const findings: RawFinding[] = [];

    for (const db of dbUrls) {
      try {
        const res = await safeFetch(`${db}/.json`, { timeoutMs: 3_000, maxBytes: 128 * 1024 });
        context.meta.pathsProbed++;
        if (res.status === 200 && res.body.trim().length > 0 && res.body.trim() !== 'null') {
          findings.push({
            detectorId: 'firebase',
            severity: 'critical',
            category: 'Database Misconfiguration',
            title: 'Firebase Realtime Database is publicly readable',
            description:
              'The Realtime Database returned data via an unauthenticated request to /.json. Anyone on the internet can read the entire database. Set the database rules to require auth.',
            evidence: res.body.slice(0, 200),
            location: `${db}/.json`,
            fix: FIXES['firebase:rtdb-rules']!,
            references: ['https://firebase.google.com/docs/database/security'],
            cwe: 'CWE-284',
          });
        }
      } catch (err) {
        if (!(err instanceof FetchError) && !(err instanceof SSRFError)) throw err;
      }
    }

    findings.push({
      detectorId: 'firebase',
      severity: 'info',
      category: 'Manual Review Required',
      title: 'Firebase detected — verify Firestore/Storage rules manually',
      description:
        'Firebase usage was detected. Firestore and Storage rules cannot be assessed from outside the project. Confirm in the Firebase console that rules require authentication for all collections and storage paths.',
      location: context.url.toString(),
      fix: FIXES['firebase:firestore-rules']!,
      references: ['https://firebase.google.com/docs/firestore/security/get-started'],
    });

    return findings;
  },
};

export default firebaseDetector;
