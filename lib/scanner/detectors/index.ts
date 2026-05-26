import secrets from './secrets';
import headers from './headers';
import supabase from './supabase';
import firebase from './firebase';
import exposedPaths from './exposed-paths';
import aiUsage from './ai-usage';
import cors from './cors';
import cookies from './cookies';
import sourceMaps from './source-maps';
import type { Detector } from './base';
import type { DetectorResult, ScanContext } from '../types';

export const DETECTORS: Detector[] = [
  secrets,
  headers,
  supabase,
  firebase,
  exposedPaths,
  aiUsage,
  cors,
  cookies,
  sourceMaps,
];

export async function runAllDetectors(context: ScanContext): Promise<DetectorResult[]> {
  const tasks = DETECTORS.map(async (d): Promise<DetectorResult> => {
    const t0 = Date.now();
    try {
      const raw = await d.run(context);
      const findings = raw.map((r, i) => ({
        ...r,
        id: `${d.id}-${t0}-${i}`,
      }));
      return { detectorId: d.id, findings, durationMs: Date.now() - t0 };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      context.logger.warn('detector.failed', { detectorId: d.id, error: message });
      return { detectorId: d.id, findings: [], durationMs: Date.now() - t0, error: message };
    }
  });
  return Promise.all(tasks);
}
