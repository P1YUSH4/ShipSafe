import type { Logger } from '../utils/logger';
import type { FixDetails } from '../fixes/types';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type DetectorId =
  | 'secrets'
  | 'headers'
  | 'supabase'
  | 'firebase'
  | 'exposed-paths'
  | 'ai-usage'
  | 'cors'
  | 'cookies'
  | 'source-maps';

export interface Finding {
  id: string;
  detectorId: DetectorId;
  severity: Severity;
  category: string;
  title: string;
  description: string;
  evidence?: string;
  location?: string;
  fix: FixDetails;
  references?: string[];
  cwe?: string;
}

export interface ScriptResource {
  url: string;
  content: string;
}

export interface ScanContext {
  url: URL;
  html: string;
  responseHeaders: Headers;
  scripts: ScriptResource[];
  inlineScripts: string[];
  startedAt: number;
  logger: Logger;
  meta: ScanMeta;
  /** Aborts when the parent scan times out; detectors should respect this. */
  signal?: AbortSignal;
}

export interface ScanMeta {
  scriptsScanned: number;
  totalBytesScanned: number;
  pathsProbed: number;
}

export interface DetectorResult {
  detectorId: DetectorId;
  findings: Finding[];
  durationMs: number;
  error?: string;
}

export interface ScanResult {
  scanId: string;
  url: string;
  scannedAt: string;
  durationMs: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  findings: Finding[];
  stats: Record<Severity, number>;
  detectorsRun: DetectorId[];
  detectorsFailed: { id: DetectorId; error: string }[];
  meta: ScanMeta;
}
