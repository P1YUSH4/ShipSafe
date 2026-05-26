import { randomUUID } from 'node:crypto';
import { assertSafeUrl } from '../security/ssrf-guard';
import { fetchAndParse } from './parser';
import { runAllDetectors } from './detectors';
import { calculateScore, countBySeverity, gradeFromScore, sortFindings } from './scoring';
import type { Logger } from '../utils/logger';
import { logger as rootLogger } from '../utils/logger';
import type { DetectorId, ScanContext, ScanMeta, ScanResult } from './types';

export interface ScanOptions {
  scanId?: string;
  logger?: Logger;
  /** Hard timeout for the entire scan (default 45s). */
  totalTimeoutMs?: number;
}

const DEFAULT_TOTAL_TIMEOUT = 45_000;

export class ScanTimeoutError extends Error {
  constructor(public readonly elapsedMs: number) {
    super(`Scan exceeded total timeout of ${elapsedMs}ms`);
    this.name = 'ScanTimeoutError';
  }
}

export async function scanUrl(rawUrl: string, opts: ScanOptions = {}): Promise<ScanResult> {
  const scanId = opts.scanId ?? randomUUID();
  const logger = (opts.logger ?? rootLogger).child({ scanId });
  const startedAt = Date.now();
  const totalTimeoutMs = opts.totalTimeoutMs ?? DEFAULT_TOTAL_TIMEOUT;

  const safe = await assertSafeUrl(rawUrl);
  logger.info('scan.started', { url: safe.toString(), totalTimeoutMs });

  const abort = new AbortController();
  const totalTimer = setTimeout(() => abort.abort(), totalTimeoutMs);

  const work = async (): Promise<ScanResult> => {
    const parsed = await fetchAndParse(safe, logger, abort.signal);
    return await runScan(safe, parsed, scanId, logger, startedAt, abort);
  };

  try {
    return await work();
  } catch (err) {
    if (abort.signal.aborted) {
      throw new ScanTimeoutError(Date.now() - startedAt);
    }
    throw err;
  } finally {
    clearTimeout(totalTimer);
  }
}

async function runScan(
  safe: URL,
  parsed: Awaited<ReturnType<typeof fetchAndParse>>,
  scanId: string,
  logger: Logger,
  startedAt: number,
  abort: AbortController,
): Promise<ScanResult> {

  const meta: ScanMeta = {
    scriptsScanned: parsed.scripts.length,
    totalBytesScanned: parsed.totalBytesScanned,
    pathsProbed: 0,
  };

  const context: ScanContext = {
    url: safe,
    html: parsed.html,
    responseHeaders: parsed.headers,
    scripts: parsed.scripts,
    inlineScripts: parsed.inlineScripts,
    startedAt,
    logger,
    meta,
    signal: abort.signal,
  };

  const detectorResults = await runAllDetectors(context);
  const findings = sortFindings(detectorResults.flatMap((r) => r.findings));
  const score = calculateScore(findings);
  const grade = gradeFromScore(score);
  const stats = countBySeverity(findings);

  const detectorsRun: DetectorId[] = detectorResults.map((r) => r.detectorId);
  const detectorsFailed = detectorResults
    .filter((r) => r.error)
    .map((r) => ({ id: r.detectorId, error: r.error as string }));

  const durationMs = Date.now() - startedAt;
  logger.info('scan.completed', { url: safe.toString(), durationMs, findingCount: findings.length, score });

  return {
    scanId,
    url: safe.toString(),
    scannedAt: new Date(startedAt).toISOString(),
    durationMs,
    score,
    grade,
    findings,
    stats,
    detectorsRun,
    detectorsFailed,
    meta,
  };
}
