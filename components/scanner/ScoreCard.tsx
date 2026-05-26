'use client';
import type { ScanResult } from '@/lib/scanner/types';
import { Card } from '../ui/Card';

function scoreColor(score: number): string {
  if (score >= 90) return 'text-emerald-400';
  if (score >= 75) return 'text-lime-400';
  if (score >= 50) return 'text-yellow-400';
  if (score >= 25) return 'text-orange-400';
  return 'text-red-400';
}

export function ScoreCard({ result }: { result: ScanResult }) {
  const color = scoreColor(result.score);
  return (
    <Card className="animate-fade-in-up p-6">
      <div className="flex flex-wrap items-center justify-between gap-6">
        <div>
          <p className="text-xs uppercase tracking-wider text-gray-500">Security score</p>
          <div className="mt-1 flex items-end gap-3">
            <span className={`text-6xl font-bold tabular-nums ${color}`}>{result.score}</span>
            <span className={`text-2xl font-bold ${color}`}>{result.grade}</span>
          </div>
          <p className="mt-2 truncate text-sm text-gray-400" title={result.url}>
            {result.url}
          </p>
        </div>

        <div className="grid grid-cols-5 gap-2 text-center text-xs">
          {(['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => (
            <div
              key={sev}
              className="min-w-[64px] rounded-lg border border-white/5 bg-white/5 px-3 py-2"
            >
              <div className="text-lg font-semibold text-gray-100 tabular-nums">
                {result.stats[sev]}
              </div>
              <div className="mt-0.5 capitalize text-gray-400">{sev}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="mt-5 flex flex-wrap gap-x-6 gap-y-1 border-t border-white/5 pt-4 text-xs text-gray-500">
        <span>Scripts scanned: <span className="text-gray-300">{result.meta.scriptsScanned}</span></span>
        <span>Paths probed: <span className="text-gray-300">{result.meta.pathsProbed}</span></span>
        <span>
          Bytes: <span className="text-gray-300">{(result.meta.totalBytesScanned / 1024).toFixed(1)} KiB</span>
        </span>
        <span>Duration: <span className="text-gray-300">{result.durationMs} ms</span></span>
        <span>Detectors: <span className="text-gray-300">{result.detectorsRun.length}</span></span>
      </div>
    </Card>
  );
}
