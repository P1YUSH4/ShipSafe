'use client';
import { useEffect, useState } from 'react';
import { Check, Loader2 } from 'lucide-react';

const STAGES = [
  'Resolving target',
  'Fetching page source',
  'Extracting JavaScript bundles',
  'Scanning for exposed credentials',
  'Probing security headers',
  'Checking exposed paths',
  'Generating report',
];

export function ScanProgress({ url }: { url: string }) {
  const [stage, setStage] = useState(0);

  useEffect(() => {
    if (stage >= STAGES.length - 1) return;
    const t = setTimeout(() => setStage((s) => Math.min(s + 1, STAGES.length - 1)), 900);
    return () => clearTimeout(t);
  }, [stage]);

  return (
    <div className="mx-auto w-full max-w-xl animate-fade-in-up">
      <div className="mb-6 text-center">
        <p className="text-sm text-gray-400">Scanning</p>
        <p className="mt-1 truncate font-mono text-base text-gray-100">{url}</p>
      </div>

      <div className="relative mb-6 h-1 w-full overflow-hidden rounded-full bg-white/5">
        <div
          className="shimmer h-full rounded-full transition-all animate-shimmer"
          style={{ width: `${((stage + 1) / STAGES.length) * 100}%` }}
        />
      </div>

      <ol className="space-y-3">
        {STAGES.map((label, i) => {
          const status = i < stage ? 'done' : i === stage ? 'active' : 'pending';
          return (
            <li
              key={label}
              className="flex items-center gap-3 rounded-lg border border-white/5 bg-surface px-4 py-3"
            >
              <span className="flex h-6 w-6 items-center justify-center rounded-full bg-white/5">
                {status === 'done' && <Check className="h-4 w-4 text-emerald-400" aria-hidden />}
                {status === 'active' && (
                  <Loader2 className="h-4 w-4 animate-spin text-indigo-400" aria-hidden />
                )}
                {status === 'pending' && <span className="h-2 w-2 rounded-full bg-white/15" />}
              </span>
              <span
                className={
                  status === 'done'
                    ? 'text-gray-400 line-through decoration-gray-600'
                    : status === 'active'
                      ? 'text-gray-100'
                      : 'text-gray-500'
                }
              >
                {label}
              </span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
