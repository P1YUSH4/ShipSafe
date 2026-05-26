'use client';
import type { Finding } from '@/lib/scanner/types';
import { FindingCard } from './FindingCard';
import { ShieldCheck } from 'lucide-react';

export function FindingsList({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return (
      <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-8 text-center">
        <ShieldCheck className="mx-auto h-10 w-10 text-emerald-400" aria-hidden />
        <h3 className="mt-3 text-lg font-semibold text-emerald-200">No issues found</h3>
        <p className="mt-1 text-sm text-emerald-100/70">
          ShipSafe ran every detector and surfaced no findings. Re-scan after every deploy.
        </p>
      </div>
    );
  }
  return (
    <div className="space-y-3">
      {findings.map((f) => (
        <FindingCard key={f.id} finding={f} />
      ))}
    </div>
  );
}
