'use client';
import { useState } from 'react';
import { Download, Shield } from 'lucide-react';
import { ScanForm } from '@/components/scanner/ScanForm';
import { ScanProgress } from '@/components/scanner/ScanProgress';
import { ScoreCard } from '@/components/scanner/ScoreCard';
import { FindingsList } from '@/components/scanner/FindingsList';
import { EmptyState } from '@/components/scanner/EmptyState';
import { Hero } from '@/components/marketing/Hero';
import { Footer } from '@/components/marketing/Footer';
import { Button } from '@/components/ui/Button';
import type { ScanResult } from '@/lib/scanner/types';

type State =
  | { kind: 'idle' }
  | { kind: 'scanning'; url: string }
  | { kind: 'done'; result: ScanResult }
  | { kind: 'error'; message: string };

export default function HomePage() {
  const [state, setState] = useState<State>({ kind: 'idle' });

  async function runScan(url: string) {
    setState({ kind: 'scanning', url });
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      const data = (await res.json()) as ScanResult | { error: string };
      if (!res.ok || 'error' in data) {
        setState({
          kind: 'error',
          message: 'error' in data ? data.error : `HTTP ${res.status}`,
        });
        return;
      }
      setState({ kind: 'done', result: data });
    } catch (err) {
      setState({ kind: 'error', message: err instanceof Error ? err.message : 'Network error' });
    }
  }

  function downloadReport(result: ScanResult) {
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `shipsafe-${result.scanId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <>
      <header className="sticky top-0 z-10 border-b border-white/5 bg-bg/70 backdrop-blur-md">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-3">
          <div className="flex items-center gap-2">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-indigo-500 to-purple-600 shadow-[0_0_16px_rgba(99,102,241,0.5)]">
              <Shield className="h-4 w-4 text-white" aria-hidden />
            </div>
            <span className="text-base font-semibold text-gray-100">ShipSafe</span>
            <span className="ml-1 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-amber-300">
              beta
            </span>
          </div>
          <p className="hidden text-xs text-gray-500 sm:block">
            Local-first security scanner for AI-generated apps
          </p>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-6 py-12">
        {state.kind === 'idle' && (
          <>
            <Hero>
              <ScanForm onScan={runScan} />
            </Hero>
            <div className="mt-16">
              <EmptyState />
            </div>
          </>
        )}

        {state.kind === 'scanning' && <ScanProgress url={state.url} />}

        {state.kind === 'error' && (
          <div className="mx-auto max-w-xl">
            <div className="rounded-xl border border-red-500/20 bg-red-500/5 p-6 text-center">
              <p className="text-sm text-red-300">Scan failed: {state.message}</p>
              <div className="mt-4">
                <Button variant="secondary" onClick={() => setState({ kind: 'idle' })}>
                  Try another URL
                </Button>
              </div>
            </div>
          </div>
        )}

        {state.kind === 'done' && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-lg font-semibold text-gray-100">Scan results</h2>
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => downloadReport(state.result)}
                >
                  <Download className="h-3.5 w-3.5" aria-hidden /> Export report
                </Button>
                <Button variant="ghost" size="sm" onClick={() => setState({ kind: 'idle' })}>
                  Scan another URL
                </Button>
              </div>
            </div>
            <ScoreCard result={state.result} />
            <FindingsList findings={state.result.findings} />
          </div>
        )}
      </main>

      <Footer />
    </>
  );
}
