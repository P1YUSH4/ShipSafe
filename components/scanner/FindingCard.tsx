'use client';
import { useState } from 'react';
import { ChevronDown, ChevronRight, Copy, ExternalLink } from 'lucide-react';
import type { Finding } from '@/lib/scanner/types';
import { SeverityBadge } from '../ui/Badge';

function CodeBlock({ code, language }: { code: string; language?: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* noop */
    }
  }
  return (
    <div className="relative">
      <button
        type="button"
        onClick={copy}
        aria-label={copied ? 'Copied' : 'Copy code'}
        className="absolute right-2 top-2 inline-flex items-center gap-1 rounded-md border border-white/10 bg-black/30 px-2 py-1 text-xs text-gray-300 hover:bg-black/50"
      >
        <Copy className="h-3 w-3" aria-hidden /> {copied ? 'Copied' : 'Copy'}
      </button>
      <pre className="overflow-x-auto rounded-lg border border-white/5 bg-black/40 p-4 text-xs leading-relaxed text-gray-200">
        <code data-lang={language}>{code}</code>
      </pre>
    </div>
  );
}

export function FindingCard({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(finding.severity === 'critical');

  return (
    <div
      className={`rounded-xl border bg-surface transition-all ${
        finding.severity === 'critical'
          ? 'border-red-500/20 animate-pulse-glow'
          : 'border-white/5 hover:border-white/10'
      }`}
    >
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left"
      >
        <div className="flex min-w-0 flex-1 items-center gap-3">
          <SeverityBadge severity={finding.severity} />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 text-xs text-gray-400">
              <span>{finding.category}</span>
              {finding.cwe && (
                <>
                  <span aria-hidden>·</span>
                  <span className="font-mono">{finding.cwe}</span>
                </>
              )}
            </div>
            <div className="mt-0.5 truncate text-sm font-medium text-gray-100">{finding.title}</div>
          </div>
          {finding.evidence && (
            <code className="hidden truncate rounded-md bg-black/30 px-2 py-1 font-mono text-xs text-amber-300 md:block max-w-[260px]">
              {finding.evidence}
            </code>
          )}
        </div>
        {open ? (
          <ChevronDown className="h-4 w-4 flex-none text-gray-400" aria-hidden />
        ) : (
          <ChevronRight className="h-4 w-4 flex-none text-gray-400" aria-hidden />
        )}
      </button>

      {open && (
        <div className="space-y-4 border-t border-white/5 px-4 py-4 animate-fade-in-up">
          {finding.location && (
            <div className="text-xs">
              <span className="text-gray-500">Location: </span>
              <code className="break-all font-mono text-gray-300">{finding.location}</code>
            </div>
          )}

          <section>
            <h4 className="mb-1 text-xs font-semibold uppercase tracking-wider text-gray-400">
              What this means
            </h4>
            <p className="text-sm leading-relaxed text-gray-300">{finding.description}</p>
          </section>

          <section>
            <h4 className="mb-1 text-xs font-semibold uppercase tracking-wider text-gray-400">
              How to fix
            </h4>
            <p className="text-sm text-gray-200">{finding.fix.summary}</p>
            <ol className="mt-2 list-inside list-decimal space-y-1 text-sm text-gray-300">
              {finding.fix.steps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          </section>

          {finding.fix.codeExample && (
            <section className="grid gap-3 md:grid-cols-2">
              <div>
                <h5 className="mb-1 text-xs font-semibold uppercase tracking-wider text-red-400">
                  Before
                </h5>
                <CodeBlock code={finding.fix.codeExample.before} language={finding.fix.codeExample.language} />
              </div>
              <div>
                <h5 className="mb-1 text-xs font-semibold uppercase tracking-wider text-emerald-400">
                  After
                </h5>
                <CodeBlock code={finding.fix.codeExample.after} language={finding.fix.codeExample.language} />
              </div>
            </section>
          )}

          {finding.references && finding.references.length > 0 && (
            <section>
              <h4 className="mb-1 text-xs font-semibold uppercase tracking-wider text-gray-400">
                References
              </h4>
              <ul className="space-y-1 text-sm">
                {finding.references.map((r) => (
                  <li key={r}>
                    <a
                      href={r}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-indigo-300 hover:text-indigo-200"
                    >
                      <ExternalLink className="h-3 w-3" aria-hidden />
                      <span className="break-all">{r}</span>
                    </a>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
