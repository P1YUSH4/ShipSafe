import { AlertTriangle } from 'lucide-react';

export function Hero({ children }: { children: React.ReactNode }) {
  return (
    <section className="mx-auto max-w-3xl text-center">
      <div className="mb-6 inline-flex items-center gap-2 rounded-full border border-red-500/20 bg-red-500/10 px-3 py-1 text-xs text-red-200">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden />
        <span>
          Lovable, Bolt, v0, Cursor & Replit apps regularly ship live API keys to production.
        </span>
      </div>
      <h1 className="text-balance text-4xl font-bold leading-tight text-gray-50 sm:text-5xl">
        Is your <span className="bg-gradient-to-br from-indigo-300 to-purple-400 bg-clip-text text-transparent">vibecoded app</span>{' '}
        leaking secrets?
      </h1>
      <p className="mx-auto mt-4 max-w-xl text-balance text-base text-gray-400 sm:text-lg">
        Paste any deployed URL. ShipSafe scans the page and every JavaScript bundle for exposed
        credentials, missing security headers, misconfigured Supabase/Firebase, and other common
        AI-coding-tool footguns.
      </p>
      <div className="mt-8">{children}</div>
    </section>
  );
}
