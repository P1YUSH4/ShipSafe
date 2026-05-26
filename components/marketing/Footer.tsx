import { Github } from 'lucide-react';

export function Footer() {
  return (
    <footer className="mt-24 border-t border-white/5 py-8 text-xs text-gray-500">
      <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-4 px-6">
        <div>
          ShipSafe runs entirely on your machine. No accounts, no third-party APIs, no telemetry.
        </div>
        <div className="flex items-center gap-4">
          <a
            href="https://github.com/"
            className="inline-flex items-center gap-1 hover:text-gray-300"
            target="_blank"
            rel="noopener noreferrer"
          >
            <Github className="h-3.5 w-3.5" aria-hidden />
            GitHub
          </a>
          <span>Scan responsibly — only scan sites you own or have permission to test.</span>
        </div>
      </div>
    </footer>
  );
}
