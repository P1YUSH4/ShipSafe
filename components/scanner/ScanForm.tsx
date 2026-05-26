'use client';
import { type FormEvent, useState } from 'react';
import { Search, ShieldAlert } from 'lucide-react';
import { Button } from '../ui/Button';

export interface ScanFormProps {
  onScan: (url: string) => void;
  disabled?: boolean;
}

export function ScanForm({ onScan, disabled }: ScanFormProps) {
  const [value, setValue] = useState('');
  const [error, setError] = useState<string | null>(null);

  function submit(e: FormEvent) {
    e.preventDefault();
    const v = value.trim();
    if (!v) {
      setError('Enter a URL to scan.');
      return;
    }
    let normalized = v;
    if (!/^https?:\/\//i.test(normalized)) normalized = `https://${normalized}`;
    try {
      const u = new URL(normalized);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('protocol');
    } catch {
      setError('That does not look like a valid URL.');
      return;
    }
    setError(null);
    onScan(normalized);
  }

  return (
    <form onSubmit={submit} className="w-full">
      <div className="relative flex w-full items-center rounded-2xl border border-white/10 bg-surface/80 backdrop-blur-md shadow-[0_0_32px_rgba(99,102,241,0.15)] focus-within:border-indigo-400/50">
        <Search className="ml-4 h-5 w-5 text-gray-400" aria-hidden />
        <input
          type="text"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="https://your-app.lovable.app"
          aria-label="URL to scan"
          disabled={disabled}
          className="flex-1 bg-transparent px-3 py-4 text-base text-gray-100 placeholder-gray-500 focus:outline-none disabled:opacity-50"
        />
        <Button type="submit" size="lg" disabled={disabled} className="mr-2">
          <ShieldAlert className="h-4 w-4" aria-hidden />
          Scan now
        </Button>
      </div>
      {error && (
        <p role="alert" className="mt-2 text-sm text-red-400">
          {error}
        </p>
      )}
      <p className="mt-2 text-xs text-gray-500">
        Only scans public URLs. Private IPs and internal hosts are blocked.
      </p>
    </form>
  );
}
