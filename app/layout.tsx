import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'ShipSafe — Security scanner for vibecoded apps',
  description:
    'Scan any URL for exposed API keys, missing security headers, misconfigured Supabase/Firebase, and other common security issues in AI-generated apps.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-bg text-gray-100 antialiased">{children}</body>
    </html>
  );
}
