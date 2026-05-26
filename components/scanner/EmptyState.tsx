import { KeyRound, Lock, ShieldAlert } from 'lucide-react';

const FEATURES = [
  {
    icon: KeyRound,
    title: 'Secrets in your bundle',
    body: 'Detects 18+ secret types — OpenAI/Anthropic keys, Stripe live keys, database URLs, JWTs, AWS access keys, and more — across HTML and every JS chunk.',
  },
  {
    icon: ShieldAlert,
    title: 'Misconfigured backends',
    body: 'Probes Supabase RLS, Firebase Realtime DB rules, CORS, and admin routes for the kinds of misconfigurations AI-generated apps ship with.',
  },
  {
    icon: Lock,
    title: 'Security headers + cookies',
    body: 'CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Permissions-Policy, plus Secure/HttpOnly/SameSite cookie flags.',
  },
];

export function EmptyState() {
  return (
    <section className="grid gap-4 md:grid-cols-3">
      {FEATURES.map(({ icon: Icon, title, body }) => (
        <div key={title} className="rounded-xl border border-white/5 bg-surface p-5">
          <div className="mb-3 inline-flex h-10 w-10 items-center justify-center rounded-lg bg-gradient-to-br from-indigo-500/20 to-purple-500/20">
            <Icon className="h-5 w-5 text-indigo-300" aria-hidden />
          </div>
          <h3 className="text-sm font-semibold text-gray-100">{title}</h3>
          <p className="mt-1 text-sm leading-relaxed text-gray-400">{body}</p>
        </div>
      ))}
    </section>
  );
}
