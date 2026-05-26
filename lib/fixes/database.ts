import type { FixDetails } from './types';

export const FIXES: Record<string, FixDetails> = {
  'secret:generic': {
    summary: 'Move the secret to a backend environment variable and call it via your own API route.',
    steps: [
      'Rotate the leaked credential with the issuing provider immediately.',
      "Add the new credential to your hosting platform's environment variables. Do NOT prefix it with NEXT_PUBLIC_, VITE_, REACT_APP_, or anything else that bundles into the browser.",
      'Create a backend route (Next.js API route, Express handler, edge function, etc.) that owns the credential.',
      'Update the frontend to fetch your own route instead of calling the third party directly.',
      'Add per-IP rate limiting on the new route so the credential cannot be abused once discovered.',
      "Rebuild and verify the secret no longer appears in the browser bundle (open DevTools → Network → fetch a JS file → search for the prefix).",
    ],
    references: [
      'https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password',
      'https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration',
    ],
  },

  'secret:openai': {
    summary: 'Move the OpenAI key to a backend route and call it from your frontend instead.',
    steps: [
      'Rotate the exposed key now at https://platform.openai.com/api-keys.',
      'Add the new key to your hosting platform as OPENAI_API_KEY (no NEXT_PUBLIC_ / VITE_ prefix).',
      'Create a backend route (e.g. /api/chat in Next.js, an Express endpoint, or a Supabase edge function).',
      'Move the OpenAI client instantiation and call into that backend route.',
      'From your frontend, fetch your own /api/chat route instead of api.openai.com directly.',
      'Add rate limiting on the new route (per-IP or per-user) so the upstream key cannot be abused.',
      'Redeploy and confirm the key no longer appears in your built JS bundle (view-source, then search for "sk-").',
    ],
    codeExample: {
      language: 'typescript',
      before: `// frontend — DANGEROUS, key is shipped to every visitor
const res = await fetch("https://api.openai.com/v1/chat/completions", {
  headers: { Authorization: "Bearer sk-proj-..." },
  method: "POST",
  body: JSON.stringify({ model: "gpt-4o-mini", messages }),
});`,
      after: `// frontend — safe, calls your own route
const res = await fetch("/api/chat", {
  method: "POST",
  body: JSON.stringify({ messages }),
});

// app/api/chat/route.ts
import OpenAI from "openai";
const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  // TODO: authenticate the user + check rate limit here
  const { messages } = await req.json();
  const completion = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages,
  });
  return Response.json(completion);
}`,
    },
    references: ['https://platform.openai.com/docs/api-reference', 'https://platform.openai.com/api-keys'],
  },

  'secret:anthropic': {
    summary: 'Move the Anthropic API key to a server-side handler; never ship it in client JS.',
    steps: [
      'Rotate the leaked key at https://console.anthropic.com/settings/keys immediately.',
      'Store the new key in a server-only env var (e.g. ANTHROPIC_API_KEY).',
      'Build a server route that proxies messages.create calls to Anthropic.',
      'Replace the frontend SDK call with a fetch to your own route.',
      'Add auth checks and rate limiting on the proxy route.',
      'Audit billing for unexpected usage during the window the key was exposed.',
    ],
    codeExample: {
      language: 'typescript',
      before: `import Anthropic from "@anthropic-ai/sdk";
const client = new Anthropic({ apiKey: "sk-ant-..." }); // ❌ in frontend code`,
      after: `// app/api/claude/route.ts (server-only)
import Anthropic from "@anthropic-ai/sdk";
const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });

export async function POST(req: Request) {
  const { messages } = await req.json();
  const msg = await client.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 1024,
    messages,
  });
  return Response.json(msg);
}`,
    },
    references: ['https://docs.anthropic.com/en/api/getting-started'],
  },

  'secret:stripe': {
    summary: 'Stripe secret keys must only live on the server. Use the publishable key (pk_) on the frontend.',
    steps: [
      'Roll the leaked key in the Stripe dashboard: Developers → API keys → Roll key.',
      'Move the new sk_live_ / sk_test_ key into a server-only env var (STRIPE_SECRET_KEY).',
      'On the frontend, switch any Stripe references to your publishable key (pk_live_… / pk_test_…), which is safe to ship.',
      'Move charge/checkout/customer creation into server routes that use the secret key.',
      'Review recent Stripe events in the dashboard for any unauthorized charges or API calls.',
    ],
    codeExample: {
      language: 'typescript',
      before: `import Stripe from "stripe";
const stripe = new Stripe("sk_live_..."); // ❌ never in frontend`,
      after: `// Frontend (safe)
import { loadStripe } from "@stripe/stripe-js";
const stripe = await loadStripe(process.env.NEXT_PUBLIC_STRIPE_PK!);

// app/api/checkout/route.ts (server)
import Stripe from "stripe";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const session = await stripe.checkout.sessions.create({ /* ... */ });
  return Response.json({ id: session.id });
}`,
    },
    references: ['https://docs.stripe.com/keys', 'https://docs.stripe.com/development/quickstart'],
  },

  'secret:aws': {
    summary: 'Rotate the AWS credentials and use STS/IAM roles instead of shipping access keys.',
    steps: [
      'In the IAM console, deactivate then delete the exposed access key.',
      'Audit CloudTrail for unauthorized API calls in the window the key was exposed.',
      'Create a server-side process to call AWS (Lambda, EC2 with instance role, or a containerized service).',
      'Use IAM roles instead of long-lived access keys wherever possible.',
      'If a long-lived key is unavoidable, store it as a secret in your hosting platform — never in client code.',
      'Add CloudTrail alerts on the deleted key ID so any future use is flagged.',
    ],
    references: ['https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html', 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html'],
  },

  'secret:github': {
    summary: 'Revoke the GitHub token and replace it with a server-side fine-scoped token or GitHub App.',
    steps: [
      'Go to GitHub → Settings → Developer settings → Personal access tokens → revoke the leaked token.',
      'Audit recent activity on accessible repos.',
      'Create a new fine-grained token with only the scopes you actually need.',
      'Store the new token as a server env var; never embed in client code.',
      'For production workflows, prefer a GitHub App with installation tokens (short-lived, scoped).',
    ],
    references: ['https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens'],
  },

  'secret:gitlab': {
    summary: 'Revoke the GitLab personal access token and move calls to the backend.',
    steps: [
      'In GitLab go to User Settings → Access Tokens and revoke the leaked token.',
      'Review GitLab audit events for the token.',
      'Create a new project- or group-scoped token with only the needed permissions.',
      'Make GitLab API calls from a backend service that holds the token in an env var.',
    ],
    references: ['https://docs.gitlab.com/ee/user/profile/personal_access_tokens.html'],
  },

  'secret:slack': {
    summary: 'Revoke the Slack token and move Slack API calls to the backend.',
    steps: [
      'Go to api.slack.com → Your Apps → Reinstall to revoke and rotate the bot/user token.',
      'Audit messages, channels, and integrations for unauthorized access.',
      'Move slack-sdk calls to a backend handler that holds the new token as a server env var.',
      'Restrict the token to least-privilege scopes.',
    ],
    references: ['https://api.slack.com/authentication/best-practices'],
  },

  'secret:slack-webhook': {
    summary: 'Recreate the Slack incoming webhook and call it only from the backend.',
    steps: [
      'In Slack go to the app configuration and remove the exposed webhook URL.',
      'Create a new incoming webhook for the same channel.',
      'Store the new URL in a server env var.',
      'Move webhook posts behind a backend route so the URL never reaches the browser.',
    ],
    references: ['https://api.slack.com/messaging/webhooks'],
  },

  'secret:discord-webhook': {
    summary: 'Delete the Discord webhook and route notifications through your backend.',
    steps: [
      'In the Discord server settings, delete the exposed webhook.',
      'Create a new webhook and store the URL as a server env var.',
      'Have your frontend call a backend route that posts to Discord with the new URL.',
    ],
    references: ['https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks'],
  },

  'secret:google-api': {
    summary: 'Restrict the Google API key by referrer/IP/API and move sensitive calls to the backend.',
    steps: [
      'In Google Cloud Console → APIs & Services → Credentials, edit the key.',
      'Set Application restrictions to HTTP referrers matching only your production domain.',
      'Set API restrictions to only the APIs you actually use (e.g. Maps JavaScript API).',
      'If the key grants access to billable non-client APIs (e.g. Translate, Vision), rotate it and call those from the backend instead.',
    ],
    references: ['https://cloud.google.com/docs/authentication/api-keys'],
  },

  'secret:firebase-key': {
    summary: 'Firebase API keys are technically public, but they must be paired with strict Auth/Firestore/Storage rules.',
    steps: [
      'Confirm Firestore rules require auth for every collection — visit Firebase Console → Firestore → Rules.',
      'Confirm Storage rules require auth.',
      'Restrict the Firebase API key in Google Cloud Console to your production domain and the Firebase APIs you use.',
      'Enable App Check to bind requests to your real app and block abuse.',
    ],
    references: ['https://firebase.google.com/docs/projects/api-keys', 'https://firebase.google.com/docs/app-check'],
  },

  'secret:db-conn': {
    summary: 'Database connection strings must never appear in client code. Rotate and isolate.',
    steps: [
      'Rotate the database user password immediately.',
      'Move all DB access behind a backend that holds the connection string in an env var (DATABASE_URL).',
      'Restrict the DB user to least privilege (no SUPERUSER, only the schemas/tables it needs).',
      'Restrict DB network access (firewall, VPC peering, allowed IPs) so even with the URL nobody outside your infra can connect.',
      'Audit logs for unauthorized queries during the exposure window.',
    ],
    references: ['https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration'],
  },

  'secret:private-key': {
    summary: 'Treat the private key as compromised, regenerate, and revoke any certificates issued from it.',
    steps: [
      'Generate a new private key pair.',
      'Revoke any certificates (TLS, SSH, JWT signing) that used the exposed key.',
      'Re-issue certificates from the new key.',
      'Audit access logs for anything authenticated with the old key.',
      'Store the new key in a secret manager (AWS Secrets Manager, Vault, etc.) — never in source.',
    ],
    references: ['https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key'],
  },

  'secret:sentry-dsn': {
    summary: 'Sentry DSNs are intended to be public, but consider an allowlist + inbound filters.',
    steps: [
      'In Sentry → Project Settings → Client Keys, rotate the DSN if abuse is suspected.',
      'Enable Inbound Filters to drop events from non-production environments and known bots.',
      'Set Spike Protection so a flood of synthetic events cannot exhaust your quota.',
    ],
    references: ['https://docs.sentry.io/product/data-management-settings/'],
  },

  'secret:bearer': {
    summary: 'Treat the bearer token as compromised, rotate, and avoid embedding tokens in client code.',
    steps: [
      'Identify which system issued the token.',
      'Revoke or rotate it in that system.',
      'Move the API call to a backend route that holds the new token server-side.',
      'For user-specific tokens, store them in HttpOnly cookies issued by the backend, not in JS variables.',
    ],
    references: ['https://owasp.org/www-community/vulnerabilities/Insufficient_Session-ID_Length'],
  },

  'header:csp': {
    summary: 'Set a Content-Security-Policy header that allowlists only the origins you actually use.',
    steps: [
      'Start by adding `Content-Security-Policy-Report-Only` with a strict policy and a report-uri to discover what your app actually needs.',
      'Tighten the policy: drop `unsafe-inline` and `unsafe-eval` from script-src by moving inline scripts to files and removing eval-based libraries.',
      'Once report-only is clean, switch the header to enforcing `Content-Security-Policy`.',
      'Include `frame-ancestors \'none\'` (or your allowed parents) to handle clickjacking via CSP.',
    ],
    codeExample: {
      language: 'typescript',
      before: `// No CSP set`,
      after: `// next.config.js
module.exports = {
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          {
            key: "Content-Security-Policy",
            value: [
              "default-src 'self'",
              "script-src 'self' 'nonce-{NONCE}'",
              "style-src 'self' 'unsafe-inline'",
              "img-src 'self' data: https:",
              "connect-src 'self' https://api.yourdomain.com",
              "frame-ancestors 'none'",
              "base-uri 'self'",
              "form-action 'self'",
            ].join("; "),
          },
        ],
      },
    ];
  },
};`,
    },
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP', 'https://content-security-policy.com/'],
  },

  'header:hsts': {
    summary: 'Send Strict-Transport-Security with a long max-age and includeSubDomains.',
    steps: [
      'Confirm every page on your site (and subdomains, if includeSubDomains is set) loads over HTTPS without errors.',
      'Add the response header `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.',
      'Verify by loading the site in a fresh browser and checking the response headers in DevTools.',
      'Optionally submit your domain at hstspreload.org once you are confident.',
    ],
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security', 'https://hstspreload.org/'],
  },

  'header:xfo': {
    summary: 'Block your site from being framed using either X-Frame-Options or CSP frame-ancestors.',
    steps: [
      'Decide whether your site should ever be iframed. For most apps the answer is no.',
      'Add `X-Frame-Options: DENY` (or `SAMEORIGIN` if your own site frames itself).',
      'For modern browsers, also add `Content-Security-Policy: frame-ancestors \'none\'` (it supersedes XFO).',
    ],
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options'],
  },

  'header:xcto': {
    summary: 'Send `X-Content-Type-Options: nosniff` so browsers do not MIME-sniff your responses.',
    steps: [
      'Add the header globally in your framework or reverse proxy.',
      'Value must be exactly `nosniff` (no other value is valid).',
    ],
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options'],
  },

  'header:referrer-policy': {
    summary: 'Set a Referrer-Policy that strips sensitive data from the Referer header.',
    steps: [
      'Add `Referrer-Policy: strict-origin-when-cross-origin` for a sane default.',
      'For higher-privacy pages (auth, admin), use `no-referrer`.',
    ],
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy'],
  },

  'header:permissions-policy': {
    summary: 'Disable browser features your app does not use via Permissions-Policy.',
    steps: [
      'Add `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), interest-cohort=()`.',
      'Enable any feature you actually use by listing self or specific origins (e.g. `camera=(self)`).',
    ],
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy'],
  },

  'header:https': {
    summary: 'Serve the site over HTTPS only and redirect HTTP to HTTPS.',
    steps: [
      'Obtain a TLS certificate (Let\'s Encrypt via Certbot or your platform\'s built-in TLS).',
      'Configure your server / hosting platform to terminate TLS on the production hostname.',
      'Redirect all HTTP requests to HTTPS with a 301.',
      'Add HSTS so future visits never go to HTTP again (see HSTS fix).',
    ],
    references: ['https://web.dev/why-https-matters/'],
  },

  'supabase:rls': {
    summary: 'Enable Row Level Security on every table and write explicit policies for SELECT, INSERT, UPDATE, DELETE.',
    steps: [
      'In Supabase Studio, go to Authentication → Policies and confirm RLS is ON for every table.',
      'For tables that should be readable only by their owner, add a SELECT policy: `using ( auth.uid() = user_id )`.',
      'For inserts, add a WITH CHECK policy that pins user_id to auth.uid().',
      'Re-test from the browser using the anon key — confirm queries return only the current user\'s rows.',
      'Never use the service_role key in client code; it bypasses RLS.',
    ],
    codeExample: {
      language: 'sql',
      before: `-- RLS disabled — anon key reads everything
create table notes (id uuid primary key, user_id uuid, body text);`,
      after: `alter table notes enable row level security;

create policy "owner can read" on notes
  for select using (auth.uid() = user_id);

create policy "owner can insert" on notes
  for insert with check (auth.uid() = user_id);

create policy "owner can update" on notes
  for update using (auth.uid() = user_id);

create policy "owner can delete" on notes
  for delete using (auth.uid() = user_id);`,
    },
    references: ['https://supabase.com/docs/guides/auth/row-level-security'],
  },

  'supabase:storage': {
    summary: 'Configure Supabase storage policies so unauthenticated users cannot list or read private buckets.',
    steps: [
      'In Supabase Studio → Storage → Policies, write explicit policies for each bucket.',
      'For private buckets, restrict SELECT to authenticated users (or only the owner).',
      'Never make a bucket public unless every file in it is intentionally public.',
      'Sign downloads with createSignedUrl() for short-lived access instead of public URLs.',
    ],
    references: ['https://supabase.com/docs/guides/storage/security/access-control'],
  },

  'supabase:settings': {
    summary: 'The /auth/v1/settings endpoint is informational; nothing to fix, but be aware it discloses enabled providers.',
    steps: [
      'No action required — this endpoint is part of Supabase auth and intentionally returns provider config.',
      'If you do not want the provider list public, self-host GoTrue with restrictions.',
    ],
    references: ['https://supabase.com/docs/reference/javascript/auth-api'],
  },

  'supabase:jwt': {
    summary: 'Determine whether this is the anon key (acceptable, with RLS) or a service_role key (must rotate now).',
    steps: [
      'Decode the JWT at jwt.io and look at the `role` claim.',
      'If role is `service_role`, rotate the keys in Supabase → Project Settings → API immediately — it bypasses RLS entirely.',
      'If role is `anon`, ensure RLS is enabled on every table (see supabase:rls).',
    ],
    references: ['https://supabase.com/docs/guides/api/api-keys'],
  },

  'firebase:rtdb-rules': {
    summary: 'Lock down Realtime Database rules so unauthenticated clients cannot read or write.',
    steps: [
      'In Firebase Console → Realtime Database → Rules, replace the open ruleset with auth-gated rules.',
      'Default to `".read": false, ".write": false` and grant access only on specific paths.',
      'Validate writes with data shape rules (`.validate`) so clients cannot inject arbitrary keys.',
    ],
    codeExample: {
      language: 'json',
      before: `{
  "rules": {
    ".read": true,
    ".write": true
  }
}`,
      after: `{
  "rules": {
    ".read": false,
    ".write": false,
    "users": {
      "$uid": {
        ".read": "$uid === auth.uid",
        ".write": "$uid === auth.uid"
      }
    }
  }
}`,
    },
    references: ['https://firebase.google.com/docs/database/security'],
  },

  'firebase:firestore-rules': {
    summary: 'Audit Firestore and Storage rules manually and enable App Check to block abuse.',
    steps: [
      'Open Firebase Console → Firestore Database → Rules. The default `allow read, write: if false` should NOT have been changed without scoped policies.',
      'Write rules per collection: e.g. `match /users/{uid} { allow read, write: if request.auth.uid == uid }`.',
      'Repeat for Storage: `service firebase.storage { match /b/{bucket}/o { ... } }`.',
      'Use the Rules Playground in the console to test rules with concrete documents.',
      'Enable App Check (reCAPTCHA / DeviceCheck / Play Integrity) so requests must come from your real app.',
    ],
    references: ['https://firebase.google.com/docs/firestore/security/get-started', 'https://firebase.google.com/docs/app-check'],
  },

  'paths:env': {
    summary: 'Stop serving .env files. Configure your web server / framework to deny dotfiles.',
    steps: [
      'Identify which server (nginx, Apache, Vercel, etc.) is serving the file and remove it from the deploy.',
      'Add a deploy-time check that fails the build if a .env file would be uploaded to the public directory.',
      'On nginx, add `location ~ /\\. { deny all; }`.',
      'Rotate every credential that appeared in the exposed file — assume they are compromised.',
    ],
    codeExample: {
      language: 'nginx',
      before: `# nginx serving everything in /var/www/html, including .env`,
      after: `server {
  # ...
  location ~ /\\. {
    deny all;
    return 404;
  }
}`,
    },
    references: ['https://nginx.org/en/docs/http/ngx_http_access_module.html'],
  },

  'paths:git': {
    summary: 'Delete the .git directory from the deployed artifact and configure your server to deny dotfiles.',
    steps: [
      'Audit your deploy pipeline: most static hosts should never upload .git. The fix is usually a missing build step.',
      'Add `.git` to your CDN/server ignore list explicitly.',
      'Treat any credentials in the repo as exposed, since attackers may have already reconstructed the source.',
    ],
    references: ['https://owasp.org/www-community/vulnerabilities/Information_exposure_through_directory_listing'],
  },

  'paths:dsstore': {
    summary: 'Strip .DS_Store from production deploys and ignore it in git.',
    steps: [
      'Add `.DS_Store` to .gitignore.',
      'Add a deploy step that removes `**/.DS_Store` before publishing.',
      'On nginx/Apache, deny all dotfiles.',
    ],
    references: [],
  },

  'paths:package-json': {
    summary: 'Avoid serving package.json/package-lock.json from your public directory.',
    steps: [
      'Most frameworks do not serve package.json by default; if yours does, configure it not to.',
      'For Next.js, package.json is not served by default — investigate why it is reachable (custom rewrite? misconfigured static host?).',
      'On nginx, restrict static file extensions or place package.json outside the served root.',
    ],
    references: [],
  },

  'paths:configs': {
    summary: 'Ensure your framework config files are not in the static public directory.',
    steps: [
      'Move config files outside the public/static root.',
      'Confirm the file is referenced by 200 status with valid content — frameworks like Next.js typically return the SPA fallback, not the actual file.',
    ],
    references: [],
  },

  'paths:admin': {
    summary: 'Require authentication on /admin and avoid exposing it to unauthenticated visitors.',
    steps: [
      'Add an auth middleware on /admin and /api/admin that returns 302 to /login or 401.',
      'In Next.js, use a middleware.ts that checks the session cookie.',
      'Consider IP-allowlisting the admin route to your office/VPN.',
      'Audit access logs for unauthenticated requests to admin routes.',
    ],
    codeExample: {
      language: 'typescript',
      before: `// app/admin/page.tsx
export default function AdminPage() {
  return <div>Admin dashboard</div>; // ❌ no auth check
}`,
      after: `// middleware.ts
import { NextResponse, type NextRequest } from "next/server";

export function middleware(req: NextRequest) {
  const session = req.cookies.get("session")?.value;
  if (!session || !isAdminSession(session)) {
    return NextResponse.redirect(new URL("/login", req.url));
  }
}

export const config = { matcher: ["/admin/:path*", "/api/admin/:path*"] };`,
    },
    references: ['https://nextjs.org/docs/app/building-your-application/routing/middleware'],
  },

  'paths:phpinfo': {
    summary: 'Delete phpinfo.php from production. It exposes environment, paths, and module versions.',
    steps: [
      'Remove the file from the deployed artifact.',
      'If you need to inspect PHP config, do it locally or behind authentication.',
    ],
    references: [],
  },

  'paths:security-txt': {
    summary: 'Nothing to fix — security.txt is a recommended best practice. Optionally extend it.',
    steps: [
      'Keep the file at /.well-known/security.txt.',
      'Include Contact, Expires, Preferred-Languages, and Policy fields.',
      'Rotate the Expires date so the file stays valid.',
    ],
    references: ['https://securitytxt.org/'],
  },

  'paths:robots': {
    summary: 'Audit robots.txt: avoid using Disallow as a security boundary.',
    steps: [
      'Open /robots.txt and review every Disallow entry.',
      'For anything truly sensitive, do not rely on robots.txt — add auth.',
      'robots.txt should hint at SEO, not hide secrets; attackers explicitly read it for paths to probe.',
    ],
    references: ['https://developers.google.com/search/docs/crawling-indexing/robots/intro'],
  },

  'paths:sitemap': {
    summary: 'Nothing to fix — sitemap.xml is intended to be public. Just review for accidentally listed private URLs.',
    steps: [
      'Open /sitemap.xml and confirm only public URLs are listed.',
    ],
    references: [],
  },

  'paths:backup': {
    summary: 'Delete the backup file from your public directory and move backups to private storage.',
    steps: [
      'Remove the file from the live site immediately.',
      'Assume the contents are compromised: rotate any credentials and check for sensitive data inside the archive.',
      'Store backups in a private bucket (S3 with private ACL, GCS, etc.) with no public read.',
      'Add a deploy-time check that fails if archive extensions are present in the public folder.',
    ],
    references: [],
  },

  'paths:generic': {
    summary: 'Remove the exposed path from production and add a server rule to block similar requests.',
    steps: [
      'Identify why the file is being served and remove it from the deploy artifact.',
      'Configure your reverse proxy or framework to return 404 for files of this type.',
    ],
    references: [],
  },

  'ai:client-side-calls': {
    summary: 'Proxy AI provider calls through your backend so the key stays on the server and you can rate-limit abuse.',
    steps: [
      'Move the provider client to a backend route (Next.js API route, serverless function, etc.).',
      'Store the API key in a server-only env var.',
      'Have the frontend call your own route with the prompt; your backend forwards to the provider.',
      'Add per-IP and per-user rate limiting on the proxy.',
      'Log usage so you can detect runaway costs or abuse.',
      'Consider returning streamed responses via Server-Sent Events so the UX is identical to direct calls.',
    ],
    codeExample: {
      language: 'typescript',
      before: `// frontend.tsx — DANGEROUS
await fetch("https://api.openai.com/v1/chat/completions", {
  headers: { Authorization: \`Bearer \${OPENAI_KEY}\` },
});`,
      after: `// frontend.tsx — safe
await fetch("/api/ai", { method: "POST", body: JSON.stringify({ prompt }) });

// app/api/ai/route.ts — backend
import OpenAI from "openai";
const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export async function POST(req: Request) {
  // rate-limit + auth check here
  const { prompt } = await req.json();
  const out = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }],
  });
  return Response.json(out);
}`,
    },
    references: ['https://owasp.org/www-project-top-10-for-large-language-model-applications/'],
  },

  'ai:system-prompt-leak': {
    summary: 'Move system prompts to the backend so users cannot read or replace them.',
    steps: [
      'Cut the system prompt out of the client bundle.',
      'On the backend, assemble the request with the system prompt before calling the AI provider.',
      'Reject client-supplied system prompts on the backend (only accept user-role content).',
      'If parts of the prompt must be configurable per request, accept structured parameters and template them server-side.',
    ],
    references: ['https://owasp.org/www-project-top-10-for-large-language-model-applications/'],
  },

  'cors:wildcard-credentials': {
    summary: 'Replace wildcard CORS + credentials with an explicit allowlist of trusted origins.',
    steps: [
      'List the exact origins that need cross-origin access (e.g. https://app.yourdomain.com).',
      'On the backend, validate the Origin header against the allowlist before echoing it as Access-Control-Allow-Origin.',
      'Only send Access-Control-Allow-Credentials: true to allowlisted origins.',
      'For public APIs that do not need cookies, keep wildcard but DROP Access-Control-Allow-Credentials.',
    ],
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS'],
  },

  'cors:wildcard': {
    summary: 'Restrict CORS to known origins; wildcard is only acceptable for fully public anonymous APIs.',
    steps: [
      'Determine whether the endpoint truly needs to be readable by any origin.',
      'If not, replace `*` with an explicit allowlist.',
      'Validate the Origin header on the backend and reflect only known-good origins.',
    ],
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS'],
  },

  'cors:reflection': {
    summary: 'Stop reflecting arbitrary Origin headers. Use a strict allowlist.',
    steps: [
      'On the backend, maintain a hardcoded list of trusted origins.',
      'When a request arrives, check req.headers.origin against the list; if it matches, set Access-Control-Allow-Origin to that exact value; otherwise omit the header.',
      'Never set `Access-Control-Allow-Origin: <reflected Origin>` unconditionally.',
    ],
    codeExample: {
      language: 'typescript',
      before: `// ❌ reflecting any origin
res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
res.setHeader("Access-Control-Allow-Credentials", "true");`,
      after: `const ALLOWED = new Set([
  "https://app.yourdomain.com",
  "https://admin.yourdomain.com",
]);

const origin = req.headers.origin ?? "";
if (ALLOWED.has(origin)) {
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Credentials", "true");
}`,
    },
    references: ['https://portswigger.net/web-security/cors'],
  },

  'cookies:secure': {
    summary: 'Set the Secure attribute on every cookie so it cannot be sent over plaintext HTTP.',
    steps: [
      'When setting cookies, add the Secure attribute.',
      'In Express: `res.cookie("name", value, { secure: true, httpOnly: true, sameSite: "lax" })`.',
      'In Next.js Route Handlers: use cookies().set with `{ secure: true }`.',
    ],
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#secure_and_httponly_cookies'],
  },

  'cookies:httponly': {
    summary: 'Set HttpOnly on session/auth cookies so they are inaccessible to JavaScript.',
    steps: [
      'Add the HttpOnly attribute when issuing the cookie.',
      'Move any JS that reads the cookie to instead use server-side reads.',
      'Combine with Secure and SameSite for defense in depth.',
    ],
    references: ['https://owasp.org/www-community/HttpOnly'],
  },

  'cookies:samesite': {
    summary: 'Set SameSite=Lax (or Strict) on all cookies to mitigate CSRF.',
    steps: [
      'Add SameSite=Lax to every cookie unless cross-site sending is intentionally required.',
      'For cookies that must be sent in cross-site contexts (e.g. embedded widgets), use SameSite=None; Secure.',
    ],
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite'],
  },

  'source-maps:strip': {
    summary: 'Stop publishing source maps to production, or restrict access to internal IPs.',
    steps: [
      'In your bundler, disable source map output for production builds.',
      'For Next.js, set `productionBrowserSourceMaps: false` in next.config.js (this is the default).',
      'For Vite, set `build.sourcemap: false`.',
      'Alternatively, upload source maps to Sentry / Datadog only, not your CDN.',
      'Verify by fetching the .map URLs your detector reported and confirming they 404.',
    ],
    codeExample: {
      language: 'typescript',
      before: `// next.config.js
module.exports = { productionBrowserSourceMaps: true };`,
      after: `// next.config.js
module.exports = { productionBrowserSourceMaps: false };`,
    },
    references: ['https://nextjs.org/docs/app/api-reference/next-config-js/productionBrowserSourceMaps'],
  },
};
