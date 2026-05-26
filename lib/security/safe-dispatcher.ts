/**
 * Undici Agent whose DNS lookup gate-checks every resolved address
 * against the SSRF allowlist. Closes the DNS rebinding TOCTOU window:
 * if DNS returns a private IP at *connect* time, we refuse to connect.
 *
 * Native global fetch in Node 20+ uses undici under the hood, and supports
 * `dispatcher: <Agent>` per-request. We pass this agent from safeFetch.
 */

import { Agent } from 'undici';
import dns from 'node:dns';
import { isPrivateAddress } from './ssrf-guard';

type LookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | { address: string; family: number }[],
  family?: number,
) => void;

function safeLookup(
  hostname: string,
  options: dns.LookupOptions | number | LookupCallback,
  callback?: LookupCallback,
): void {
  const cb = (typeof options === 'function' ? options : callback) as LookupCallback;
  const opts: dns.LookupOptions =
    typeof options === 'object' && options !== null && typeof options !== 'function'
      ? options
      : {};

  dns.lookup(hostname, { ...opts, all: true }, (err, addresses) => {
    if (err) return cb(err, '', 0);
    const list = Array.isArray(addresses) ? addresses : [{ address: addresses as unknown as string, family: 4 }];
    for (const a of list) {
      if (isPrivateAddress(a.address)) {
        const e = new Error(`Refusing to connect to private address ${a.address}`) as NodeJS.ErrnoException;
        e.code = 'ESSRF_BLOCKED';
        return cb(e, '', 0);
      }
    }
    if (opts.all) return cb(null, list);
    const first = list[0];
    if (!first) {
      const e = new Error('No DNS records') as NodeJS.ErrnoException;
      e.code = 'ENODATA';
      return cb(e, '', 0);
    }
    return cb(null, first.address, first.family);
  });
}

let cached: Agent | null = null;

/**
 * Return a shared undici Agent that refuses to connect to private addresses.
 */
export function getSafeDispatcher(): Agent {
  if (cached) return cached;
  cached = new Agent({
    connect: {
      // undici's `connect` accepts a Node-style lookup function.
      lookup: safeLookup,
    },
  });
  return cached;
}

/** For tests. */
export function resetSafeDispatcher(): void {
  cached = null;
}
