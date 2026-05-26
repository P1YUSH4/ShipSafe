import dns from 'node:dns/promises';
import net from 'node:net';

export class SSRFError extends Error {
  constructor(
    message: string,
    public readonly reason: string,
  ) {
    super(message);
    this.name = 'SSRFError';
  }
}

const BLOCKED_HOSTNAMES = new Set(['localhost', 'ip6-localhost', 'ip6-loopback', 'broadcasthost']);

const INTERNAL_PORTS = new Set([22, 23, 25, 111, 135, 139, 445, 3306, 5432, 6379, 9200, 9300, 27017]);

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    const v = Number(p);
    if (!Number.isInteger(v) || v < 0 || v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

function isPrivateIPv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  if (n === null) return false;
  const cidrs: Array<[string, number]> = [
    ['10.0.0.0', 8],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.168.0.0', 16],
    ['0.0.0.0', 8],
    ['100.64.0.0', 10],
    ['192.0.0.0', 24],
    ['198.18.0.0', 15],
  ];
  for (const [base, mask] of cidrs) {
    const baseInt = ipv4ToInt(base);
    if (baseInt === null) continue;
    const shift = 32 - mask;
    if (shift === 32) return true;
    if (n >>> shift === baseInt >>> shift) return true;
  }
  return false;
}

function isPrivateIPv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::') return true;
  if (lower.startsWith('fe80:') || lower.startsWith('fe80::')) return true;
  // unique local fc00::/7
  if (/^f[cd][0-9a-f]{2}:/.test(lower)) return true;
  // IPv4-mapped
  const m = lower.match(/^::ffff:([\d.]+)$/);
  if (m && m[1]) return isPrivateIPv4(m[1]);
  return false;
}

export function isPrivateAddress(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) return isPrivateIPv4(ip);
  if (family === 6) return isPrivateIPv6(ip);
  return false;
}

/**
 * Validate a URL is safe to fetch from a public-internet scanner.
 * Throws SSRFError on any rejection.
 */
export async function assertSafeUrl(input: string | URL): Promise<URL> {
  let url: URL;
  try {
    url = typeof input === 'string' ? new URL(input) : input;
  } catch {
    throw new SSRFError('Invalid URL', 'invalid_url');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SSRFError(`Protocol not allowed: ${url.protocol}`, 'protocol_not_allowed');
  }

  const host = url.hostname.toLowerCase();
  if (!host) throw new SSRFError('Empty hostname', 'empty_hostname');
  if (BLOCKED_HOSTNAMES.has(host)) throw new SSRFError('Blocked hostname', 'blocked_hostname');

  // If hostname is a literal IP, check directly.
  const family = net.isIP(host);
  if (family !== 0) {
    if (isPrivateAddress(host)) throw new SSRFError('Private IP address', 'private_ip');
  } else {
    // DNS resolve all addresses; defends against DNS rebinding.
    let addrs: { address: string; family: number }[];
    try {
      addrs = await dns.lookup(host, { all: true });
    } catch {
      throw new SSRFError('DNS resolution failed', 'dns_failure');
    }
    if (addrs.length === 0) throw new SSRFError('No DNS records', 'no_dns');
    for (const a of addrs) {
      if (isPrivateAddress(a.address)) {
        throw new SSRFError(`Resolves to private IP ${a.address}`, 'private_ip');
      }
    }
  }

  if (url.port) {
    const port = Number(url.port);
    if (INTERNAL_PORTS.has(port)) {
      throw new SSRFError(`Blocked port: ${port}`, 'blocked_port');
    }
  }

  return url;
}
