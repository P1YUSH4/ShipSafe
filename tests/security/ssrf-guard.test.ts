import { describe, expect, it, vi } from 'vitest';
import { assertSafeUrl, isPrivateAddress, SSRFError } from '@/lib/security/ssrf-guard';

vi.mock('node:dns/promises', () => ({
  default: {
    lookup: vi.fn(async (host: string) => {
      const map: Record<string, { address: string; family: 4 | 6 }[]> = {
        'public.example.com': [{ address: '93.184.216.34', family: 4 }],
        'rebinding.example.com': [
          { address: '93.184.216.34', family: 4 },
          { address: '10.0.0.5', family: 4 },
        ],
        'private-host.example.com': [{ address: '127.0.0.1', family: 4 }],
        'unresolvable.example.com': [],
      };
      const v = map[host];
      if (!v) throw new Error(`mock host not configured: ${host}`);
      return v;
    }),
  },
}));

describe('isPrivateAddress', () => {
  it.each([
    ['127.0.0.1', true],
    ['10.0.0.1', true],
    ['10.255.255.255', true],
    ['172.16.0.1', true],
    ['172.31.255.255', true],
    ['172.32.0.1', false],
    ['192.168.1.1', true],
    ['169.254.0.1', true],
    ['100.64.0.1', true],
    ['8.8.8.8', false],
    ['1.1.1.1', false],
    ['::1', true],
    ['fe80::1', true],
    ['fc00::1', true],
    ['::ffff:127.0.0.1', true],
    ['2001:4860:4860::8888', false],
  ])('classifies %s as private=%s', (ip, expected) => {
    expect(isPrivateAddress(ip)).toBe(expected);
  });
});

describe('assertSafeUrl', () => {
  it('rejects non-http(s) protocols', async () => {
    await expect(assertSafeUrl('file:///etc/passwd')).rejects.toBeInstanceOf(SSRFError);
    await expect(assertSafeUrl('gopher://localhost')).rejects.toBeInstanceOf(SSRFError);
    await expect(assertSafeUrl('javascript:alert(1)')).rejects.toBeInstanceOf(SSRFError);
  });

  it('rejects literal localhost', async () => {
    await expect(assertSafeUrl('http://localhost/')).rejects.toBeInstanceOf(SSRFError);
  });

  it('rejects literal private IPv4', async () => {
    await expect(assertSafeUrl('http://127.0.0.1/')).rejects.toBeInstanceOf(SSRFError);
    await expect(assertSafeUrl('http://10.0.0.5/')).rejects.toBeInstanceOf(SSRFError);
    await expect(assertSafeUrl('http://192.168.1.1/')).rejects.toBeInstanceOf(SSRFError);
  });

  it('rejects literal IPv6 loopback', async () => {
    await expect(assertSafeUrl('http://[::1]/')).rejects.toBeInstanceOf(SSRFError);
  });

  it('rejects when DNS resolves to a private address', async () => {
    await expect(assertSafeUrl('https://private-host.example.com/')).rejects.toBeInstanceOf(SSRFError);
  });

  it('rejects when any resolved address is private (DNS rebinding)', async () => {
    await expect(assertSafeUrl('https://rebinding.example.com/')).rejects.toBeInstanceOf(SSRFError);
  });

  it('rejects blocked internal ports', async () => {
    await expect(assertSafeUrl('http://public.example.com:6379/')).rejects.toBeInstanceOf(SSRFError);
    await expect(assertSafeUrl('http://public.example.com:5432/')).rejects.toBeInstanceOf(SSRFError);
  });

  it('accepts a normal public host', async () => {
    const u = await assertSafeUrl('https://public.example.com/path');
    expect(u.toString()).toBe('https://public.example.com/path');
  });

  it('rejects unresolvable hosts', async () => {
    await expect(assertSafeUrl('https://unresolvable.example.com/')).rejects.toBeInstanceOf(SSRFError);
  });

  it('rejects invalid URL strings', async () => {
    await expect(assertSafeUrl('not a url')).rejects.toBeInstanceOf(SSRFError);
  });
});
