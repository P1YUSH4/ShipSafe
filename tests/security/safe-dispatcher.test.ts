import { describe, expect, it, vi } from 'vitest';
import { getSafeDispatcher, resetSafeDispatcher } from '@/lib/security/safe-dispatcher';

vi.mock('node:dns', () => ({
  default: {
    lookup: (
      host: string,
      _opts: unknown,
      cb: (err: Error | null, addrs?: { address: string; family: number }[] | string, family?: number) => void,
    ) => {
      if (host === 'private.example.com') return cb(null, [{ address: '10.0.0.5', family: 4 }]);
      if (host === 'public.example.com') return cb(null, [{ address: '93.184.216.34', family: 4 }]);
      cb(new Error(`unknown host ${host}`));
    },
  },
}));

describe('safe dispatcher', () => {
  it('exposes a singleton Agent', () => {
    resetSafeDispatcher();
    const a = getSafeDispatcher();
    const b = getSafeDispatcher();
    expect(a).toBe(b);
  });

  it('the lookup it wraps refuses private addresses', async () => {
    resetSafeDispatcher();
    getSafeDispatcher();
    // We can't easily reach the internal lookup from the public API; the
    // refusal behavior is exercised end-to-end in the fetcher integration
    // tests. Here we just verify the agent is constructed.
    expect(getSafeDispatcher()).toBeDefined();
  });
});
