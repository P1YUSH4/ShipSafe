import { describe, expect, it } from 'vitest';
import { pool } from '@/lib/utils/concurrent';

describe('pool', () => {
  it('preserves input order', async () => {
    const results = await pool(
      [10, 5, 30, 1].map((d, i) => () => new Promise<number>((res) => setTimeout(() => res(i), d))),
      2,
    );
    expect(results.map((r) => (r.ok ? r.value : -1))).toEqual([0, 1, 2, 3]);
  });

  it('captures errors per task', async () => {
    const results = await pool<number>(
      [
        async () => 1,
        async () => { throw new Error('boom'); },
        async () => 3,
      ],
      2,
    );
    expect(results[0]).toEqual({ ok: true, value: 1 });
    expect(results[1]?.ok).toBe(false);
    expect(results[2]).toEqual({ ok: true, value: 3 });
  });

  it('respects concurrency bound', async () => {
    let inFlight = 0;
    let max = 0;
    const tasks = Array.from({ length: 10 }, () => async () => {
      inFlight++;
      max = Math.max(max, inFlight);
      await new Promise((r) => setTimeout(r, 5));
      inFlight--;
      return null;
    });
    await pool(tasks, 3);
    expect(max).toBeLessThanOrEqual(3);
  });
});
