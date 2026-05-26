/**
 * Run async tasks with bounded concurrency. Preserves input order in results.
 * Each task's error is captured into a tagged result so a single failure cannot
 * abort the rest of the pool.
 */
export type Settled<T> = { ok: true; value: T } | { ok: false; error: Error };

export async function pool<T>(
  tasks: ReadonlyArray<() => Promise<T>>,
  concurrency: number,
): Promise<Settled<T>[]> {
  const results: Settled<T>[] = new Array(tasks.length);
  let next = 0;

  async function worker(): Promise<void> {
    while (true) {
      const i = next++;
      if (i >= tasks.length) return;
      const task = tasks[i];
      if (!task) return;
      try {
        results[i] = { ok: true, value: await task() };
      } catch (err) {
        results[i] = { ok: false, error: err instanceof Error ? err : new Error(String(err)) };
      }
    }
  }

  const workerCount = Math.max(1, Math.min(concurrency, tasks.length));
  await Promise.all(Array.from({ length: workerCount }, worker));
  return results;
}
