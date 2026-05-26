/**
 * Mask a secret-looking string for safe display in scan results.
 * Returns `prefix...suffix4` form, keeping enough of each end to identify but not reuse.
 */
export function maskSecret(value: string, opts: { keepStart?: number; keepEnd?: number } = {}): string {
  const keepStart = opts.keepStart ?? Math.min(6, Math.floor(value.length / 4));
  const keepEnd = opts.keepEnd ?? 4;
  if (value.length <= keepStart + keepEnd + 3) return '***';
  return `${value.slice(0, keepStart)}…${value.slice(-keepEnd)}`;
}

/**
 * Shannon entropy of a string in bits/char. Used to filter low-entropy placeholders.
 */
export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PLACEHOLDER_PATTERNS = [
  /your[_-]?(?:api[_-]?)?key/i,
  /example/i,
  /placeholder/i,
  /xxxx+/i,
  /<your/i,
  /YOUR_/,
  /changeme/i,
  /insert_/i,
  /sk-proj-xxxx/i,
  /\bdummy\b/i,
  /\btest[_-]?key\b/i,
];

export function isPlaceholder(value: string): boolean {
  return PLACEHOLDER_PATTERNS.some((re) => re.test(value));
}

/**
 * True if the string looks too "templatey" or low-entropy to be a real secret.
 */
export function looksLikeRealSecret(value: string, minEntropy = 3.5): boolean {
  if (isPlaceholder(value)) return false;
  if (shannonEntropy(value) < minEntropy) return false;
  return true;
}
