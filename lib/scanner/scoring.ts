import type { Finding, Severity } from './types';

export const SEVERITY_WEIGHTS: Record<Severity, number> = {
  critical: 30,
  high: 15,
  medium: 7,
  low: 3,
  info: 0,
};

export function calculateScore(findings: readonly Finding[]): number {
  const penalty = findings.reduce((acc, f) => acc + SEVERITY_WEIGHTS[f.severity], 0);
  return Math.max(0, 100 - penalty);
}

export function gradeFromScore(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 50) return 'C';
  if (score >= 25) return 'D';
  return 'F';
}

export function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const stats: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) stats[f.severity]++;
  return stats;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
}
