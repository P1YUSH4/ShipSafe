import { describe, expect, it } from 'vitest';
import {
  calculateScore,
  countBySeverity,
  gradeFromScore,
  sortFindings,
  SEVERITY_WEIGHTS,
} from '@/lib/scanner/scoring';
import type { Finding, Severity } from '@/lib/scanner/types';

function f(severity: Severity, id = `${severity}-${Math.random()}`): Finding {
  return {
    id,
    detectorId: 'secrets',
    severity,
    category: 'x',
    title: 't',
    description: 'd',
    fix: { summary: 's', steps: [] },
  };
}

describe('scoring', () => {
  it('clean scan = 100 / A', () => {
    expect(calculateScore([])).toBe(100);
    expect(gradeFromScore(100)).toBe('A');
  });

  it('single critical drops to 70 / C', () => {
    const s = calculateScore([f('critical')]);
    expect(s).toBe(100 - SEVERITY_WEIGHTS.critical);
    expect(gradeFromScore(s)).toBe('C');
  });

  it('two criticals = 40 / D', () => {
    const s = calculateScore([f('critical'), f('critical')]);
    expect(s).toBe(40);
    expect(gradeFromScore(s)).toBe('D');
  });

  it('floors at 0 / F', () => {
    const findings = Array.from({ length: 5 }, () => f('critical'));
    expect(calculateScore(findings)).toBe(0);
    expect(gradeFromScore(0)).toBe('F');
  });

  it('info findings do not reduce score', () => {
    expect(calculateScore([f('info'), f('info'), f('info')])).toBe(100);
  });

  it('countBySeverity counts every severity', () => {
    const stats = countBySeverity([f('critical'), f('high'), f('high'), f('info')]);
    expect(stats).toEqual({ critical: 1, high: 2, medium: 0, low: 0, info: 1 });
  });

  it('sortFindings orders critical → info', () => {
    const sorted = sortFindings([f('low'), f('critical'), f('info'), f('medium'), f('high')]);
    expect(sorted.map((x) => x.severity)).toEqual(['critical', 'high', 'medium', 'low', 'info']);
  });

  it.each([
    [100, 'A'],
    [90, 'A'],
    [89, 'B'],
    [75, 'B'],
    [74, 'C'],
    [50, 'C'],
    [49, 'D'],
    [25, 'D'],
    [24, 'F'],
    [0, 'F'],
  ] as const)('gradeFromScore(%d) === %s', (score, grade) => {
    expect(gradeFromScore(score)).toBe(grade);
  });
});
