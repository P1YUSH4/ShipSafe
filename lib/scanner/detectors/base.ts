import type { DetectorId, Finding, ScanContext } from '../types';

export type RawFinding = Omit<Finding, 'id'>;

export interface Detector {
  id: DetectorId;
  name: string;
  description: string;
  run(context: ScanContext): Promise<RawFinding[]>;
}
