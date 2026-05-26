export interface FixDetails {
  summary: string;
  steps: string[];
  codeExample?: { language: string; before: string; after: string };
  references?: string[];
}

export type FixId = string;
