import { z } from 'zod';

export const ScanRequestSchema = z.object({
  url: z
    .string()
    .min(1)
    .max(2048)
    .refine(
      (v) => {
        try {
          const u = new URL(v);
          return u.protocol === 'http:' || u.protocol === 'https:';
        } catch {
          return false;
        }
      },
      { message: 'Must be a valid http(s) URL' },
    ),
});

export type ScanRequest = z.infer<typeof ScanRequestSchema>;

export function normalizeUrl(input: string): string {
  const u = new URL(input);
  u.hash = '';
  return u.toString();
}
