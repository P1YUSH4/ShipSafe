import type { Detector, RawFinding } from './base';
import type { ScanContext } from '../types';
import { FIXES } from '../../fixes/database';

const AI_ENDPOINTS = [
  { host: 'api.openai.com', name: 'OpenAI' },
  { host: 'api.anthropic.com', name: 'Anthropic' },
  { host: 'api.cohere.ai', name: 'Cohere' },
  { host: 'api.mistral.ai', name: 'Mistral' },
  { host: 'generativelanguage.googleapis.com', name: 'Google AI' },
  { host: 'api.replicate.com', name: 'Replicate' },
];

const PROMPT_TRIGGERS = ['You are', 'You must', 'Your role is', 'Never reveal', 'You will', 'You should always'];
const PROMPT_RE = new RegExp(
  `("|\`|')((?:${PROMPT_TRIGGERS.join('|')})[^"\`']{100,2000})\\1`,
  'g',
);

function combinedClientSource(context: ScanContext): { content: string; location: string }[] {
  return [
    ...context.inlineScripts.map((c, i) => ({ content: c, location: `${context.url}#inline-${i + 1}` })),
    ...context.scripts.map((s) => ({ content: s.content, location: s.url })),
  ];
}

const aiUsageDetector: Detector = {
  id: 'ai-usage',
  name: 'AI usage in client',
  description: 'Detects direct AI API calls and leaked system prompts in client-side JavaScript.',

  async run(context: ScanContext): Promise<RawFinding[]> {
    const findings: RawFinding[] = [];
    const sources = combinedClientSource(context);

    const endpointHits = new Map<string, string[]>();
    for (const { content, location } of sources) {
      for (const ep of AI_ENDPOINTS) {
        if (content.includes(ep.host)) {
          const arr = endpointHits.get(ep.name) ?? [];
          if (!arr.includes(location)) arr.push(location);
          endpointHits.set(ep.name, arr);
        }
      }
    }

    for (const [name, locations] of endpointHits.entries()) {
      findings.push({
        detectorId: 'ai-usage',
        severity: 'info',
        category: 'Client-Side AI Integration',
        title: `Direct ${name} API calls from the browser`,
        description:
          'AI provider endpoints are referenced in client-side code. This means an API key is either exposed in the bundle, or the endpoint is being called with no rate limiting, enabling abuse. Move AI calls behind a backend proxy with auth and rate limiting.',
        location: locations[0] ?? context.url.toString(),
        fix: FIXES['ai:client-side-calls']!,
      });
    }

    for (const { content, location } of sources) {
      PROMPT_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      const seen = new Set<string>();
      while ((m = PROMPT_RE.exec(content)) !== null) {
        const prompt = m[2];
        if (!prompt || seen.has(prompt)) continue;
        seen.add(prompt);
        findings.push({
          detectorId: 'ai-usage',
          severity: 'low',
          category: 'Embedded System Prompt',
          title: 'Possible system prompt embedded in client code',
          description:
            'A long string containing system-prompt-like instructions was found in client code. Users can extract this and reverse-engineer your product behavior, bypass guardrails, or replicate your app. Move prompt assembly to the backend.',
          evidence: `${prompt.slice(0, 120)}…`,
          location,
          fix: FIXES['ai:system-prompt-leak']!,
        });
      }
    }

    return findings;
  },
};

export default aiUsageDetector;
