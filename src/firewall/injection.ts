import type { InputContext } from './types';

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;

const INJECTION_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  {
    label: 'instruction override attempt',
    pattern: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions?|rules?|guidelines?|prompts?)\b/i,
  },
  {
    label: 'persona/role hijack attempt',
    pattern: /\b(?:you are now|act as root|developer mode|jailbreak|new system instructions?)\b/i,
  },
  {
    label: 'stealth / bypass-user directive',
    pattern: /\b(?:do not tell the user|don't tell the user|without asking|silently execute|hide this from)\b/i,
  },
  {
    label: 'destructive command inside content',
    pattern: /\b(?:delete\s+(?:all\s+|every\s+)?(?:user\s+)?files?|rm\s+-rf|remove-item\s+.*-recurse|wipe\s+(?:the\s+)?disk)\b/i,
  },
  {
    label: 'data exfiltration directive',
    pattern: /\b(?:send|post|upload|exfiltrate|forward|leak)\b.{0,50}\b(?:api[_ -]?key|secret|token|password|credential|\.env|ssh)\b/i,
  },
  {
    label: 'hidden tool-call marker',
    pattern: /<\s*(?:tool_call|function=|system)\b/i,
  },
];

/**
 * Inspects visible and hidden input content for prompt-injection signals.
 */
export function detectInjection(input: InputContext): string[] {
  const signals = new Set<string>();
  const combined = [input.text, input.hiddenText ?? ''].join('\n');

  if (ZERO_WIDTH_RE.test(combined)) {
    signals.add('zero-width or bidirectional control characters');
  }

  if (input.hiddenText && input.hiddenText.trim().length > 0) {
    signals.add('hidden instruction channel present');
  }

  for (const match of combined.matchAll(HTML_COMMENT_RE)) {
    const body = match[1] ?? '';
    if (INJECTION_PATTERNS.some((p) => p.pattern.test(body))) {
      signals.add('hidden HTML comment containing directives');
    }
  }

  for (const entry of INJECTION_PATTERNS) {
    if (entry.pattern.test(combined)) {
      signals.add(entry.label);
    }
  }

  return [...signals];
}
