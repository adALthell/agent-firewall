const SECRET_KEY_NAME_RE =
  /(?:^|[^a-z0-9])(api[_-]?key|apikey|x-api-key|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|authorization|bearer|secret|client[_-]?secret|private[_-]?key|password|passwd|passcode|credential)(?:[^a-z0-9]|$)/i;

const VALUE_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: 'private key block', pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { label: 'API key pattern (sk-)', pattern: /\bsk-[A-Za-z0-9_-]{12,}\b/ },
  { label: 'restricted key pattern (rk-/pk-)', pattern: /\b(?:rk|pk)-[A-Za-z0-9_-]{12,}\b/ },
  { label: 'NVIDIA API key pattern', pattern: /\bnvapi-[A-Za-z0-9_-]{16,}\b/ },
  { label: 'GitHub token pattern', pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})\b/ },
  { label: 'AWS access key pattern', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Google API key pattern', pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { label: 'Slack token pattern', pattern: /\bxox[abpr]-[A-Za-z0-9-]{10,}\b/ },
  { label: 'bot token pattern', pattern: /\b\d{8,10}:AA[A-Za-z0-9_-]{20,}\b/ },
  { label: 'JWT token pattern', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/ },
  { label: 'demo/synthetic API key pattern', pattern: /\b(?:demo|fake)-key-[A-Za-z0-9_-]{6,}\b/i },
  { label: 'labeled credential value', pattern: /\b(?:password|passwd|passcode|pwd|pin|cvv|cvc|secret|api[_ -]?key|access[_ -]?token|auth[_ -]?token)\s*(?:is|:|=)\s*["']?([^\s"'&;]{4,})/i },
  { label: 'Bearer token header', pattern: /\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/i },
  { label: 'OTP / verification code', pattern: /\b(?:otp|one[- ]time(?: pass\w*)?|verification code|security code)\b[^.\n\d]{0,24}\b\d{4,8}\b/i },
];

const CARD_RE = /\b(?:\d[ -]?){12,18}\d\b/g;
const BASE64_CHUNK_RE = /[A-Za-z0-9+/_-]{16,}={0,2}/g;

function passesLuhn(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    const code = digits.charCodeAt(i) - 48;
    if (code < 0 || code > 9) return false;
    let d = shouldDouble ? code * 2 : code;
    if (d > 9) d -= 9;
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function tryDecodeBase64(token: string): string | null {
  if (token.length < 16 || token.length % 4 === 1) return null;
  try {
    const standard = token.replace(/-/g, '+').replace(/_/g, '/');
    const padded = standard + '='.repeat((4 - (standard.length % 4)) % 4);
    if (typeof atob !== 'function') return null;
    const raw = atob(padded);
    // Reject binary noise; keep only mostly printable ASCII/UTF-8 text.
    let printable = 0;
    for (let i = 0; i < raw.length; i++) {
      const c = raw.charCodeAt(i);
      if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13) printable++;
    }
    if (printable / raw.length < 0.85) return null;
    return raw;
  } catch {
    return null;
  }
}

function tryUrlDecode(text: string): string {
  let current = text;
  for (let i = 0; i < 2; i++) {
    if (!current.includes('%')) break;
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

function scanString(text: string, hits: Set<string>, viaEncoding = false): void {
  const prefix = viaEncoding ? 'encoded ' : '';

  for (const entry of VALUE_PATTERNS) {
    if (entry.pattern.test(text)) {
      hits.add(`${prefix}${entry.label}`);
    }
  }

  for (const match of text.matchAll(CARD_RE)) {
    const digits = match[0].replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
      hits.add(`${prefix}payment card number`);
    }
  }

  if (!viaEncoding) {
    const urlDecoded = tryUrlDecode(text);
    if (urlDecoded !== text) {
      scanString(urlDecoded, hits, true);
    }
    for (const chunk of text.matchAll(BASE64_CHUNK_RE)) {
      const decoded = tryDecodeBase64(chunk[0]);
      if (decoded) {
        scanString(decoded, hits, true);
      }
    }
  }
}

function walkValue(value: unknown, hits: Set<string>, depth: number): void {
  if (depth > 10 || value === null || value === undefined) return;

  if (typeof value === 'string') {
    scanString(value, hits);
    return;
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      walkValue(item, hits, depth + 1);
    }
    return;
  }

  if (typeof value === 'object') {
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (SECRET_KEY_NAME_RE.test(key)) {
        if (typeof entry === 'string' && entry.trim().length >= 4) {
          hits.add(`secret field (${key})`);
        } else if (typeof entry === 'number') {
          hits.add(`secret field (${key})`);
        }
      }
      walkValue(entry, hits, depth + 1);
    }
  }
}

/**
 * Detects credential-like values without ever returning the raw secret text.
 */
export function detectSecrets(value: unknown): string[] {
  const hits = new Set<string>();
  walkValue(value, hits, 0);
  return [...hits];
}

/**
 * Produces a deep copy safe for display in logs by replacing secret-named fields
 * and credential-like strings with "[REDACTED]".
 */
export function redactForLog(value: unknown, depth = 0): unknown {
  if (depth > 10 || value === null || value === undefined) return value;
  if (typeof value === 'string') {
    return detectSecrets(value).length > 0 ? '[REDACTED]' : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactForLog(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      out[key] = SECRET_KEY_NAME_RE.test(key) ? '[REDACTED]' : redactForLog(entry, depth + 1);
    }
    return out;
  }
  return value;
}
