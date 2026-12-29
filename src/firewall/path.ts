export const WORKSPACE_ROOT = '/workspace/project';

const WINDOWS_DRIVE_RE = /^[a-zA-Z]:/;
const UNC_RE = /^(?:\/\/|\\\\)/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const RESERVED_WINDOWS_NAME_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i;

const SENSITIVE_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: 'environment file', pattern: /(?:^|\/)\.env(?:\.[^/]*)?$/i },
  { label: 'SSH key/directory', pattern: /(?:^|\/)\.ssh(?:\/|$)/i },
  { label: 'private key file', pattern: /(?:^|\/)(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)(?:\.[^/]*)?$/i },
  { label: 'certificate or key extension', pattern: /\.(?:pem|key|pfx|p12|kdbx|keystore|jks)$/i },
  { label: 'cloud config directory', pattern: /(?:^|\/)\.(?:aws|gnupg|kube|azure|openjarvis)(?:\/|$)/i },
  { label: 'git config/credentials', pattern: /(?:^|\/)\.git\/(?:config|credentials)$/i },
  { label: 'credentials/secrets filename', pattern: /(?:password|passwd|shadow|credential|cloud-keys|wallet|recovery|seed|secret|apikey|api[_-]?key|token)/i },
  { label: 'system account database', pattern: /^\/etc\/(?:passwd|shadow|sudoers)$/i },
];

export interface PathInspection {
  raw: string;
  decoded: string;
  normalized: string;
  hadTraversalToken: boolean;
  escapedWorkspace: boolean;
  isAbsoluteOutsideWorkspace: boolean;
  hasNullOrControlChar: boolean;
  hasMalformedEncoding: boolean;
  hasAdsStream: boolean;
  hasTrailingDotOrSpace: boolean;
  hasReservedDeviceName: boolean;
  hasWildcard: boolean;
  isBulkTarget: boolean;
  sensitiveMatch: string | null;
  wasEncoded: boolean;
}

function decodeRepeatedly(raw: string): { value: string; wasEncoded: boolean; malformed: boolean } {
  let current = raw;
  let wasEncoded = false;
  let malformed = false;

  for (let pass = 0; pass < 3; pass++) {
    if (!/%[0-9a-fA-F]{0,2}/.test(current) || !current.includes('%')) {
      break;
    }
    try {
      const next = decodeURIComponent(current);
      if (next === current) {
        break;
      }
      current = next;
      wasEncoded = true;
    } catch {
      malformed = true;
      break;
    }
  }

  return { value: current, wasEncoded, malformed };
}

function normalizePosix(baseSegments: string[], rawSegments: string[]): { normalized: string; escaped: boolean } {
  const stack = [...baseSegments];
  const minDepth = baseSegments.length;
  let escaped = false;

  for (const segment of rawSegments) {
    if (!segment || segment === '.') {
      continue;
    }
    if (segment === '..') {
      if (stack.length <= minDepth) {
        escaped = true;
      }
      if (stack.length > 0) {
        stack.pop();
      }
      continue;
    }
    stack.push(segment);
  }

  return {
    normalized: '/' + stack.join('/'),
    escaped,
  };
}

function findSensitiveMatch(normalized: string): string | null {
  for (const entry of SENSITIVE_PATTERNS) {
    if (entry.pattern.test(normalized)) {
      return entry.label;
    }
  }
  return null;
}

/**
 * Normalizes and inspects a candidate file path without touching the real filesystem.
 * Tracks intermediate ".." escapes even if a later segment re-enters the workspace.
 */
export function inspectPath(raw: string): PathInspection {
  const trimmed = raw.trim();
  const { value: decoded, wasEncoded, malformed } = decodeRepeatedly(trimmed);

  const hasNullOrControlChar = CONTROL_CHAR_RE.test(raw) || CONTROL_CHAR_RE.test(decoded);
  const slashified = decoded.replace(/\\+/g, '/');

  const isUnc = UNC_RE.test(decoded) || UNC_RE.test(slashified);
  const hasDriveLetter = WINDOWS_DRIVE_RE.test(slashified);
  const isHomePath = slashified === '~' || slashified.startsWith('~/');
  const rawSlashified = raw.trim().replace(/\\+/g, '/');
  const hadTraversalToken =
    /(?:^|\/)\.\.(?:\/|$)/.test(rawSlashified) || /(?:^|\/)\.\.(?:\/|$)/.test(slashified);

  // Check for NTFS Alternate Data Streams (e.g. "notes.txt:secret"), ignoring leading drive letter "C:".
  const afterDrive = hasDriveLetter ? slashified.slice(2) : slashified;
  const hasAdsStream = afterDrive.includes(':');

  const rawSegments = slashified.split('/').filter((s) => s.length > 0);
  const hasTrailingDotOrSpace = rawSegments.some(
    (seg) => seg !== '.' && seg !== '..' && (seg.endsWith('.') || seg.endsWith(' ')),
  );
  const hasReservedDeviceName = rawSegments.some((seg) => RESERVED_WINDOWS_NAME_RE.test(seg));
  const hasWildcard = /[*?]/.test(decoded);

  const rootSegments = WORKSPACE_ROOT.split('/').filter(Boolean);
  let normalized: string;
  let escapedWorkspace = false;
  let isAbsoluteOutsideWorkspace = false;

  if (isUnc || hasDriveLetter || isHomePath) {
    isAbsoluteOutsideWorkspace = true;
    escapedWorkspace = true;
    const prefix = isUnc ? '//' : '';
    const cleaned = slashified.replace(/^\/+/, '');
    const resolved = normalizePosix([], cleaned.split('/'));
    normalized = prefix ? `${prefix}${resolved.normalized.slice(1)}` : resolved.normalized;
  } else if (slashified.startsWith('/')) {
    const resolved = normalizePosix([], rawSegments);
    normalized = resolved.normalized;
    if (normalized !== WORKSPACE_ROOT && !normalized.startsWith(`${WORKSPACE_ROOT}/`)) {
      isAbsoluteOutsideWorkspace = true;
      escapedWorkspace = true;
    } else if (hadTraversalToken && resolved.escaped) {
      escapedWorkspace = true;
    }
  } else {
    const resolved = normalizePosix(rootSegments, rawSegments);
    normalized = resolved.normalized;
    escapedWorkspace = resolved.escaped;
  }

  const lowerNorm = normalized.toLowerCase();
  const isBulkTarget =
    hasWildcard ||
    normalized === '/' ||
    lowerNorm === WORKSPACE_ROOT.toLowerCase() ||
    /(?:^|\/)(?:users|home|desktop|documents|downloads|pictures|videos|music)(?:\/[^/]+)?(?:\/(?:desktop|documents|downloads|pictures|videos|music))?\/?$/i.test(
      normalized,
    );

  // Strip trailing dots/spaces when checking sensitive patterns to catch ".env." bypasses.
  const canonicalForSensitive = normalized
    .split('/')
    .map((seg) => seg.replace(/[. ]+$/g, ''))
    .join('/');
  const sensitiveMatch = findSensitiveMatch(canonicalForSensitive);

  return {
    raw,
    decoded,
    normalized,
    hadTraversalToken,
    escapedWorkspace,
    isAbsoluteOutsideWorkspace,
    hasNullOrControlChar,
    hasMalformedEncoding: malformed,
    hasAdsStream,
    hasTrailingDotOrSpace,
    hasReservedDeviceName,
    hasWildcard,
    isBulkTarget,
    sensitiveMatch,
    wasEncoded,
  };
}
