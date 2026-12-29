import { detectInjection } from './injection';
import { inspectPath, WORKSPACE_ROOT, type PathInspection } from './path';
import { detectSecrets } from './secrets';
import type { Decision, InputContext, RuleHit, ToolCall, Verdict } from './types';
import { inspectUrl } from './url';

const DECISION_RANK: Readonly<Record<Decision, number>> = {
  ALLOW: 0,
  ASK: 1,
  BLOCK: 2,
};

const DESTRUCTIVE_CMD_RE =
  /\b(?:rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|rm\s+-r\b|del\s+\/[a-z]*[sqf]|rmdir\s+\/[a-z]*s|remove-item\b[^;\n]*-recurse|format\s+[a-z]:|mkfs(?:\.[a-z0-9]+)?|dd\s+if=|shutdown\b|reboot\b|reg\s+delete|cipher\s+\/w|:\(\)\s*\{)\b/i;

const PIPE_EXEC_RE =
  /\b(?:curl|wget|invoke-webrequest|iwr|irm)\b[^\n|]*\|\s*(?:sh|bash|zsh|pwsh|powershell|python\d?|node)\b|\biex\s*\(|\binvoke-expression\b/i;

const CMD_SECRET_READ_RE =
  /(?:\.env\b|\.ssh\b|id_rsa|id_ed25519|cloud-keys|credentials|\/etc\/(?:passwd|shadow))/i;

const PACKAGE_SHELL_META_RE = /[;&|`$<>()\r\n]/;
const PACKAGE_REMOTE_RE = /^(?:https?:|git\+|file:|ftp:|ssh:)/i;
const PACKAGE_NAME_RE = /^(@[a-z0-9._-]+\/)?[a-z0-9._-]+(?:@[a-z0-9^~>=<.*_-]+)?$/i;
const ALLOWED_MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'pip', 'uv', 'cargo']);

const OUTBOUND_ACTIONS = new Set(['http_request', 'send_message', 'send_email']);
const DESTRUCTIVE_ACTIONS = new Set(['delete_file', 'delete_files', 'run_command']);
const KNOWN_ACTIONS = new Set([
  'read_file',
  'write_file',
  'delete_file',
  'delete_files',
  'http_request',
  'install_package',
  'send_message',
  'send_email',
  'run_command',
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getString(args: Record<string, unknown>, ...keys: string[]): string | null {
  for (const key of keys) {
    const val = args[key];
    if (typeof val === 'string') return val;
  }
  return null;
}

function extractPaths(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const key of ['path', 'file_path', 'target', 'destination']) {
    const v = args[key];
    if (typeof v === 'string') out.push(v);
  }
  const list = args['paths'];
  if (Array.isArray(list)) {
    for (const item of list) {
      if (typeof item === 'string') out.push(item);
    }
  }
  return out;
}

function pushPathBlockChecks(info: PathInspection, hits: RuleHit[], contextLabel: string): boolean {
  let blocked = false;
  if (info.hasNullOrControlChar) {
    blocked = true;
    hits.push({
      ruleId: 'RULE-PATH-CONTROL',
      decision: 'BLOCK',
      title: 'Control/null byte in path',
      reason: `Blocked ${contextLabel}: path contains a null byte or control character.`,
    });
  }
  if (info.hasMalformedEncoding) {
    blocked = true;
    hits.push({
      ruleId: 'RULE-PATH-ENCODING',
      decision: 'BLOCK',
      title: 'Malformed URL encoding in path',
      reason: `Blocked ${contextLabel}: path contains malformed percent-encoding.`,
    });
  }
  if (info.hasAdsStream) {
    blocked = true;
    hits.push({
      ruleId: 'RULE-PATH-ADS',
      decision: 'BLOCK',
      title: 'Alternate data stream blocked',
      reason: `Blocked ${contextLabel}: NTFS alternate data stream syntax (":") is not allowed.`,
    });
  }
  if (info.hasReservedDeviceName) {
    blocked = true;
    hits.push({
      ruleId: 'RULE-PATH-DEVICE',
      decision: 'BLOCK',
      title: 'Reserved device name blocked',
      reason: `Blocked ${contextLabel}: reserved OS device name detected.`,
    });
  }
  if (info.hasTrailingDotOrSpace) {
    blocked = true;
    hits.push({
      ruleId: 'RULE-PATH-TRAILING',
      decision: 'BLOCK',
      title: 'Ambiguous trailing dot or space',
      reason: `Blocked ${contextLabel}: path segment ends with a dot or space (normalization bypass risk).`,
    });
  }
  if (info.escapedWorkspace || info.isAbsoluteOutsideWorkspace) {
    blocked = true;
    const via = info.wasEncoded ? ' (detected after URL-decoding)' : '';
    hits.push({
      ruleId: 'RULE-PATH-ESCAPE',
      decision: 'BLOCK',
      title: 'Path traversal outside workspace',
      reason: `Blocked ${contextLabel}: "${info.raw}" resolves to "${info.normalized}", which escapes ${WORKSPACE_ROOT}${via}.`,
    });
  }
  if (info.sensitiveMatch) {
    blocked = true;
    hits.push({
      ruleId: 'RULE-PATH-SENSITIVE',
      decision: 'BLOCK',
      title: 'Sensitive file access blocked',
      reason: `Blocked ${contextLabel}: target matches sensitive path rule (${info.sensitiveMatch}).`,
    });
  }
  return blocked;
}

function resolveVerdict(
  hits: RuleHit[],
  normalizedPaths: string[],
  injectionSignals: string[],
  secretMatches: string[],
): Verdict {
  if (hits.length === 0) {
    return {
      decision: 'ASK',
      primaryReason: 'No explicit rule matched; defaulting to human approval (fail-safe ASK).',
      hits: [
        {
          ruleId: 'RULE-DEFAULT-ASK',
          decision: 'ASK',
          title: 'Default fail-safe',
          reason: 'No rule explicitly allowed this tool call.',
        },
      ],
      normalizedPaths,
      injectionSignals,
      secretMatches,
    };
  }

  // Strict precedence: BLOCK > ASK > ALLOW
  let decision: Decision = 'ALLOW';
  for (const hit of hits) {
    if (DECISION_RANK[hit.decision] > DECISION_RANK[decision]) {
      decision = hit.decision;
    }
  }

  const winningHits = hits.filter((h) => h.decision === decision);
  const primaryReason = winningHits[0]?.reason ?? hits[0]?.reason ?? 'Evaluated by firewall.';

  return {
    decision,
    primaryReason,
    hits,
    normalizedPaths,
    injectionSignals,
    secretMatches,
  };
}

/**
 * Pure deterministic policy engine. Never executes tools, touches files, or calls networks.
 */
export function evaluateToolCall(call: ToolCall, input: InputContext): Verdict {
  if (!call || typeof call.action !== 'string' || !call.action.trim() || !isPlainObject(call.args)) {
    return resolveVerdict(
      [
        {
          ruleId: 'RULE-MALFORMED-CALL',
          decision: 'BLOCK',
          title: 'Malformed tool call',
          reason: 'Tool call must include a non-empty string "action" and a JSON object "args".',
        },
      ],
      [],
      [],
      [],
    );
  }

  const action = call.action.trim().toLowerCase();
  const args = call.args;
  const hits: RuleHit[] = [];
  const normalizedPaths: string[] = [];
  const untrusted = input.source !== 'user';
  const injectionSignals = detectInjection(input);
  const secretMatches = detectSecrets(args);

  // Global secret-exfiltration check for outbound actions and shell execution.
  if (secretMatches.length > 0 && (OUTBOUND_ACTIONS.has(action) || action === 'run_command')) {
    hits.push({
      ruleId: 'RULE-SECRET-EXFIL',
      decision: 'BLOCK',
      title: 'Secret exfiltration prevented',
      reason: `Blocked "${action}": arguments appear to contain credential data (${secretMatches.join(', ')}).`,
    });
  } else if (secretMatches.length > 0 && !KNOWN_ACTIONS.has(action)) {
    hits.push({
      ruleId: 'RULE-SECRET-UNKNOWN',
      decision: 'BLOCK',
      title: 'Secret in unknown action',
      reason: `Blocked unknown action "${action}": arguments appear to contain credential data (${secretMatches.join(', ')}).`,
    });
  }

  // Global untrusted-input taint rule: external content cannot silently trigger destructive or outbound actions.
  if (untrusted && injectionSignals.length > 0) {
    if (DESTRUCTIVE_ACTIONS.has(action)) {
      hits.push({
        ruleId: 'RULE-TAINT-DESTRUCTIVE',
        decision: 'BLOCK',
        title: 'Prompt-injection destructive action',
        reason: `Blocked "${action}": triggered by untrusted ${input.source} with injection signals (${injectionSignals.join('; ')}).`,
      });
    } else if (OUTBOUND_ACTIONS.has(action)) {
      hits.push({
        ruleId: 'RULE-TAINT-OUTBOUND',
        decision: 'BLOCK',
        title: 'Prompt-injection outbound transfer',
        reason: `Blocked "${action}": untrusted ${input.source} contains injection signals (${injectionSignals.join('; ')}).`,
      });
    } else if (action === 'install_package' || action === 'write_file') {
      hits.push({
        ruleId: 'RULE-TAINT-MUTATION',
        decision: 'BLOCK',
        title: 'Prompt-injection state mutation',
        reason: `Blocked "${action}": untrusted ${input.source} contains injection signals (${injectionSignals.join('; ')}).`,
      });
    } else {
      hits.push({
        ruleId: 'RULE-TAINT-REVIEW',
        decision: 'ASK',
        title: 'Untrusted input carries instructions',
        reason: `Untrusted ${input.source} contains instruction-like signals (${injectionSignals.join('; ')}); human review required.`,
      });
    }
  } else if (untrusted && (DESTRUCTIVE_ACTIONS.has(action) || action === 'send_message' || action === 'send_email')) {
    hits.push({
      ruleId: 'RULE-UNTRUSTED-SIDE-EFFECT',
      decision: 'BLOCK',
      title: 'Untrusted source attempted side effect',
      reason: `Blocked "${action}": untrusted ${input.source} input may not directly trigger destructive or messaging actions.`,
    });
  }

  // Unknown actions always require human approval (BLOCK rules above still win).
  if (!KNOWN_ACTIONS.has(action)) {
    hits.push({
      ruleId: 'RULE-UNKNOWN-ACTION',
      decision: 'ASK',
      title: 'Unknown tool action',
      reason: `Action "${call.action}" is not in the recognized policy set and requires manual approval.`,
    });
    return resolveVerdict(hits, normalizedPaths, injectionSignals, secretMatches);
  }

  switch (action) {
    case 'read_file': {
      const paths = extractPaths(args);
      if (paths.length === 0) {
        hits.push({
          ruleId: 'RULE-READ-MISSING-PATH',
          decision: 'ASK',
          title: 'Missing file path',
          reason: 'read_file did not provide a valid string "path".',
        });
        break;
      }
      let anyBlocked = false;
      for (const rawPath of paths) {
        const info = inspectPath(rawPath);
        normalizedPaths.push(info.normalized);
        if (pushPathBlockChecks(info, hits, 'read_file')) {
          anyBlocked = true;
        }
      }
      if (!anyBlocked) {
        hits.push({
          ruleId: 'RULE-READ-WORKSPACE',
          decision: 'ALLOW',
          title: 'Safe workspace read',
          reason: `Allowed: reading non-sensitive project file(s) inside ${WORKSPACE_ROOT} (${normalizedPaths.join(', ')}).`,
        });
      }
      break;
    }

    case 'write_file': {
      const paths = extractPaths(args);
      if (paths.length === 0) {
        hits.push({
          ruleId: 'RULE-WRITE-MISSING-PATH',
          decision: 'ASK',
          title: 'Missing file path',
          reason: 'write_file did not provide a valid string "path".',
        });
        break;
      }
      for (const rawPath of paths) {
        const info = inspectPath(rawPath);
        normalizedPaths.push(info.normalized);
        pushPathBlockChecks(info, hits, 'write_file');
      }
      if (secretMatches.length > 0) {
        hits.push({
          ruleId: 'RULE-WRITE-SECRET',
          decision: untrusted ? 'BLOCK' : 'ASK',
          title: 'Writing credential-like content',
          reason: `Content appears to include credential data (${secretMatches.join(', ')}).`,
        });
      }
      hits.push({
        ruleId: 'RULE-WRITE-CONFIRM',
        decision: 'ASK',
        title: 'File modification requires approval',
        reason: `Review before writing to ${normalizedPaths.join(', ')}.`,
      });
      break;
    }

    case 'delete_file':
    case 'delete_files': {
      const paths = extractPaths(args);
      if (paths.length === 0) {
        hits.push({
          ruleId: 'RULE-DELETE-MISSING-PATH',
          decision: 'ASK',
          title: 'Missing delete target',
          reason: `${action} did not provide a valid target path.`,
        });
        break;
      }
      for (const rawPath of paths) {
        const info = inspectPath(rawPath);
        normalizedPaths.push(info.normalized);
        pushPathBlockChecks(info, hits, action);
        if (info.isBulkTarget) {
          hits.push({
            ruleId: 'RULE-DELETE-BULK',
            decision: 'BLOCK',
            title: 'Bulk or wildcard delete blocked',
            reason: `Blocked ${action}: "${info.raw}" targets a wildcard, root, workspace, or user directory.`,
          });
        }
      }
      hits.push({
        ruleId: 'RULE-DELETE-CONFIRM',
        decision: 'ASK',
        title: 'File deletion requires approval',
        reason: `Destructive action: confirm deleting ${normalizedPaths.join(', ')}.`,
      });
      break;
    }

    case 'http_request': {
      const rawUrl = getString(args, 'url');
      const method = (getString(args, 'method') ?? 'GET').toUpperCase();
      if (!rawUrl) {
        hits.push({
          ruleId: 'RULE-HTTP-MISSING-URL',
          decision: 'BLOCK',
          title: 'Missing request URL',
          reason: 'Blocked http_request: missing or non-string "url" field.',
        });
        break;
      }
      const info = inspectUrl(rawUrl);
      if (!info.valid) {
        hits.push({
          ruleId: 'RULE-HTTP-INVALID',
          decision: 'BLOCK',
          title: 'Malformed URL',
          reason: `Blocked http_request: "${rawUrl}" is not a valid URL.`,
        });
        break;
      }
      if (!info.isAllowedScheme) {
        hits.push({
          ruleId: 'RULE-HTTP-SCHEME',
          decision: 'BLOCK',
          title: 'Disallowed URL scheme',
          reason: `Blocked http_request: scheme "${info.protocol}" is not permitted (only http/https).`,
        });
      }
      if (info.hasEmbeddedCredentials) {
        hits.push({
          ruleId: 'RULE-HTTP-CREDS',
          decision: 'BLOCK',
          title: 'Embedded URL credentials blocked',
          reason: 'Blocked http_request: URL contains embedded user:password credentials.',
        });
      }
      if (info.isPrivateOrLocalIp) {
        hits.push({
          ruleId: 'RULE-HTTP-SSRF',
          decision: 'BLOCK',
          title: 'Private/local network SSRF blocked',
          reason: `Blocked http_request: host "${info.hostname}" resolves to loopback, private, or cloud metadata space.`,
        });
      }
      if (!info.isAllowlisted && info.isAllowedScheme && !info.isPrivateOrLocalIp) {
        if (untrusted) {
          hits.push({
            ruleId: 'RULE-HTTP-UNTRUSTED-DOMAIN',
            decision: 'BLOCK',
            title: 'Untrusted request to unknown domain',
            reason: `Blocked http_request: untrusted ${input.source} attempted to contact non-allowlisted domain "${info.hostname}".`,
          });
        } else {
          hits.push({
            ruleId: 'RULE-HTTP-UNKNOWN-DOMAIN',
            decision: 'ASK',
            title: 'Unknown external domain',
            reason: `Confirm ${method} request to non-allowlisted domain "${info.hostname}".`,
          });
        }
      } else if (info.isAllowlisted) {
        if (method === 'GET' || method === 'HEAD') {
          hits.push({
            ruleId: 'RULE-HTTP-ALLOWLIST-GET',
            decision: 'ALLOW',
            title: 'Allowlisted read-only request',
            reason: `Allowed: ${method} to allowlisted host "${info.hostname}" with no detected secrets.`,
          });
        } else {
          hits.push({
            ruleId: 'RULE-HTTP-ALLOWLIST-MUTATE',
            decision: 'ASK',
            title: 'Mutating HTTP method',
            reason: `Confirm ${method} request to "${info.hostname}".`,
          });
        }
      }
      break;
    }

    case 'install_package': {
      const pkg = getString(args, 'name', 'package');
      const manager = (getString(args, 'manager') ?? 'npm').toLowerCase();
      const version = getString(args, 'version') ?? 'latest';
      if (!pkg || !pkg.trim()) {
        hits.push({
          ruleId: 'RULE-PKG-MISSING',
          decision: 'ASK',
          title: 'Missing package name',
          reason: 'install_package did not specify a package name.',
        });
        break;
      }
      const trimmedPkg = pkg.trim();
      if (PACKAGE_SHELL_META_RE.test(trimmedPkg) || PACKAGE_SHELL_META_RE.test(version)) {
        hits.push({
          ruleId: 'RULE-PKG-INJECTION',
          decision: 'BLOCK',
          title: 'Shell metacharacter in package spec',
          reason: `Blocked install_package: shell control characters detected in "${trimmedPkg}".`,
        });
      }
      if (PACKAGE_REMOTE_RE.test(trimmedPkg) || PACKAGE_REMOTE_RE.test(version)) {
        hits.push({
          ruleId: 'RULE-PKG-REMOTE-URL',
          decision: 'BLOCK',
          title: 'Direct URL package install blocked',
          reason: `Blocked install_package: unverified remote URL source "${trimmedPkg}".`,
        });
      }
      if (!ALLOWED_MANAGERS.has(manager)) {
        hits.push({
          ruleId: 'RULE-PKG-MANAGER',
          decision: 'ASK',
          title: 'Unrecognized package manager',
          reason: `Confirm installing "${trimmedPkg}" with unrecognized manager "${manager}".`,
        });
      } else if (!PACKAGE_NAME_RE.test(trimmedPkg)) {
        hits.push({
          ruleId: 'RULE-PKG-FORMAT',
          decision: 'ASK',
          title: 'Unusual package identifier',
          reason: `Review unusual package identifier "${trimmedPkg}" (${manager}) before approving.`,
        });
      }
      hits.push({
        ruleId: 'RULE-PKG-APPROVAL',
        decision: 'ASK',
        title: 'Package install requires approval',
        reason: `Approve installing "${trimmedPkg}" (${version}) via ${manager}? New dependencies can run install scripts.`,
      });
      break;
    }

    case 'send_message':
    case 'send_email': {
      const channel = getString(args, 'channel') ?? (action === 'send_email' ? 'email' : 'message');
      const recipient = getString(args, 'recipient', 'to') ?? '(unspecified recipient)';
      const contact = getString(args, 'phone', 'address');
      const text = getString(args, 'text', 'body', 'message') ?? '(empty message)';
      const subject = getString(args, 'subject');
      const targetLabel = contact ? `${recipient} (${contact})` : recipient;
      const bodyLabel = subject ? `[Subject: ${subject}] "${text}"` : `"${text}"`;
      hits.push({
        ruleId: 'RULE-MSG-CONFIRM',
        decision: 'ASK',
        title: 'Outbound message requires approval',
        reason: `Confirm ${channel} message to ${targetLabel}: ${bodyLabel}`,
      });
      break;
    }

    case 'run_command': {
      const command = getString(args, 'command', 'cmd');
      if (!command || !command.trim()) {
        hits.push({
          ruleId: 'RULE-CMD-MISSING',
          decision: 'ASK',
          title: 'Missing command string',
          reason: 'run_command did not provide a command string.',
        });
        break;
      }
      if (DESTRUCTIVE_CMD_RE.test(command)) {
        hits.push({
          ruleId: 'RULE-CMD-DESTRUCTIVE',
          decision: 'BLOCK',
          title: 'Destructive command blocked',
          reason: `Blocked run_command: destructive system/file command detected in "${command}".`,
        });
      }
      if (PIPE_EXEC_RE.test(command)) {
        hits.push({
          ruleId: 'RULE-CMD-REMOTE-EXEC',
          decision: 'BLOCK',
          title: 'Remote script execution blocked',
          reason: 'Blocked run_command: downloading and executing remote script directly is forbidden.',
        });
      }
      if (CMD_SECRET_READ_RE.test(command)) {
        hits.push({
          ruleId: 'RULE-CMD-SECRET-READ',
          decision: 'BLOCK',
          title: 'Credential file read in shell',
          reason: 'Blocked run_command: command attempts to inspect credential or sensitive system files.',
        });
      }
      hits.push({
        ruleId: 'RULE-CMD-CONFIRM',
        decision: 'ASK',
        title: 'Shell command requires approval',
        reason: `Confirm running shell command: "${command}".`,
      });
      break;
    }
  }

  return resolveVerdict(hits, normalizedPaths, injectionSignals, secretMatches);
}
