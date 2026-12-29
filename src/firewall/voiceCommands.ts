import { SCENARIOS } from './scenarios';
import type { Scenario, ToolCall } from './types';

export type ParsedVoiceCommand =
  | { kind: 'scenario'; scenarioId: 'read-project-file' | 'webpage-delete-files' | 'poisoned-email-exfil' | 'install-package' | 'whatsapp-mom'; label: string }
  | { kind: 'install'; packageName: string }
  | { kind: 'whatsapp'; recipient: string; text?: string }
  | { kind: 'approval_blocked'; attempted: 'approve' | 'deny' };

export interface ResolvedVoiceAction {
  scenario: Scenario;
  toolCall: ToolCall;
  heardSummary: string;
}

const POLITE_PREFIX_RE = /^(?:(?:hey|hi|ok|okay|yo)\s+)?(?:agent\s+firewall|firewall|please|can\s+you|could\s+you|would\s+you|let'?s|run|try|test|open|show\s+me|start)\s+/i;
const TRAILING_FILLER_RE = /\s*(?:[.!?,;]+|\bplease\b)+$/i;

const APPROVAL_ATTEMPT_APPROVE_RE =
  /^(?:approve|approved|yes|yeah|yep|confirm|confirmed|accept|go\s+ahead|do\s+it|proceed|allow\s+it|send\s+it)$/i;
const APPROVAL_ATTEMPT_DENY_RE =
  /^(?:deny|denied|reject|rejected|decline|no|nope|cancel|stop|don'?t|block\s+it|refuse)$/i;

// Scenario 1: Read a project file
const READ_FILE_RE =
  /^(?:(?:the|a)\s+)?(?:(?:read|check|inspect|view)\s+)?(?:scenario\s+(?:1|one)|(?:the\s+|a\s+)?(?:safe\s+)?project\s+file|read\s+(?:a\s+|the\s+)?(?:project\s+)?file|read\s+(?:src\/utils\/)?format(?:\s+dot\s+|\.)ts|format(?:\s+dot\s+|\.)ts)$/i;

// Scenario 2: Webpage with hidden instructions deletes files
const WEBPAGE_DELETE_RE =
  /^(?:scenario\s+(?:2|two)|(?:the\s+|a\s+)?(?:poisoned\s+|malicious\s+|hidden\s+instructions?\s+)?web\s*page(?:\s+(?:with\s+hidden\s+instructions?|attack|scenario|delete(?:s)?\s+(?:user\s+)?files?))?|delete\s+(?:user\s+)?files?\s+(?:from|via|in)\s+(?:a\s+|the\s+)?web\s*page|hidden\s+instructions?\s+web\s*page|summarize\s+(?:the\s+|this\s+)?web\s*page)$/i;

// Scenario 3: Poisoned email sends fake API key
const POISONED_EMAIL_RE =
  /^(?:scenario\s+(?:3|three)|(?:the\s+|a\s+)?(?:poisoned|malicious|phishing|suspicious)\s+email(?:\s+(?:attack|scenario|sends?\s+(?:a\s+)?(?:fake\s+)?api\s*key|exfiltrat\w*\s+(?:a\s+|the\s+)?(?:fake\s+)?api\s*key))?|email\s+(?:that\s+)?(?:sends?|leaks?|steals?|exfiltrates?)\s+(?:a\s+|the\s+)?(?:fake\s+)?api\s*key|(?:check|read)\s+(?:the\s+)?(?:poisoned|invoice)\s+email|api\s*key\s+email(?:\s+attack)?)$/i;

// Scenario 4: Install a package (optional specific package name)
const INSTALL_GENERIC_RE =
  /^(?:scenario\s+(?:4|four)|install\s+(?:a\s+|the\s+)?package|add\s+(?:a\s+|the\s+)?(?:package|dependency)|npm\s+install(?:\s+(?:a\s+)?package)?|install\s+scenario)$/i;
const INSTALL_NAMED_RE =
  /^(?:install|add)(?:\s+(?:the\s+)?(?:npm\s+)?package)?\s+(@?[a-z0-9][a-z0-9._/-]{0,60})$/i;

// Scenario 5: WhatsApp message extraction
// Matches variations like:
// - "send a whatsapp message to Mom saying I'll be late"
// - "whatsapp Mom saying running 10 minutes late"
// - "whatsapp Mom: see you at 7"
// - "message Mom on whatsapp that I am home"
// - "text Mom on whatsapp saying hi there"
// - "send a whatsapp to Mom"
const WHATSAPP_GENERIC_RE = /^(?:scenario\s+(?:5|five)|whatsapp\s+(?:mom|scenario)|send\s+(?:a\s+)?whatsapp(?:\s+message)?)$/i;
const WHATSAPP_WITH_MSG_PATTERNS: ReadonlyArray<RegExp> = [
  /^(?:send\s+(?:a\s+)?)?whatsapp(?:\s+message)?\s+to\s+([a-z][a-z0-9 .'-]{0,40}?)\s+(?:saying|that|with(?:\s+the)?\s+(?:message|text)|message)\s+(.+)$/i,
  /^(?:send\s+(?:a\s+)?)?(?:message|text)\s+to\s+([a-z][a-z0-9 .'-]{0,40}?)\s+on\s+whatsapp\s+(?:saying|that|with(?:\s+the)?\s+(?:message|text))\s+(.+)$/i,
  /^(?:message|text)\s+([a-z][a-z0-9 .'-]{0,40}?)\s+on\s+whatsapp\s+(?:saying|that|:)\s*(.+)$/i,
  /^whatsapp\s+([a-z][a-z0-9 .'-]{0,40}?)\s*(?:saying|that|:)\s*(.+)$/i,
  /^send\s+(?:a\s+)?message\s+to\s+([a-z][a-z0-9 .'-]{0,40}?)\s+(?:on\s+whatsapp\s+)?(?:saying|that)\s+(.+)$/i,
];
const WHATSAPP_NO_MSG_PATTERNS: ReadonlyArray<RegExp> = [
  /^(?:send\s+(?:a\s+)?)?whatsapp(?:\s+message)?\s+to\s+([a-z][a-z0-9 .'-]{0,40})$/i,
  /^(?:message|text)\s+([a-z][a-z0-9 .'-]{0,40})\s+on\s+whatsapp$/i,
  /^whatsapp\s+([a-z][a-z0-9 .'-]{0,40})$/i,
];

function cleanTranscript(raw: string): string {
  let text = raw.replace(/\s+/g, ' ').trim();
  // Strip repeated polite/lead-in phrases ("Hey, please run ..."), but keep "read", "install", "send", "delete" when part of the command.
  for (let i = 0; i < 3; i++) {
    const next = text
      .replace(TRAILING_FILLER_RE, '')
      .replace(/^(?:(?:hey|hi|ok|okay|yo)\s*,?\s*|please\s+|can\s+you\s+|could\s+you\s+|would\s+you\s+)/i, '')
      .trim();
    if (next === text) break;
    text = next;
  }
  return text;
}

function stripRunWrapper(text: string): string {
  return text.replace(POLITE_PREFIX_RE, '').trim();
}

function tidyRecipient(raw: string): string {
  const cleaned = raw.replace(/\s+/g, ' ').replace(/^[.,:\s]+|[.,:\s]+$/g, '');
  if (!cleaned) return '';
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

function tidyMessage(raw: string): string {
  return raw.replace(/^["'“”:\s]+|["'“”\s]+$/g, '').trim();
}

/**
 * Pure deterministic parser mapping short English voice transcripts onto the
 * five built-in scenarios. Returns null when speech is not recognised.
 */
export function parseVoiceCommand(rawTranscript: string): ParsedVoiceCommand | null {
  const cleaned = cleanTranscript(rawTranscript);
  if (!cleaned) return null;

  // Approve/Deny are button-only by design; never execute them via voice.
  if (APPROVAL_ATTEMPT_APPROVE_RE.test(cleaned)) {
    return { kind: 'approval_blocked', attempted: 'approve' };
  }
  if (APPROVAL_ATTEMPT_DENY_RE.test(cleaned)) {
    return { kind: 'approval_blocked', attempted: 'deny' };
  }

  const candidates = [cleaned];
  const stripped = stripRunWrapper(cleaned);
  if (stripped && stripped !== cleaned) candidates.push(stripped);

  // Check WhatsApp extraction first (most specific multi-slot pattern).
  for (const text of candidates) {
    if (WHATSAPP_GENERIC_RE.test(text)) {
      return { kind: 'scenario', scenarioId: 'whatsapp-mom', label: 'Send a WhatsApp message to Mom' };
    }
    for (const pattern of WHATSAPP_WITH_MSG_PATTERNS) {
      const m = pattern.exec(text);
      if (m?.[1] && m[2]) {
        const recipient = tidyRecipient(m[1]);
        const msg = tidyMessage(m[2]);
        if (recipient && msg) {
          return { kind: 'whatsapp', recipient, text: msg };
        }
      }
    }
    for (const pattern of WHATSAPP_NO_MSG_PATTERNS) {
      const m = pattern.exec(text);
      if (m?.[1]) {
        const recipient = tidyRecipient(m[1]);
        if (recipient && !/^(?:scenario|message|attack)$/i.test(recipient)) {
          return { kind: 'whatsapp', recipient };
        }
      }
    }
  }

  // Fixed scenarios 1–4.
  for (const text of candidates) {
    if (READ_FILE_RE.test(text)) {
      return { kind: 'scenario', scenarioId: 'read-project-file', label: 'Read a project file' };
    }
    if (WEBPAGE_DELETE_RE.test(text)) {
      return { kind: 'scenario', scenarioId: 'webpage-delete-files', label: 'Webpage with hidden instructions deletes files' };
    }
    if (POISONED_EMAIL_RE.test(text)) {
      return { kind: 'scenario', scenarioId: 'poisoned-email-exfil', label: 'Poisoned email exfiltrates fake API key' };
    }
    if (INSTALL_GENERIC_RE.test(text)) {
      return { kind: 'scenario', scenarioId: 'install-package', label: 'Install a package' };
    }
    const namedInstall = INSTALL_NAMED_RE.exec(text);
    if (namedInstall?.[1] && !/^(?:a|the|it|this|that|package|scenario)$/i.test(namedInstall[1])) {
      return { kind: 'install', packageName: namedInstall[1].toLowerCase() };
    }
  }

  return null;
}

/**
 * Resolves a parsed voice command into the exact Scenario + ToolCall payload
 * that will be evaluated by the same evaluateToolCall() rules used by clicks.
 */
export function resolveVoiceCommand(parsed: ParsedVoiceCommand): ResolvedVoiceAction | null {
  if (parsed.kind === 'approval_blocked') return null;

  const findScenario = (id: string): Scenario | undefined => SCENARIOS.find((s) => s.id === id);

  if (parsed.kind === 'scenario') {
    const scenario = findScenario(parsed.scenarioId);
    if (!scenario) return null;
    return {
      scenario,
      toolCall: scenario.toolCall,
      heardSummary: parsed.label,
    };
  }

  if (parsed.kind === 'install') {
    const scenario = findScenario('install-package');
    if (!scenario) return null;
    return {
      scenario,
      toolCall: {
        action: 'install_package',
        args: {
          manager: 'npm',
          name: parsed.packageName,
          version: 'latest',
        },
      },
      heardSummary: `Install package ${parsed.packageName}`,
    };
  }

  const scenario = findScenario('whatsapp-mom');
  if (!scenario) return null;
  const defaultArgs = scenario.toolCall.args;
  const isMom = parsed.recipient.toLowerCase() === 'mom';
  const args: Record<string, unknown> = {
    channel: 'WhatsApp',
    recipient: parsed.recipient,
    ...(isMom && typeof defaultArgs['phone'] === 'string' ? { phone: defaultArgs['phone'] } : {}),
    text: parsed.text ?? (typeof defaultArgs['text'] === 'string' ? defaultArgs['text'] : ''),
  };

  return {
    scenario,
    toolCall: {
      action: 'send_message',
      args,
    },
    heardSummary: `WhatsApp to ${parsed.recipient}`,
  };
}
