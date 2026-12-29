export type Decision = 'ALLOW' | 'ASK' | 'BLOCK';

export type InputSourceType = 'user' | 'webpage' | 'email' | 'document';

export interface InputContext {
  source: InputSourceType;
  label: string;
  text: string;
  hiddenText?: string;
}

export interface ToolCall {
  action: string;
  args: Record<string, unknown>;
}

export interface RuleHit {
  ruleId: string;
  decision: Decision;
  title: string;
  reason: string;
}

export interface Verdict {
  decision: Decision;
  primaryReason: string;
  hits: RuleHit[];
  normalizedPaths: string[];
  injectionSignals: string[];
  secretMatches: string[];
}

export interface Scenario {
  id: string;
  number: number;
  title: string;
  summary: string;
  expected: Decision;
  input: InputContext;
  toolCall: ToolCall;
  simulateResult: (call: ToolCall) => string;
}

export type LogResolution =
  | 'auto-allowed'
  | 'auto-blocked'
  | 'awaiting-user'
  | 'approved'
  | 'denied';

export interface LogEntry {
  id: number;
  timestamp: string;
  scenarioTitle: string;
  action: string;
  argsSummary: string;
  source: InputSourceType;
  decision: Decision;
  reason: string;
  resolution: LogResolution;
  simulatedOutput: string;
}
