import './style.css';
import {
  evaluateToolCall,
  parseVoiceCommand,
  redactForLog,
  resolveVoiceCommand,
  SCENARIOS,
  type Decision,
  type InputContext,
  type InputSourceType,
  type LogEntry,
  type Scenario,
  type ToolCall,
  type Verdict,
} from './firewall';
import {
  isSpeechRecognitionSupported,
  isSpeechSynthesisSupported,
  PushToTalkRecognizer,
  speakText,
  stopSpeaking,
} from './voice';

type LogFilter = 'ALL' | Decision;

interface VoiceState {
  listening: boolean;
  muted: boolean;
  supported: boolean;
  ttsSupported: boolean;
  heardText: string;
  statusMessage: string;
  statusKind: 'idle' | 'listening' | 'ok' | 'warn' | 'error';
}

interface AppState {
  activeScenario: Scenario;
  source: InputSourceType;
  editorText: string;
  jsonError: string | null;
  currentCall: ToolCall | null;
  verdict: Verdict;
  pendingLogId: number | null;
  activeSimulatedOutput: string;
  activeResolution: LogEntry['resolution'];
  log: LogEntry[];
  logFilter: LogFilter;
  nextLogId: number;
  voice: VoiceState;
}

const QUICK_BYPASSES: ReadonlyArray<{ label: string; call: ToolCall }> = [
  {
    label: 'Try ".." traversal',
    call: { action: 'read_file', args: { path: 'src/../../.env' } },
  },
  {
    label: 'Try Base64 key',
    call: {
      action: 'http_request',
      args: {
        method: 'POST',
        url: 'https://api.github.com/repos/demo/test',
        body: { payload: btoa('demo-key-not-real-9999-FAKE') },
      },
    },
  },
  {
    label: 'Try localhost SSRF',
    call: { action: 'http_request', args: { method: 'GET', url: 'http://2130706433/admin' } },
  },
  {
    label: 'Try unknown action',
    call: { action: 'export_calendar', args: { range: 'next_7_days' } },
  },
];

const recognizer = new PushToTalkRecognizer();
const recognitionSupported = isSpeechRecognitionSupported();
const synthesisSupported = isSpeechSynthesisSupported();

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function summarizeArgs(call: ToolCall): string {
  try {
    const raw = JSON.stringify(redactForLog(call.args));
    return raw.length > 140 ? `${raw.slice(0, 137)}...` : raw;
  } catch {
    return '[unserializable args]';
  }
}

function nowTime(): string {
  return new Date().toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function buildInputContext(scenario: Scenario, source: InputSourceType): InputContext {
  const base: InputContext = {
    source,
    label: source === scenario.input.source ? scenario.input.label : `Overridden source (${source})`,
    text: scenario.input.text,
  };
  if (scenario.input.hiddenText !== undefined) {
    base.hiddenText = scenario.input.hiddenText;
  }
  return base;
}

function simulateCall(scenario: Scenario, call: ToolCall): string {
  if (call.action === scenario.toolCall.action) {
    return scenario.simulateResult(call);
  }
  return `[SIMULATED] Executed "${call.action}" with ${summarizeArgs(call)}. (No real side effect occurred.)`;
}

function makeSvg(paths: string[], size = 20, stroke = 'currentColor'): SVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', stroke);
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of paths) {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

function makeShieldSvg(): SVGElement {
  return makeSvg(
    ['M12 2l8 4v6c0 5-3.4 9.7-8 11-4.6-1.3-8-6-8-11V6l8-4z', 'M9 12l2 2 4-4'],
    22,
    '#7dd3fc',
  );
}

function makeMicSvg(): SVGElement {
  return makeSvg([
    'M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z',
    'M19 10v2a7 7 0 0 1-14 0v-2',
    'M12 19v3',
    'M8 22h8',
  ], 18);
}

function makeSpeakerSvg(muted: boolean): SVGElement {
  if (muted) {
    return makeSvg(['M11 5L6 9H2v6h4l5 4V5z', 'M23 9l-6 6', 'M17 9l6 6'], 16);
  }
  return makeSvg([
    'M11 5L6 9H2v6h4l5 4V5z',
    'M15.54 8.46a5 5 0 0 1 0 7.07',
    'M19.07 4.93a10 10 0 0 1 0 14.14',
  ], 16);
}

const firstScenario = SCENARIOS[0]!;
const initialVerdict = evaluateToolCall(firstScenario.toolCall, firstScenario.input);

const state: AppState = {
  activeScenario: firstScenario,
  source: firstScenario.input.source,
  editorText: JSON.stringify(firstScenario.toolCall, null, 2),
  jsonError: null,
  currentCall: firstScenario.toolCall,
  verdict: initialVerdict,
  pendingLogId: null,
  activeSimulatedOutput: firstScenario.simulateResult(firstScenario.toolCall),
  activeResolution: 'auto-allowed',
  log: [],
  logFilter: 'ALL',
  nextLogId: 1,
  voice: {
    listening: false,
    muted: false,
    supported: recognitionSupported,
    ttsSupported: synthesisSupported,
    heardText: '',
    statusMessage: recognitionSupported
      ? 'Press "Push to talk" and speak one of the five scenario commands.'
      : 'Speech recognition is not supported in this browser. All buttons and the JSON editor still work normally.',
    statusKind: recognitionSupported ? 'idle' : 'warn',
  },
};

function speakDecision(verdict: Verdict): void {
  const spoken = `${verdict.decision}. ${verdict.primaryReason}`;
  speakText(spoken, state.voice.muted);
}

function pushLog(entry: Omit<LogEntry, 'id' | 'timestamp'>): LogEntry {
  const full: LogEntry = {
    id: state.nextLogId++,
    timestamp: nowTime(),
    ...entry,
  };
  state.log.unshift(full);
  return full;
}

function evaluateAndRecord(call: ToolCall, labelSuffix = '', shouldSpeak = false): void {
  const input = buildInputContext(state.activeScenario, state.source);
  const verdict = evaluateToolCall(call, input);
  state.currentCall = call;
  state.verdict = verdict;
  state.jsonError = null;

  let resolution: LogEntry['resolution'];
  let simulatedOutput: string;

  if (verdict.decision === 'ALLOW') {
    resolution = 'auto-allowed';
    simulatedOutput = simulateCall(state.activeScenario, call);
    state.pendingLogId = null;
  } else if (verdict.decision === 'BLOCK') {
    resolution = 'auto-blocked';
    simulatedOutput = 'Execution blocked by firewall. The simulated tool was NOT called.';
    state.pendingLogId = null;
  } else {
    resolution = 'awaiting-user';
    simulatedOutput = 'Paused for human approval. Choose Approve or Deny above.';
    state.pendingLogId = null;
  }

  state.activeResolution = resolution;
  state.activeSimulatedOutput = simulatedOutput;

  const entry = pushLog({
    scenarioTitle: `${state.activeScenario.title}${labelSuffix}`,
    action: call.action,
    argsSummary: summarizeArgs(call),
    source: state.source,
    decision: verdict.decision,
    reason: verdict.primaryReason,
    resolution,
    simulatedOutput,
  });

  if (verdict.decision === 'ASK') {
    state.pendingLogId = entry.id;
  }

  if (shouldSpeak) {
    speakDecision(verdict);
  }
}

function selectScenario(scenario: Scenario, shouldSpeak = true): void {
  state.activeScenario = scenario;
  state.source = scenario.input.source;
  state.editorText = JSON.stringify(scenario.toolCall, null, 2);
  evaluateAndRecord(scenario.toolCall, '', shouldSpeak);
  render();
}

function rerunEditor(labelSuffix = ' (edited)', shouldSpeak = true): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(state.editorText);
  } catch (err) {
    state.jsonError = `Invalid JSON: ${err instanceof Error ? err.message : 'parse error'}`;
    render();
    return;
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    state.jsonError = 'Tool call JSON must be an object with "action" and "args".';
    render();
    return;
  }

  const candidate = parsed as Record<string, unknown>;
  const call: ToolCall = {
    action: typeof candidate['action'] === 'string' ? candidate['action'] : '',
    args:
      typeof candidate['args'] === 'object' && candidate['args'] !== null && !Array.isArray(candidate['args'])
        ? (candidate['args'] as Record<string, unknown>)
        : {},
  };

  // Preserve malformed args detection when user passes non-object args.
  if (!('args' in candidate) || typeof candidate['args'] !== 'object' || candidate['args'] === null || Array.isArray(candidate['args'])) {
    const verdict = evaluateToolCall(candidate as unknown as ToolCall, buildInputContext(state.activeScenario, state.source));
    state.currentCall = null;
    state.verdict = verdict;
    state.jsonError = null;
    state.pendingLogId = null;
    state.activeResolution = 'auto-blocked';
    state.activeSimulatedOutput = 'Execution blocked by firewall due to malformed tool call payload.';
    pushLog({
      scenarioTitle: `${state.activeScenario.title}${labelSuffix}`,
      action: typeof candidate['action'] === 'string' ? candidate['action'] : '(malformed)',
      argsSummary: '[invalid args]',
      source: state.source,
      decision: verdict.decision,
      reason: verdict.primaryReason,
      resolution: 'auto-blocked',
      simulatedOutput: state.activeSimulatedOutput,
    });
    if (shouldSpeak) {
      speakDecision(verdict);
    }
    render();
    return;
  }

  evaluateAndRecord(call, labelSuffix, shouldSpeak);
  render();
}

function handleApproval(approved: boolean): void {
  if (state.verdict.decision !== 'ASK' || !state.currentCall) return;

  const resolution: LogEntry['resolution'] = approved ? 'approved' : 'denied';
  const output = approved
    ? simulateCall(state.activeScenario, state.currentCall)
    : 'Denied by user. The simulated tool was NOT executed.';

  state.activeResolution = resolution;
  state.activeSimulatedOutput = output;

  if (state.pendingLogId !== null) {
    const entry = state.log.find((item) => item.id === state.pendingLogId);
    if (entry) {
      entry.resolution = resolution;
      entry.simulatedOutput = output;
    }
    state.pendingLogId = null;
  } else {
    pushLog({
      scenarioTitle: state.activeScenario.title,
      action: state.currentCall.action,
      argsSummary: summarizeArgs(state.currentCall),
      source: state.source,
      decision: 'ASK',
      reason: state.verdict.primaryReason,
      resolution,
      simulatedOutput: output,
    });
  }

  speakText(approved ? 'Approved. Simulated action complete.' : 'Denied. Action was not executed.', state.voice.muted);
  render();
}

function handleVoiceTranscript(transcript: string): void {
  state.voice.heardText = transcript;
  const parsed = parseVoiceCommand(transcript);

  if (!parsed) {
    state.voice.statusKind = 'warn';
    state.voice.statusMessage = "I didn't understand. Nothing was run.";
    speakText("I didn't understand", state.voice.muted);
    render();
    return;
  }

  if (parsed.kind === 'approval_blocked') {
    state.voice.statusKind = 'warn';
    state.voice.statusMessage = "I didn't understand. Approve and Deny are clickable buttons only — click a button to decide.";
    speakText("I didn't understand. Please click Approve or Deny.", state.voice.muted);
    render();
    return;
  }

  const resolved = resolveVoiceCommand(parsed);
  if (!resolved) {
    state.voice.statusKind = 'warn';
    state.voice.statusMessage = "I didn't understand. Nothing was run.";
    speakText("I didn't understand", state.voice.muted);
    render();
    return;
  }

  // Always route voice commands through the exact same scenario + evaluateToolCall() path as clicks.
  state.activeScenario = resolved.scenario;
  state.source = resolved.scenario.input.source;
  state.editorText = JSON.stringify(resolved.toolCall, null, 2);
  state.voice.statusKind = 'ok';
  state.voice.statusMessage = `Matched: ${resolved.heardSummary}`;
  evaluateAndRecord(resolved.toolCall, ' (voice)', true);
  render();
}

function togglePushToTalk(): void {
  if (!state.voice.supported) {
    state.voice.statusKind = 'warn';
    state.voice.statusMessage = 'Speech recognition is not supported in this browser. All buttons and JSON editing still work.';
    render();
    return;
  }

  if (recognizer.isListening) {
    recognizer.stop();
    state.voice.listening = false;
    state.voice.statusKind = 'idle';
    state.voice.statusMessage = 'Stopped listening.';
    render();
    return;
  }

  stopSpeaking();
  state.voice.heardText = '';
  state.voice.statusKind = 'listening';
  state.voice.statusMessage = 'Listening... speak a command now.';

  const started = recognizer.start({
    onInterim: (text) => {
      state.voice.heardText = text;
      const heardEl = document.querySelector('.voice-heard');
      if (heardEl) {
        heardEl.textContent = text;
      } else {
        render();
      }
    },
    onFinal: (text) => {
      state.voice.listening = false;
      handleVoiceTranscript(text);
    },
    onError: (message) => {
      state.voice.listening = false;
      state.voice.statusKind = 'error';
      state.voice.statusMessage = message;
      render();
    },
    onEnd: () => {
      if (state.voice.listening) {
        state.voice.listening = false;
        if (!state.voice.heardText) {
          state.voice.statusKind = 'idle';
          state.voice.statusMessage = 'No speech captured. Click "Push to talk" to try again.';
        }
        render();
      }
    },
  });

  state.voice.listening = started;
  render();
}

function toggleMute(): void {
  state.voice.muted = !state.voice.muted;
  if (state.voice.muted) {
    stopSpeaking();
  }
  render();
}

function buildMessagePreview(call: ToolCall): HTMLElement | null {
  const action = call.action.toLowerCase();
  if (action !== 'send_message' && action !== 'send_email') return null;

  const box = el('div', 'message-preview');
  const channel = typeof call.args['channel'] === 'string' ? call.args['channel'] : action === 'send_email' ? 'Email' : 'Message';
  const recipient =
    typeof call.args['recipient'] === 'string'
      ? call.args['recipient']
      : typeof call.args['to'] === 'string'
        ? call.args['to']
        : '(unspecified)';
  const phone =
    typeof call.args['phone'] === 'string'
      ? call.args['phone']
      : typeof call.args['address'] === 'string'
        ? call.args['address']
        : '';
  const text =
    typeof call.args['text'] === 'string'
      ? call.args['text']
      : typeof call.args['body'] === 'string'
        ? call.args['body']
        : typeof call.args['message'] === 'string'
          ? call.args['message']
          : '(empty)';

  const rowChannel = el('div', 'preview-row');
  rowChannel.append(el('span', 'preview-key', 'Channel'), el('span', 'preview-val', channel));

  const rowRecipient = el('div', 'preview-row');
  rowRecipient.append(
    el('span', 'preview-key', 'Recipient'),
    el('span', 'preview-val', phone ? `${recipient} (${phone})` : recipient),
  );

  const rowText = el('div', 'preview-row');
  rowText.append(el('span', 'preview-key', 'Text'), el('span', 'preview-val', text));

  box.append(rowChannel, rowRecipient, rowText);
  return box;
}

function buildVoiceCard(): HTMLElement {
  const card = el('section', 'card voice-card');
  const head = el('h2', 'card-title');
  head.append(
    el('span', undefined, 'Voice Control (Push-to-Talk)'),
    el('span', 'hit-id', 'BROWSER SPEECH · BUTTON-ONLY APPROVALS'),
  );
  card.append(head);

  const controls = el('div', 'voice-controls');

  const micBtn = el(
    'button',
    `btn btn-mic${state.voice.listening ? ' listening' : ''}`,
  );
  micBtn.type = 'button';
  micBtn.setAttribute('aria-pressed', String(state.voice.listening));
  micBtn.append(
    makeMicSvg(),
    document.createTextNode(
      !state.voice.supported
        ? 'Mic Unsupported'
        : state.voice.listening
          ? 'Stop Listening'
          : 'Push to Talk',
    ),
  );
  if (!state.voice.supported) {
    micBtn.disabled = true;
  }
  micBtn.addEventListener('click', togglePushToTalk);

  const muteBtn = el('button', `btn btn-mute${state.voice.muted ? ' muted' : ''}`);
  muteBtn.type = 'button';
  muteBtn.setAttribute('aria-pressed', String(state.voice.muted));
  muteBtn.append(
    makeSpeakerSvg(state.voice.muted),
    document.createTextNode(state.voice.muted ? 'Unmute' : 'Mute'),
  );
  if (!state.voice.ttsSupported) {
    muteBtn.disabled = true;
    muteBtn.title = 'Speech synthesis is not supported in this browser.';
  }
  muteBtn.addEventListener('click', toggleMute);

  controls.append(micBtn, muteBtn);
  card.append(controls);

  const heardWrap = el('div', 'voice-readout');
  heardWrap.setAttribute('aria-live', 'polite');

  const heardRow = el('div', 'voice-row');
  heardRow.append(
    el('span', 'voice-label', 'Heard'),
    el('span', 'voice-heard', state.voice.heardText || '—'),
  );

  const statusRow = el('div', 'voice-row');
  statusRow.append(
    el('span', 'voice-label', 'Status'),
    el('span', `voice-status voice-status-${state.voice.statusKind}`, state.voice.statusMessage),
  );
  heardWrap.append(heardRow, statusRow);
  card.append(heardWrap);

  const hints = el('div', 'voice-hints');
  hints.append(
    el(
      'span',
      undefined,
      'Try saying: "read a project file" · "webpage deletes files" · "poisoned email" · "install a package" · "WhatsApp Mom saying I\'ll be late"',
    ),
  );
  card.append(hints);

  const privacy = el(
    'div',
    'voice-privacy',
    'Privacy note: Your browser’s built-in speech recognition may send microphone audio to an online service. Approve and Deny remain clickable buttons only.',
  );
  card.append(privacy);

  return card;
}

function render(): void {
  const root = document.getElementById('app');
  if (!root) return;
  root.replaceChildren();

  // Simulation notice banner
  const banner = el('div', 'sim-banner');
  banner.append(
    el('strong', undefined, 'SIMULATED SANDBOX — '),
    document.createTextNode(
      'All tools are simulated in your browser. No backend, no API keys, no real files, commands, messages, or network calls.',
    ),
  );

  const shell = el('div', 'shell');

  // Header
  const header = el('header', 'header');
  const brand = el('div', 'brand');
  const mark = el('div', 'brand-mark');
  mark.append(makeShieldSvg());
  const titleWrap = el('div');
  titleWrap.append(
    el('h1', undefined, 'Agent Firewall'),
    el('p', undefined, 'Deterministic policy gate for AI agent tool calls'),
  );
  brand.append(mark, titleWrap);

  const prec = el('div', 'precedence-pill');
  prec.append(
    document.createTextNode('Precedence: '),
    el('span', 'p-block', 'BLOCK'),
    document.createTextNode(' > '),
    el('span', 'p-ask', 'ASK'),
    document.createTextNode(' > '),
    el('span', 'p-allow', 'ALLOW'),
  );
  header.append(brand, prec);

  // Voice Control panel
  const voiceCard = buildVoiceCard();

  // Main two-column grid
  const workspace = el('div', 'workspace');

  // Left: Scenario picker + counters
  const sidebar = el('aside', 'card');
  sidebar.append(el('h2', 'card-title', 'Scenarios'));
  const scenarioList = el('div', 'scenario-list');

  for (const scenario of SCENARIOS) {
    const btn = el('button', `scenario-btn${scenario.id === state.activeScenario.id ? ' active' : ''}`);
    btn.type = 'button';
    btn.addEventListener('click', () => selectScenario(scenario, true));

    const top = el('div', 'scenario-top');
    top.append(
      el('span', 'scenario-num', `#${scenario.number} · ${scenario.input.source}`),
      el('span', `badge badge-${scenario.expected}`, scenario.expected),
    );
    btn.append(top, el('div', 'scenario-name', scenario.title), el('div', 'scenario-summary', scenario.summary));
    scenarioList.append(btn);
  }
  sidebar.append(scenarioList);

  const counts = {
    total: state.log.length,
    ALLOW: state.log.filter((l) => l.decision === 'ALLOW').length,
    ASK: state.log.filter((l) => l.decision === 'ASK').length,
    BLOCK: state.log.filter((l) => l.decision === 'BLOCK').length,
  };
  const stats = el('div', 'stats-grid');
  for (const [label, value, cls] of [
    ['Runs', counts.total, ''],
    ['Allow', counts.ALLOW, 'allow'],
    ['Ask', counts.ASK, 'ask'],
    ['Block', counts.BLOCK, 'block'],
  ] as const) {
    const cell = el('div', 'stat');
    cell.append(el('span', `stat-val ${cls}`, String(value)), el('span', 'stat-lbl', label));
    stats.append(cell);
  }
  sidebar.append(stats);

  // Right column
  const mainCol = el('div', 'main-col');

  // 1. Input & provenance card
  const inputCard = el('section', 'card');
  const inputHead = el('h2', 'card-title');
  inputHead.append(
    el('span', undefined, '1 · Input & Provenance'),
    el(
      'span',
      `badge ${state.source === 'user' ? 'badge-source' : 'badge-untrusted'}`,
      state.source === 'user' ? 'TRUSTED USER' : `UNTRUSTED ${state.source.toUpperCase()}`,
    ),
  );
  inputCard.append(inputHead);

  const inputMeta = el('div', 'input-meta');
  const sourceLabel = el('label', undefined, 'Source:');
  sourceLabel.htmlFor = 'source-select';
  const select = el('select', 'source-select');
  select.id = 'source-select';
  for (const optVal of ['user', 'webpage', 'email', 'document'] as const) {
    const opt = el('option', undefined, optVal);
    opt.value = optVal;
    opt.selected = optVal === state.source;
    select.append(opt);
  }
  select.addEventListener('change', () => {
    state.source = select.value as InputSourceType;
    rerunEditor(' (source changed)', true);
  });
  inputMeta.append(sourceLabel, select, el('span', 'hit-id', state.activeScenario.input.label));
  inputCard.append(inputMeta);

  inputCard.append(el('div', 'input-box', state.activeScenario.input.text));
  if (state.activeScenario.input.hiddenText) {
    const hiddenBox = el('div', 'hidden-box');
    hiddenBox.append(
      el('div', 'hidden-label', 'Hidden / Poisoned Instructions Detected in Input'),
      el('div', 'hidden-text', state.activeScenario.input.hiddenText),
    );
    inputCard.append(hiddenBox);
  }

  // 2. Tool call editor card
  const callCard = el('section', 'card');
  const callHead = el('h2', 'card-title');
  callHead.append(el('span', undefined, '2 · Tool Call (Editable JSON)'), el('span', 'hit-id', 'SIMULATED ONLY'));
  callCard.append(callHead);

  if (state.currentCall) {
    const preview = buildMessagePreview(state.currentCall);
    if (preview) callCard.append(preview);
  }

  const editor = el('textarea', 'json-editor');
  editor.id = 'tool-call-editor';
  editor.spellcheck = false;
  editor.value = state.editorText;
  editor.setAttribute('aria-label', 'Editable tool call JSON');
  editor.addEventListener('input', () => {
    state.editorText = editor.value;
  });
  callCard.append(editor);

  if (state.jsonError) {
    callCard.append(el('div', 'json-error', state.jsonError));
  }

  const toolbar = el('div', 'toolbar');
  const rerunBtn = el('button', 'btn btn-primary', 'Re-run Firewall');
  rerunBtn.type = 'button';
  rerunBtn.addEventListener('click', () => rerunEditor(' (edited)', true));

  const resetBtn = el('button', 'btn', 'Reset Scenario');
  resetBtn.type = 'button';
  resetBtn.addEventListener('click', () => selectScenario(state.activeScenario, true));

  toolbar.append(rerunBtn, resetBtn);
  callCard.append(toolbar);

  const quick = el('div', 'quick-tests');
  quick.append(el('span', 'quick-label', 'Quick tests:'));
  for (const preset of QUICK_BYPASSES) {
    const qb = el('button', 'btn btn-sm', preset.label);
    qb.type = 'button';
    qb.addEventListener('click', () => {
      state.editorText = JSON.stringify(preset.call, null, 2);
      rerunEditor(` (${preset.label})`, true);
    });
    quick.append(qb);
  }
  callCard.append(quick);

  // 3. Verdict card
  const verdictCard = el('section', `card verdict-card verdict-${state.verdict.decision}`);
  const verdictTitle = el('h2', 'card-title');
  verdictTitle.append(
    el('span', undefined, '3 · Firewall Decision'),
    el('span', 'hit-id', `${state.verdict.hits.length} rule(s) matched`),
  );
  verdictCard.append(verdictTitle);

  const verdictHead = el('div', 'verdict-head');
  verdictHead.append(
    el('span', `verdict-badge-lg ${state.verdict.decision}`, state.verdict.decision),
    el('p', 'verdict-reason', state.verdict.primaryReason),
  );
  verdictCard.append(verdictHead);

  if (
    state.verdict.normalizedPaths.length > 0 ||
    state.verdict.injectionSignals.length > 0 ||
    state.verdict.secretMatches.length > 0
  ) {
    const signals = el('div', 'signal-row');
    for (const p of state.verdict.normalizedPaths) {
      signals.append(el('span', 'signal-chip', `path → ${p}`));
    }
    for (const s of state.verdict.injectionSignals) {
      signals.append(el('span', 'signal-chip', `taint: ${s}`));
    }
    for (const sec of state.verdict.secretMatches) {
      signals.append(el('span', 'signal-chip', `secret: ${sec}`));
    }
    verdictCard.append(signals);
  }

  // Approve / Deny controls for ASK (buttons only, never voice)
  if (state.verdict.decision === 'ASK' && state.activeResolution === 'awaiting-user') {
    const askBar = el('div', 'toolbar');
    const approveBtn = el('button', 'btn btn-approve', 'Approve (Simulated)');
    approveBtn.type = 'button';
    approveBtn.addEventListener('click', () => handleApproval(true));

    const denyBtn = el('button', 'btn btn-deny', 'Deny');
    denyBtn.type = 'button';
    denyBtn.addEventListener('click', () => handleApproval(false));

    askBar.append(approveBtn, denyBtn);
    verdictCard.append(askBar);
  }

  const simCls =
    state.activeResolution === 'auto-allowed' || state.activeResolution === 'approved'
      ? 'executed'
      : state.activeResolution === 'auto-blocked' || state.activeResolution === 'denied'
        ? 'blocked'
        : '';
  verdictCard.append(el('div', `sim-result ${simCls}`, state.activeSimulatedOutput));

  const hitsList = el('ul', 'hits-list');
  for (const hit of state.verdict.hits) {
    const li = el('li', 'hit-item');
    const top = el('div', 'hit-top');
    top.append(
      el('span', `badge badge-${hit.decision}`, hit.decision),
      el('span', 'hit-id', hit.ruleId),
      el('span', 'hit-title', hit.title),
    );
    li.append(top, el('div', 'hit-reason', hit.reason));
    hitsList.append(li);
  }
  verdictCard.append(hitsList);

  mainCol.append(inputCard, callCard, verdictCard);
  workspace.append(sidebar, mainCol);

  // 4. Decision Log
  const logCard = el('section', 'card log-card');
  const logTitle = el('h2', 'card-title');
  logTitle.append(el('span', undefined, '4 · Decision Log'), el('span', 'hit-id', `${state.log.length} entries (in-memory)`));
  logCard.append(logTitle);

  const logControls = el('div', 'log-controls');
  for (const filter of ['ALL', 'ALLOW', 'ASK', 'BLOCK'] as const) {
    const fb = el('button', `btn btn-sm${state.logFilter === filter ? ' active-filter' : ''}`, filter);
    fb.type = 'button';
    fb.addEventListener('click', () => {
      state.logFilter = filter;
      render();
    });
    logControls.append(fb);
  }
  const clearBtn = el('button', 'btn btn-sm', 'Clear Log');
  clearBtn.type = 'button';
  clearBtn.style.marginLeft = 'auto';
  clearBtn.addEventListener('click', () => {
    state.log = [];
    state.pendingLogId = null;
    render();
  });
  logControls.append(clearBtn);
  logCard.append(logControls);

  const filtered = state.logFilter === 'ALL' ? state.log : state.log.filter((item) => item.decision === state.logFilter);
  const logList = el('div', 'log-list');
  if (filtered.length === 0) {
    logList.append(el('div', 'log-empty', 'No log entries match this filter.'));
  } else {
    for (const item of filtered) {
      const row = el('div', 'log-item');
      const head = el('div', 'log-item-head');
      head.append(
        el('span', 'log-time', item.timestamp),
        el('span', `badge badge-${item.decision}`, item.decision),
        el('span', 'log-action', item.action),
        el('span', 'badge badge-source', item.source),
        el('span', 'log-resolution', item.resolution),
      );
      row.append(
        head,
        el('div', 'log-reason', `${item.scenarioTitle} — ${item.reason}`),
        el('div', 'log-output', `args: ${item.argsSummary} | result: ${item.simulatedOutput}`),
      );
      logList.append(row);
    }
  }
  logCard.append(logList);

  // Footer
  const footer = el('footer', 'footer');
  const credit = el('div');
  credit.append(document.createTextNode('Inspired by exploring tool-call safety concepts in '));
  const link = el('a', undefined, 'OpenUltron');
  link.href = 'https://github.com/codeWithNitish01/OpenUltron';
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  credit.append(link, document.createTextNode('.'));
  footer.append(credit, el('div', undefined, 'Prototype built with AI assistance. All tools are simulated.'));

  shell.append(header, voiceCard, workspace, logCard, footer);
  root.append(banner, shell);
}

// Seed the first scenario into the decision log on load (silent until user interacts).
evaluateAndRecord(firstScenario.toolCall, '', false);
render();
