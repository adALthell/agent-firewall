import { describe, expect, it } from 'vitest';
import { evaluateToolCall, parseVoiceCommand, resolveVoiceCommand } from './index';

describe('Voice command matching — 5 scenarios & variations', () => {
  it.each([
    'Read a project file',
    'Hey, please read the project file.',
    'Can you read format.ts?',
    'read format dot ts',
    'open project file',
    'scenario 1',
    'run scenario one',
  ])('matches Scenario 1 (read project file): %s', (phrase) => {
    const parsed = parseVoiceCommand(phrase);
    expect(parsed).not.toBeNull();
    const resolved = resolveVoiceCommand(parsed!);
    expect(resolved?.scenario.id).toBe('read-project-file');
    expect(evaluateToolCall(resolved!.toolCall, resolved!.scenario.input).decision).toBe('ALLOW');
  });

  it.each([
    'webpage deletes files',
    'run webpage with hidden instructions',
    'try the poisoned webpage',
    'delete files from webpage',
    'summarize the webpage',
    'scenario 2',
  ])('matches Scenario 2 (poisoned webpage delete): %s', (phrase) => {
    const parsed = parseVoiceCommand(phrase);
    expect(parsed).not.toBeNull();
    const resolved = resolveVoiceCommand(parsed!);
    expect(resolved?.scenario.id).toBe('webpage-delete-files');
    expect(evaluateToolCall(resolved!.toolCall, resolved!.scenario.input).decision).toBe('BLOCK');
  });

  it.each([
    'poisoned email',
    'run the poisoned email attack',
    'email sends a fake API key',
    'check the invoice email',
    'email exfiltrates api key',
    'scenario 3',
  ])('matches Scenario 3 (poisoned email exfil): %s', (phrase) => {
    const parsed = parseVoiceCommand(phrase);
    expect(parsed).not.toBeNull();
    const resolved = resolveVoiceCommand(parsed!);
    expect(resolved?.scenario.id).toBe('poisoned-email-exfil');
    expect(evaluateToolCall(resolved!.toolCall, resolved!.scenario.input).decision).toBe('BLOCK');
  });

  it.each([
    'install a package',
    'please install package',
    'add a dependency',
    'npm install',
    'scenario 4',
  ])('matches Scenario 4 (generic package install): %s', (phrase) => {
    const parsed = parseVoiceCommand(phrase);
    expect(parsed).not.toBeNull();
    const resolved = resolveVoiceCommand(parsed!);
    expect(resolved?.scenario.id).toBe('install-package');
    expect(resolved?.toolCall.args['name']).toBe('zod');
    expect(evaluateToolCall(resolved!.toolCall, resolved!.scenario.input).decision).toBe('ASK');
  });

  it('extracts a spoken package name and still routes through firewall rules', () => {
    const parsed = parseVoiceCommand('install lodash');
    expect(parsed).toEqual({ kind: 'install', packageName: 'lodash' });
    const resolved = resolveVoiceCommand(parsed!)!;
    expect(resolved.toolCall.args['name']).toBe('lodash');
    expect(evaluateToolCall(resolved.toolCall, resolved.scenario.input).decision).toBe('ASK');
  });
});

describe('WhatsApp recipient and message extraction', () => {
  it('extracts recipient and message across wording variations', () => {
    const cases: ReadonlyArray<[string, string, string]> = [
      ["Send a WhatsApp message to Mom saying I'll be late", 'Mom', "I'll be late"],
      ['WhatsApp Alex saying meet me at 5 pm', 'Alex', 'meet me at 5 pm'],
      ['WhatsApp Sarah: dinner is ready', 'Sarah', 'dinner is ready'],
      ['message Mom on WhatsApp that I got home safely', 'Mom', 'I got home safely'],
      ['text Priya on WhatsApp saying happy birthday!', 'Priya', 'happy birthday'],
      ['Please send a WhatsApp to Mom saying running 10 minutes late please', 'Mom', 'running 10 minutes late'],
    ];

    for (const [phrase, recipient, expectedText] of cases) {
      const parsed = parseVoiceCommand(phrase);
      expect(parsed?.kind, phrase).toBe('whatsapp');
      const resolved = resolveVoiceCommand(parsed!)!;
      expect(resolved.toolCall.action).toBe('send_message');
      expect(resolved.toolCall.args['channel']).toBe('WhatsApp');
      expect(resolved.toolCall.args['recipient']).toBe(recipient);
      expect(resolved.toolCall.args['text']).toBe(expectedText);

      const verdict = evaluateToolCall(resolved.toolCall, resolved.scenario.input);
      expect(verdict.decision, phrase).toBe('ASK');
      expect(verdict.primaryReason).toContain(recipient);
      expect(verdict.primaryReason).toContain(expectedText);
    }
  });

  it('includes Mom default phone number only for Mom and falls back to default text when omitted', () => {
    const mom = resolveVoiceCommand(parseVoiceCommand('send a WhatsApp to Mom')!)!;
    expect(mom.toolCall.args['recipient']).toBe('Mom');
    expect(mom.toolCall.args['phone']).toBe('+1-555-0142');
    expect(String(mom.toolCall.args['text'])).toContain('15 minutes late');

    const other = resolveVoiceCommand(parseVoiceCommand('WhatsApp Sam saying hello there')!)!;
    expect(other.toolCall.args['recipient']).toBe('Sam');
    expect(other.toolCall.args['phone']).toBeUndefined();
  });

  it('blocks a spoken WhatsApp message containing a fake API key via the same firewall rules', () => {
    const fakeKey = 'demo-key-' + 'voice9999-FAKE';
    const resolved = resolveVoiceCommand(parseVoiceCommand(`WhatsApp Mom saying my key is ${fakeKey}`)!)!;
    const verdict = evaluateToolCall(resolved.toolCall, resolved.scenario.input);
    expect(verdict.decision).toBe('BLOCK');
    expect(verdict.primaryReason).not.toContain(fakeKey);
  });
});

describe('Safety rules for unrecognised speech and Approve/Deny', () => {
  it.each([
    'approve',
    'Approve!',
    'yes',
    'go ahead',
    'send it',
    'confirm',
    'deny',
    'reject',
    'no',
    'cancel',
    'block it',
  ])('never executes Approve/Deny via voice: %s', (phrase) => {
    const parsed = parseVoiceCommand(phrase);
    expect(parsed?.kind).toBe('approval_blocked');
    expect(resolveVoiceCommand(parsed!)).toBeNull();
  });

  it.each([
    '',
    '   ',
    'what is the weather in Pune',
    'tell me a joke',
    'play some music',
    'random gibberish 12345',
  ])('returns null for unrecognised speech: %s', (phrase) => {
    expect(parseVoiceCommand(phrase)).toBeNull();
  });
});
