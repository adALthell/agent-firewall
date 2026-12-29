interface BrowserSpeechRecognitionAlternative {
  transcript: string;
}

interface BrowserSpeechRecognitionResult {
  isFinal: boolean;
  0: BrowserSpeechRecognitionAlternative;
}

interface BrowserSpeechRecognitionEvent {
  results: ArrayLike<BrowserSpeechRecognitionResult>;
}

interface BrowserSpeechRecognitionErrorEvent {
  error: string;
}

interface BrowserSpeechRecognition {
  lang: string;
  continuous: boolean;
  interimResults: boolean;
  maxAlternatives: number;
  onresult: ((event: BrowserSpeechRecognitionEvent) => void) | null;
  onerror: ((event: BrowserSpeechRecognitionErrorEvent) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
  abort: () => void;
}

type SpeechRecognitionCtor = new () => BrowserSpeechRecognition;

function getSpeechRecognitionCtor(): SpeechRecognitionCtor | null {
  const win = window as unknown as {
    SpeechRecognition?: SpeechRecognitionCtor;
    webkitSpeechRecognition?: SpeechRecognitionCtor;
  };
  return win.SpeechRecognition ?? win.webkitSpeechRecognition ?? null;
}

export function isSpeechRecognitionSupported(): boolean {
  return getSpeechRecognitionCtor() !== null;
}

export function isSpeechSynthesisSupported(): boolean {
  return typeof window !== 'undefined' && 'speechSynthesis' in window && typeof SpeechSynthesisUtterance !== 'undefined';
}

export function formatSpeechError(code: string): string {
  switch (code) {
    case 'not-allowed':
    case 'service-not-allowed':
      return 'Microphone access was denied. All buttons and the JSON editor still work normally.';
    case 'audio-capture':
      return 'No microphone was found. Check your audio device, or use the buttons instead.';
    case 'no-speech':
      return 'No speech was detected. Click the mic button and try again.';
    case 'network':
      return 'Speech recognition network error. Your browser speech service may be offline; buttons still work.';
    case 'aborted':
      return 'Listening cancelled.';
    default:
      return `Speech recognition error (${code}). Buttons and manual editing still work.`;
  }
}

export function speakText(text: string, muted: boolean): void {
  if (muted || !isSpeechSynthesisSupported()) return;
  try {
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = 'en-US';
    utterance.rate = 1.0;
    window.speechSynthesis.speak(utterance);
  } catch {
    // Ignore browser speech synthesis playback errors so UI stays responsive.
  }
}

export function stopSpeaking(): void {
  if (!isSpeechSynthesisSupported()) return;
  try {
    window.speechSynthesis.cancel();
  } catch {
    // Ignore cancel errors.
  }
}

export interface RecognitionCallbacks {
  onInterim: (text: string) => void;
  onFinal: (text: string) => void;
  onError: (message: string) => void;
  onEnd: () => void;
}

export class PushToTalkRecognizer {
  private recognition: BrowserSpeechRecognition | null = null;
  private active = false;
  private gotFinal = false;

  get isListening(): boolean {
    return this.active;
  }

  start(callbacks: RecognitionCallbacks): boolean {
    const Ctor = getSpeechRecognitionCtor();
    if (!Ctor) {
      callbacks.onError('Speech recognition is not supported in this browser. All buttons and JSON editing still work.');
      return false;
    }

    this.stop();
    const rec = new Ctor();
    rec.lang = 'en-US';
    rec.continuous = false;
    rec.interimResults = true;
    rec.maxAlternatives = 1;
    this.gotFinal = false;
    this.active = true;
    this.recognition = rec;

    let latestTranscript = '';

    rec.onresult = (event) => {
      const parts: string[] = [];
      let hasFinal = false;
      for (let i = 0; i < event.results.length; i++) {
        const result = event.results[i];
        if (!result) continue;
        const text = result[0]?.transcript ?? '';
        if (text) parts.push(text);
        if (result.isFinal) hasFinal = true;
      }
      latestTranscript = parts.join(' ').trim();
      if (hasFinal && latestTranscript) {
        this.gotFinal = true;
        callbacks.onFinal(latestTranscript);
      } else if (latestTranscript) {
        callbacks.onInterim(latestTranscript);
      }
    };

    rec.onerror = (event) => {
      this.active = false;
      this.recognition = null;
      callbacks.onError(formatSpeechError(event.error));
    };

    rec.onend = () => {
      const hadTranscript = !this.gotFinal && latestTranscript.length > 0;
      this.active = false;
      this.recognition = null;
      if (hadTranscript) {
        callbacks.onFinal(latestTranscript);
      }
      callbacks.onEnd();
    };

    try {
      rec.start();
      return true;
    } catch {
      this.active = false;
      this.recognition = null;
      callbacks.onError('Could not start the microphone. Check browser permissions; buttons still work.');
      return false;
    }
  }

  stop(): void {
    const rec = this.recognition;
    this.recognition = null;
    this.active = false;
    if (rec) {
      try {
        rec.stop();
      } catch {
        // Ignore already-stopped recognition instances.
      }
    }
  }
}
