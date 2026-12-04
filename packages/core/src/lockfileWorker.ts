// Browser Web Worker entry used by scanner.ts to parse large lockfiles off the main thread.
import { LockfileParseError, parsePackageLock } from './lockfileParser';

self.onmessage = (event: MessageEvent<{ rawText: string; fileName: string }>) => {
  try {
    const result = parsePackageLock(event.data.rawText, event.data.fileName);
    self.postMessage({ ok: true, result });
  } catch (err) {
    if (err instanceof LockfileParseError) {
      self.postMessage({ ok: false, code: err.code, message: err.message });
    } else {
      self.postMessage({
        ok: false,
        message: err instanceof Error ? err.message : 'Failed to parse lockfile.',
      });
    }
  }
};
