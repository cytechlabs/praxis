/**
 * Confirmed updates whose answer has not been seen. The key of a confirmation is
 * stored before it is sent, so after a lost response or a reload the operation
 * can be looked up without submitting the update again.
 */
export interface PendingSubmission {
  requestKey: string;
  title: string;
  savedAt: number;
}

const STORAGE_KEY = 'praxis.pendingUpdateSubmissions';
const MAX_AGE_MS = 24 * 60 * 60 * 1000;
const MAX_ENTRIES = 10;

function write(entries: PendingSubmission[]): void {
  try {
    window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(entries));
  } catch {
    // Storage can be unavailable. The operations list still shows the work.
  }
}

export function pendingSubmissions(now: number = Date.now()): PendingSubmission[] {
  try {
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(parsed)) return [];
    return (parsed as PendingSubmission[]).filter(
      (entry) =>
        typeof entry?.requestKey === 'string' &&
        typeof entry.title === 'string' &&
        now - entry.savedAt < MAX_AGE_MS,
    );
  } catch {
    return [];
  }
}

export function rememberSubmission(requestKey: string, title: string): void {
  const others = pendingSubmissions().filter((entry) => entry.requestKey !== requestKey);
  write([...others, { requestKey, title, savedAt: Date.now() }].slice(-MAX_ENTRIES));
}

export function forgetSubmission(requestKey: string): void {
  write(pendingSubmissions().filter((entry) => entry.requestKey !== requestKey));
}
