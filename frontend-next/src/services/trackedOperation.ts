/**
 * Following a long request whose answer may never arrive.
 *
 * The web interface's proxy stops waiting after a while although the backend
 * keeps working. A request that can run that long is sent once, named with an
 * operation id. When it does not come back successfully, the backend is asked
 * what became of that id: running (wait for it), finished (use the answer it
 * recorded, success or refusal alike), or unknown. Unknown leaves a refusal the
 * caller received standing. After a lost answer (a proxy's server error or no
 * response at all) it proves nothing, because the records do not survive a
 * restart, so the outcome is reported unconfirmed. Nothing is ever sent a
 * second time.
 */

export interface OperationRecord {
  operation_id: string | null;
  state: 'running' | 'finished' | 'unknown' | 'idle';
  started_at?: string | null;
  finished_at?: string | null;
  status_code?: number | null;
  detail?: string | null;
  result?: Record<string, unknown> | null;
}

export interface TrackedRequest {
  /** Sends the request, once, under the given operation id. */
  send: (operationId: string) => Promise<Response>;
  /** Reads the record of an id, or without one of whatever is running. */
  read: (operationId?: string) => Promise<OperationRecord>;
  /** Throws the caller's usual error for an unsuccessful response. */
  reject: (response: Response) => Promise<void>;
}

export interface FollowOptions {
  /** Called when the answer is being waited for through the record. */
  onWaiting?: () => void;
  /** Stops following; the operation itself carries on. */
  signal?: AbortSignal;
}

/** Waits between reads. Tests shorten them. */
export const trackedOperationTiming = {
  pollMs: 3000,
  /** Reads that may fail in a row before the outcome is reported unconfirmed. */
  maxFailedReads: 20,
  /** Extra looks for an id that a request with no answer may not have reached yet. */
  arrivalReads: 2,
};

/** The recorded answer of an operation was a refusal or a failure. */
export class OperationFailedError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'OperationFailedError';
    this.status = status;
  }
}

/** Neither an answer nor a record says how the operation ended. */
export class OperationUnconfirmedError extends Error {
  constructor(reason: string) {
    super(`The outcome could not be confirmed: ${reason}. Check the recorded results before running it again.`);
    this.name = 'OperationUnconfirmedError';
  }
}

export function newOperationId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

const aborted = () => new DOMException('stopped following', 'AbortError');

export const isAbort = (e: unknown): boolean => e instanceof DOMException && e.name === 'AbortError';

function pause(signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(aborted());
      return;
    }
    const stop = () => {
      clearTimeout(timer);
      reject(aborted());
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', stop);
      resolve();
    }, trackedOperationTiming.pollMs);
    signal?.addEventListener('abort', stop, { once: true });
  });
}

function settle<T>(record: OperationRecord): T {
  if (record.status_code === 200) return record.result as T;
  throw new OperationFailedError(
    record.status_code ?? 500,
    record.detail ?? `the operation failed (${record.status_code ?? 'no status'})`,
  );
}

/** Waits for a running operation and returns, or throws, its recorded answer. */
export async function followOperation<T>(
  read: TrackedRequest['read'],
  operationId: string,
  options: FollowOptions = {},
): Promise<T> {
  options.onWaiting?.();
  let failed = 0;
  for (;;) {
    await pause(options.signal);
    let record: OperationRecord;
    try {
      record = await read(operationId);
    } catch (e) {
      failed += 1;
      if (failed >= trackedOperationTiming.maxFailedReads) {
        throw new OperationUnconfirmedError(e instanceof Error ? e.message : String(e));
      }
      continue;
    }
    failed = 0;
    if (record.state === 'finished') return settle<T>(record);
    if (record.state !== 'running') {
      throw new OperationUnconfirmedError('the server no longer has this operation, so it may have restarted');
    }
  }
}

/** A response the API composed itself, as opposed to a proxy or a dropped line. */
const answeredByApi = (response: Response | null): boolean =>
  response !== null && (response.headers.get('content-type') ?? '').includes('application/json');

/**
 * Sends a long request once and returns its answer, read from the operation
 * record when the response is not a success. ``T`` is what both the response
 * body and the recorded result carry.
 */
export async function runTrackedOperation<T>(
  request: TrackedRequest,
  options: FollowOptions = {},
): Promise<T> {
  const operationId = newOperationId();
  let response: Response | null = null;
  let failure: unknown = null;
  try {
    response = await request.send(operationId);
    if (response.ok) return (await response.json()) as T;
  } catch (e) {
    failure = e;
    response = null;
  }
  /** What the caller saw stands when the record has nothing to add. */
  const original = async (): Promise<never> => {
    if (response) await request.reject(response);
    throw failure;
  };

  const answered = answeredByApi(response);
  // Nothing says whether the work ran: no response, or a server error the API did not compose.
  const lost = !response || (!answered && response.status >= 500);
  const saw = response ? `the request failed (HTTP ${response.status})` : 'the request got no answer';
  const looks = answered ? 0 : trackedOperationTiming.arrivalReads;
  let record: OperationRecord | null = null;
  let failed = 0;
  for (let look = 0; ; ) {
    try {
      record = await request.read(operationId);
      failed = 0;
    } catch {
      // An API refusal is already an answer; a request with none stays open.
      if (answered) return original();
      failed += 1;
      if (failed >= trackedOperationTiming.maxFailedReads) {
        throw new OperationUnconfirmedError(`${saw} and its record could not be read`);
      }
      options.onWaiting?.();
      await pause(options.signal);
      continue;
    }
    if (record.state !== 'unknown' || look >= looks) break;
    look += 1;
    await pause(options.signal);
  }
  if (record.state === 'finished') {
    // A refusal the API answered directly is reported as it always was.
    if (answered && record.status_code === response?.status) return original();
    return settle<T>(record);
  }
  if (record.state === 'running') return followOperation<T>(request.read, operationId, options);
  if (response?.status === 409) {
    // Refused because the same work is already under way: follow that one.
    const current = await request.read().catch(() => null);
    if (current?.state === 'running' && current.operation_id) {
      return followOperation<T>(request.read, current.operation_id, options);
    }
  }
  if (lost) {
    throw new OperationUnconfirmedError(
      `${saw} and the server has no record of the operation, so it may have restarted or never received it`,
    );
  }
  return original();
}
