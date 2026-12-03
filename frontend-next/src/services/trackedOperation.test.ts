import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  followOperation,
  newOperationId,
  OperationFailedError,
  type OperationRecord,
  OperationUnconfirmedError,
  runTrackedOperation,
  trackedOperationTiming,
} from './trackedOperation';

const timing = { ...trackedOperationTiming };

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const proxyGaveUp = () => new Response('Internal Server Error', { status: 500 });

const record = (over: Partial<OperationRecord>): OperationRecord => ({
  operation_id: 'x',
  state: 'finished',
  status_code: 200,
  ...over,
});

class Refused extends Error {
  constructor(public status: number) {
    super(`refused ${status}`);
  }
}

function tracked(send: () => Promise<Response>, reads: Array<OperationRecord | Error>) {
  const sent: string[] = [];
  const asked: Array<string | undefined> = [];
  return {
    sent,
    asked,
    request: {
      send: vi.fn((id: string) => {
        sent.push(id);
        return send();
      }),
      read: vi.fn(async (id?: string) => {
        asked.push(id);
        const next = reads.length > 1 ? reads.shift()! : reads[0];
        if (next instanceof Error) throw next;
        return next;
      }),
      reject: async (res: Response) => {
        throw new Refused(res.status);
      },
    },
  };
}

describe('following a long request', () => {
  beforeEach(() => {
    Object.assign(trackedOperationTiming, { pollMs: 1, maxFailedReads: 3, arrivalReads: 2 });
  });
  afterEach(() => {
    Object.assign(trackedOperationTiming, timing);
  });

  it('names each request differently', () => {
    expect(newOperationId()).toMatch(/^[0-9a-f]{32}$/);
    expect(newOperationId()).not.toBe(newOperationId());
  });

  it('uses a successful answer and reads no record', async () => {
    const t = tracked(async () => json(200, { state: 'passed' }), [record({})]);
    await expect(runTrackedOperation(t.request)).resolves.toEqual({ state: 'passed' });
    expect(t.request.read).not.toHaveBeenCalled();
  });

  it.each([
    ['the proxy gives up', async () => proxyGaveUp()],
    ['the line drops', () => Promise.reject(new TypeError('network error'))],
  ])('waits for the recorded result when %s, sending once', async (_name, send) => {
    const t = tracked(send, [
      record({ state: 'running', status_code: null }),
      record({ state: 'running', status_code: null }),
      record({ result: { state: 'passed' } }),
    ]);
    const waiting = vi.fn();
    await expect(runTrackedOperation(t.request, { onWaiting: waiting })).resolves.toEqual({
      state: 'passed',
    });
    expect(t.request.send).toHaveBeenCalledTimes(1);
    expect(new Set(t.asked)).toEqual(new Set(t.sent));
    expect(waiting).toHaveBeenCalled();
  });

  it('delivers a recorded refusal as the refusal it was', async () => {
    const t = tracked(async () => proxyGaveUp(), [
      record({ state: 'running' }),
      record({ status_code: 409, detail: 'no update is offered' }),
    ]);
    const failure = await runTrackedOperation(t.request).catch((e: unknown) => e as OperationFailedError);
    expect(failure).toBeInstanceOf(OperationFailedError);
    const refusal = failure as OperationFailedError;
    expect([refusal.status, refusal.message]).toEqual([409, 'no update is offered']);
  });

  it.each([
    ['an API refusal', async () => json(403, { detail: 'no' }), 403, 1],
    ['a server error the API composed', async () => json(503, { detail: 'later' }), 503, 1],
    ['a refusal from in front of the API', async () => new Response('Invalid host header', { status: 400 }), 400, 3],
  ])('leaves %s standing when there is no record', async (_n, send, status, reads) => {
    const t = tracked(send, [record({ state: 'unknown' })]);
    const failure = await runTrackedOperation(t.request).catch((e: unknown) => e as Refused);
    expect(failure).toBeInstanceOf(Refused);
    expect((failure as Refused).status).toBe(status);
    expect(t.request.read).toHaveBeenCalledTimes(reads);
    expect(t.request.send).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['the proxy fails', async () => proxyGaveUp(), 'the request failed (HTTP 500)'],
    ['the gateway has no backend', async () => new Response(null, { status: 502 }), 'HTTP 502'],
    ['the line drops', () => Promise.reject(new TypeError('offline')), 'the request got no answer'],
    ['a success is cut short', async () => new Response('{"sta', { status: 200 }), 'got no answer'],
  ])(
    'reports unconfirmed when %s and a restarted server knows nothing at the first read',
    async (_name, send, saw) => {
      const t = tracked(send, [record({ state: 'unknown' })]);
      const failure = await runTrackedOperation(t.request).catch((e: unknown) => e as Error);
      expect(failure).toBeInstanceOf(OperationUnconfirmedError);
      expect((failure as Error).message).toContain(saw);
      expect((failure as Error).message).toContain('may have restarted');
      expect(t.request.send).toHaveBeenCalledTimes(1);
      expect(new Set(t.asked)).toEqual(new Set(t.sent));
    },
  );

  it('reports unconfirmed when the record is unreadable first and gone once the server is back', async () => {
    const t = tracked(async () => proxyGaveUp(), [new Error('down'), record({ state: 'unknown' })]);
    await expect(runTrackedOperation(t.request)).rejects.toBeInstanceOf(OperationUnconfirmedError);
    expect(t.request.send).toHaveBeenCalledTimes(1);
  });

  it('ends a restart before the first read and one between later reads the same way', async () => {
    const before = tracked(async () => proxyGaveUp(), [record({ state: 'unknown' })]);
    const later = tracked(async () => proxyGaveUp(), [
      record({ state: 'running' }),
      record({ state: 'running' }),
      record({ state: 'unknown' }),
    ]);
    for (const t of [before, later]) {
      const failure = await runTrackedOperation(t.request).catch((e: unknown) => e as Error);
      expect(failure).toBeInstanceOf(OperationUnconfirmedError);
      expect((failure as Error).message).toContain('may have restarted');
      expect((failure as Error).message).toContain('Check the recorded results');
      expect(t.request.send).toHaveBeenCalledTimes(1);
    }
  });

  it('keeps a busy refusal when the other operation is over by the time it is asked about', async () => {
    const t = tracked(async () => json(409, { detail: 'already running' }), [
      record({ state: 'unknown' }),
      record({ state: 'idle', operation_id: null }),
    ]);
    await expect(runTrackedOperation(t.request)).rejects.toBeInstanceOf(Refused);
  });

  it('keeps an API refusal when the record cannot be read', async () => {
    const t = tracked(async () => json(422, { detail: 'paused' }), [new Error('no')]);
    await expect(runTrackedOperation(t.request)).rejects.toBeInstanceOf(Refused);
  });

  it('reports a refusal the API answered directly as it always was', async () => {
    const t = tracked(async () => json(422, { detail: 'paused' }), [
      record({ status_code: 422, detail: 'paused' }),
    ]);
    await expect(runTrackedOperation(t.request)).rejects.toBeInstanceOf(Refused);
  });

  it('names the failure it saw when nothing can be confirmed', async () => {
    const t = tracked(async () => proxyGaveUp(), [new Error('still down')]);
    await expect(runTrackedOperation(t.request)).rejects.toThrow(
      'the request failed (HTTP 500) and its record could not be read',
    );
  });

  it('follows the operation already running when refused as busy', async () => {
    const t = tracked(async () => json(409, { detail: 'already running' }), [
      record({ state: 'unknown' }),
      record({ state: 'running', operation_id: 'theirs' }),
      record({ operation_id: 'theirs', result: { state: 'failed' } }),
    ]);
    await expect(runTrackedOperation(t.request)).resolves.toEqual({ state: 'failed' });
    expect(t.asked.slice(1)).toEqual([undefined, 'theirs']);
    expect(t.request.send).toHaveBeenCalledTimes(1);
  });

  it('rides out failed reads and gives up only after several in a row', async () => {
    const flaky = tracked(async () => proxyGaveUp(), [
      new Error('a'),
      record({ state: 'running' }),
      new Error('b'),
      new Error('c'),
      record({ state: 'running' }),
      new Error('d'),
      record({ result: { state: 'passed' } }),
    ]);
    await expect(runTrackedOperation(flaky.request)).resolves.toEqual({ state: 'passed' });
    const gone = tracked(async () => proxyGaveUp(), [new Error('still down')]);
    await expect(runTrackedOperation(gone.request)).rejects.toBeInstanceOf(OperationUnconfirmedError);
    expect(gone.request.read).toHaveBeenCalledTimes(3);
  });

  it('says the outcome is unconfirmed when a followed operation disappears', async () => {
    const t = tracked(async () => proxyGaveUp(), [
      record({ state: 'running' }),
      record({ state: 'unknown' }),
    ]);
    await expect(runTrackedOperation(t.request)).rejects.toThrow('may have restarted');
  });

  it('stops following when told to', async () => {
    const controller = new AbortController();
    const read = vi.fn(async () => {
      controller.abort();
      return record({ state: 'running' });
    });
    await expect(followOperation(read, 'x', { signal: controller.signal })).rejects.toThrow(
      'stopped following',
    );
    expect(read).toHaveBeenCalledTimes(1);
  });
});
