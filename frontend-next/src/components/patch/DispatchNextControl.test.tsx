// @vitest-environment jsdom
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { toast } from 'sonner';
import DispatchNextControl, { refusalSummary } from './DispatchNextControl';
import { OperationUnconfirmedError, trackedOperationTiming } from '@/services/trackedOperation';

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const timing = { ...trackedOperationTiming };
const fetchMock = vi.fn();
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const proxyGaveUp = () => new Response('Internal Server Error', { status: 500 });
const idle = { operation_id: null, state: 'idle' };
const outcome = (over: Record<string, unknown> = {}) => ({
  execution_id: 4,
  wave_index: 0,
  dispatched_count: 1,
  succeeded_count: 1,
  failed_count: 0,
  no_pending: false,
  pause_reason: null,
  finalized_state: 'succeeded',
  ...over,
});

const posts = () => fetchMock.mock.calls.filter(([, init]) => init?.method === 'POST');

/** A backend whose dispatch outlasts the request and is read from its record. */
function slowBackend(result: Record<string, unknown>, { running = false } = {}) {
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  let done = false;
  void held.then(() => {
    done = true;
  });
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') return proxyGaveUp();
    if (!url.includes('operation_id=') && !running) return json(200, idle);
    return json(
      200,
      done
        ? { operation_id: 'o', state: 'finished', status_code: 200, result }
        : { operation_id: 'o', state: 'running' },
    );
  });
  return () => release();
}

const show = (over: Partial<React.ComponentProps<typeof DispatchNextControl>> = {}) => {
  const props = {
    executionId: 4,
    dispatchable: true,
    canWrite: true,
    onSettled: vi.fn(async () => {}),
    reportError: vi.fn(),
    ...over,
  };
  return { props, ...render(<DispatchNextControl {...props} />) };
};

const button = () => screen.getByRole('button', { name: 'Dispatch next batch' });

describe('dispatching a batch that outlasts its request', () => {
  beforeEach(() => {
    Object.assign(trackedOperationTiming, { pollMs: 2, maxFailedReads: 3, arrivalReads: 1 });
    vi.stubGlobal('fetch', fetchMock);
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.clearAllMocks();
    fetchMock.mockReset();
    Object.assign(trackedOperationTiming, timing);
  });

  it('waits, holds its button and reports the success once', async () => {
    const finish = slowBackend(outcome());
    const { props } = show({ canWrite: false });
    fireEvent.click(button());
    await waitFor(() =>
      expect(screen.getByTestId('dispatch-running').textContent).toContain('still running'),
    );
    expect(button()).toHaveProperty('disabled', true);
    fireEvent.click(button());
    expect(props.onSettled).not.toHaveBeenCalled();
    finish();
    await waitFor(() => expect(props.onSettled).toHaveBeenCalledTimes(1));
    expect(toast.success).toHaveBeenCalledWith('Dispatched 1 host(s) - 1 ok, 0 failed.');
    expect(props.reportError).not.toHaveBeenCalled();
    expect(posts()).toHaveLength(1);
    expect(String(posts()[0][0])).toMatch(/\/4\/dispatch-next\?operation_id=[0-9a-f]{32}$/);
    await waitFor(() => expect(screen.queryByTestId('dispatch-running')).toBeNull());
  });

  it('reports a refusal as a failure', async () => {
    slowBackend(outcome({ succeeded_count: 0, failed_count: 1 }))();
    const { props } = show({ canWrite: false });
    fireEvent.click(button());
    await waitFor(() => expect(props.onSettled).toHaveBeenCalled());
    expect(toast.error).toHaveBeenCalledWith('Dispatched 1 host(s) - 0 ok, 1 failed.');
    expect(toast.success).not.toHaveBeenCalled();
  });

  it('follows a dispatch found running without sending one', async () => {
    const finish = slowBackend(outcome(), { running: true });
    const { props } = show();
    await waitFor(() => expect(screen.getByTestId('dispatch-running')).toBeTruthy());
    expect(button()).toHaveProperty('disabled', true);
    finish();
    await waitFor(() => expect(props.onSettled).toHaveBeenCalledTimes(1));
    expect(posts()).toHaveLength(0);
  });

  it('keeps following under StrictMode, which mounts twice', async () => {
    const finish = slowBackend(outcome(), { running: true });
    const onSettled = vi.fn(async () => {});
    render(
      <React.StrictMode>
        <DispatchNextControl
          executionId={4}
          dispatchable
          canWrite
          onSettled={onSettled}
          reportError={vi.fn()}
        />
      </React.StrictMode>,
    );
    await waitFor(() => expect(screen.getByTestId('dispatch-running')).toBeTruthy());
    finish();
    await waitFor(() => expect(onSettled).toHaveBeenCalledTimes(1));
    expect(toast.success).toHaveBeenCalledTimes(1);
  });

  it('keeps showing a running dispatch when the execution stops being dispatchable', async () => {
    const finish = slowBackend(outcome(), { running: true });
    const { props, rerender } = show();
    await waitFor(() => expect(screen.getByTestId('dispatch-running')).toBeTruthy());
    rerender(<DispatchNextControl {...props} dispatchable={false} />);
    expect(screen.queryByRole('button')).toBeNull();
    finish();
    await waitFor(() => expect(props.onSettled).toHaveBeenCalled());
  });

  it.each([
    ['the proxy fails', async () => proxyGaveUp(), 'HTTP 500'],
    ['the line drops', () => Promise.reject(new TypeError('network error')), 'got no answer'],
  ])(
    'reports unconfirmed and reads the execution again when %s and a restart lost the record',
    async (_name, send, saw) => {
      fetchMock.mockImplementation(async (_url: string, init?: RequestInit) =>
        init?.method === 'POST' ? send() : json(200, { operation_id: 'o', state: 'unknown' }),
      );
      const { props } = show({ canWrite: false });
      fireEvent.click(button());
      await waitFor(() => expect(props.onSettled).toHaveBeenCalledTimes(1));
      const [label, error] = (props.reportError as ReturnType<typeof vi.fn>).mock.calls[0];
      expect(label).toBe('Dispatch next');
      expect(error).toBeInstanceOf(OperationUnconfirmedError);
      expect((error as Error).message).toContain(saw);
      expect(toast.success).not.toHaveBeenCalled();
      expect(posts()).toHaveLength(1);
      await waitFor(() => expect(screen.queryByTestId('dispatch-running')).toBeNull());
    },
  );

  it('reports the same when the record disappears while it is being followed', async () => {
    let reads = 0;
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) => {
      if (init?.method === 'POST') return proxyGaveUp();
      reads += 1;
      return json(200, { operation_id: 'o', state: reads < 3 ? 'running' : 'unknown' });
    });
    const { props } = show({ canWrite: false });
    fireEvent.click(button());
    await waitFor(() => expect(props.onSettled).toHaveBeenCalledTimes(1));
    const [, error] = (props.reportError as ReturnType<typeof vi.fn>).mock.calls[0];
    expect(error).toBeInstanceOf(OperationUnconfirmedError);
    expect(posts()).toHaveLength(1);
  });

  it('shows a refusal the API answered as it is', async () => {
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) =>
      init?.method === 'POST'
        ? json(422, { detail: 'the execution is paused' })
        : json(200, { operation_id: 'o', state: 'unknown' }),
    );
    const { props } = show({ canWrite: false });
    fireEvent.click(button());
    await waitFor(() => expect(props.reportError).toHaveBeenCalled());
    const [, error] = (props.reportError as ReturnType<typeof vi.fn>).mock.calls[0];
    expect(error).not.toBeInstanceOf(OperationUnconfirmedError);
    expect((error as Error).message).toContain('the execution is paused');
    expect(posts()).toHaveLength(1);
  });
});

describe('why a host was refused', () => {
  it('names the message and first reason of a refusal before the install', () => {
    expect(
      refusalSummary({
        code: 'candidate_revalidation_failed',
        message: 'nothing was installed',
        failures: [{ blockers: [{ message: 'one file differs' }, { message: 'second' }] }],
      }),
    ).toBe('nothing was installed: one file differs');
  });

  it('says nothing about other failures', () => {
    expect(refusalSummary(null)).toBeNull();
    expect(refusalSummary({ code: 'transport_error', message: 'x' })).toBeNull();
  });
});
