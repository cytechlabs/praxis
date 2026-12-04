// @vitest-environment jsdom
/** PRA-407: the reboot queue panel offers only what the backend reports. */
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { toast } from 'sonner';
import RebootQueuePanel from './RebootQueuePanel';
import { rebootEvidenceText, rebootResultText, rescheduleInstant } from '@/utils/rebootQueue';
import type { RebootRow } from '@/services/patchExecutionService';

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }));

const row = (over: Partial<RebootRow> = {}): RebootRow => ({
  id: 7,
  execution_id: 4,
  system_id_snapshot: 12,
  system_hostname_snapshot: 'web-1',
  wave_index: 0,
  state: 'scheduled',
  reboot_policy_snapshot: 'always',
  reboot_required_fact: null,
  decision_code: 'policy_always',
  decision_details: {},
  scheduled_for_at: '2026-01-05T02:00:00Z',
  started_at: null,
  completed_at: null,
  transport_kind: null,
  command_snapshot: null,
  exit_signal_kind: null,
  dispatch_details: {},
  verified_at: null,
  verification_details: {},
  attempt_count: 0,
  verification_attempt_count: 0,
  next_verification_at: null,
  verification_deadline_at: null,
  hold: { code: 'reboot_window_closed', message: 'the reboot window is closed' },
  acknowledgement: null,
  history: [],
  available_actions: ['dispatch', 'reschedule', 'skip'],
  ...over,
});

const queue = (rows: RebootRow[], batch: Record<string, unknown> = { state: 'active' }) => ({
  execution_id: 4,
  execution_state: 'succeeded',
  plan_id: 9,
  summary: { row_count: rows.length, state_counts: {}, decision_counts: {}, reconciliation: null },
  rows,
  batch,
});

const worker = (healthy: boolean) => ({
  healthy,
  checked_at: '2026-01-05T01:00:00Z',
  sweep_interval_seconds: 30,
  verify_grace_seconds: 60,
  verify_timeout_seconds: 900,
  sweep: {
    last_started_at: null,
    last_succeeded_at: null,
    last_failed_at: null,
    last_error: healthy ? null : 'RuntimeError during a sweep',
    consecutive_failures: healthy ? 0 : 3,
  },
  row_failures: {
    last_started_at: null,
    last_succeeded_at: null,
    last_failed_at: null,
    last_error: null,
    consecutive_failures: 0,
  },
  backlog: {
    due: 1,
    overdue: 1,
    held: 1,
    oldest_due_at: null,
    rebooting: 0,
    verification_due: 0,
    failed: 0,
    awaiting_evidence: 0,
    paused_batches: 0,
  },
});

const fetchMock = vi.fn();
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const posts = () => fetchMock.mock.calls.filter(([, init]) => init?.method === 'POST');

let current = queue([row()]);
let healthy = true;
let postReply: () => Response = () => json(200, {});

beforeEach(() => {
  current = queue([row()]);
  healthy = true;
  postReply = () => json(200, { action: 'x', reboot_id: 7, state: 'skipped', hold: null, queue: current });
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    if (init?.method === 'POST') return postReply();
    if (url.endsWith('/reboots/automation')) return json(200, worker(healthy));
    return json(200, current);
  });
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const panel = (canWrite = true) =>
  render(<RebootQueuePanel executionId={4} canWrite={canWrite} reportError={vi.fn()} />);

describe('RebootQueuePanel', () => {
  it('shows the worker, the host, why it waits and the offered controls', async () => {
    healthy = false;
    panel();
    expect(await screen.findByText('web-1')).toBeTruthy();
    const health = screen.getByTestId('reboot-worker-health');
    expect(within(health).getByText('Not sweeping')).toBeTruthy();
    expect(health.textContent).toContain('RuntimeError during a sweep');
    expect(screen.getByText('Not sent: the reboot window is closed')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Send now' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Reset' })).toBeNull();
  });

  it('offers no control to a viewer who may not write', async () => {
    panel(false);
    expect(await screen.findByText('web-1')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Skip' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Pause reboots' })).toBeNull();
    expect(screen.getByText('Reboot controls require the admin or maintainer role.')).toBeTruthy();
  });

  it('sends an override only with a reason', async () => {
    panel();
    fireEvent.click(await screen.findByRole('button', { name: 'Skip' }));
    const dialog = screen.getByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Skip' }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText('Reason'), { target: { value: '  retiring  ' } });
    fireEvent.click(submit);
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(posts()[0][0]).toBe('/api/backend/patch/update-executions/4/reboots/7/skip');
    expect(JSON.parse(posts()[0][1].body)).toEqual({ reason: 'retiring' });
  });

  it('reports a held send as not sent', async () => {
    postReply = () =>
      json(200, {
        action: 'dispatch',
        reboot_id: 7,
        state: 'scheduled',
        hold: { code: 'reboot_window_closed', message: 'the reboot window is closed' },
        queue: current,
      });
    panel();
    fireEvent.click(await screen.findByRole('button', { name: 'Send now' }));
    const dialog = screen.getByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Reason'), { target: { value: 'urgent' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Send now' }));
    await waitFor(() =>
      expect(toast.warning).toHaveBeenCalledWith('Not sent: the reboot window is closed'),
    );
    expect(toast.success).not.toHaveBeenCalled();
  });

  it('reschedules to a time read as UTC', async () => {
    panel();
    fireEvent.click(await screen.findByRole('button', { name: 'Reschedule' }));
    const dialog = screen.getByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('New send time (UTC)'), {
      target: { value: '2026-01-06T03:30' },
    });
    fireEvent.change(within(dialog).getByLabelText('Reason'), { target: { value: 'later' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Reschedule' }));
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(JSON.parse(posts()[0][1].body)).toEqual({
      reason: 'later',
      scheduled_for_at: '2026-01-06T03:30:00Z',
    });
  });

  it('maps a verification control to its route', async () => {
    current = queue([
      row({ state: 'failed', hold: null, available_actions: ['retry_verification'] }),
    ]);
    panel();
    fireEvent.click(await screen.findByRole('button', { name: 'Retry verification' }));
    const dialog = screen.getByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Reason'), { target: { value: 'back now' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Retry verification' }));
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(posts()[0][0]).toBe('/api/backend/patch/update-executions/4/reboots/7/retry-verification');
  });

  it('shows an automatic pause and offers to resume', async () => {
    current = queue([row()], {
      state: 'paused',
      source: 'threshold',
      reason: '1 of 2 reboots failed',
      changed_at: null,
    });
    panel();
    expect(await screen.findByText(/paused automatically/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Pause reboots' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Resume reboots' }));
    const dialog = screen.getByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Reason'), { target: { value: 'fixed' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Resume reboots' }));
    await waitFor(() => expect(posts()).toHaveLength(1));
    expect(posts()[0][0]).toBe('/api/backend/patch/update-executions/4/reboots/resume');
  });
});

describe('reboot queue wording', () => {
  it('never words an unanswered check as no reboot needed', () => {
    const unknown = row({
      reboot_policy_snapshot: 'if_required',
      decision_details: { reboot_evidence: { outcome: 'timeout', value: null } },
    });
    expect(rebootEvidenceText(unknown)).toBe('Unknown (timeout)');
  });

  it('says when a send result was never recorded', () => {
    const lost = row({
      state: 'failed',
      verification_details: { reason: 'no_reboot_evidence', dispatch_result: 'not_recorded' },
    });
    expect(rebootResultText(lost)).toContain('never recorded');
  });

  it('reads a local datetime value as UTC and refuses a partial one', () => {
    expect(rescheduleInstant('2026-01-06T03:30')).toBe('2026-01-06T03:30:00Z');
    expect(rescheduleInstant('2026-01-06')).toBeNull();
    expect(rescheduleInstant('')).toBeNull();
  });
});
