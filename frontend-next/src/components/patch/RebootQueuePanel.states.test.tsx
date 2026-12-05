// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { toast } from 'sonner';
import RebootQueuePanel from './RebootQueuePanel';
import type { RebootBatch, RebootQueueRead, RebootRow } from '@/services/patchExecutionService';

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }));
vi.mock('@/context/TimestampPreferencesContext', () => ({
  useFormatTimestamp: () => (value: string | null) => value ?? '-',
}));
const api = vi.hoisted(() => ({
  getExecutionRebootQueue: vi.fn(),
  getRebootWorkerHealth: vi.fn(),
  reconcileExecutionReboots: vi.fn(),
  runRebootRowAction: vi.fn(),
  setRebootBatch: vi.fn(),
}));
vi.mock('@/services/patchExecutionService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchExecutionService')>(
    '@/services/patchExecutionService',
  );
  return { ...actual, ...api };
});

const row: RebootRow = {
  id: 3,
  execution_id: 4,
  system_id_snapshot: null,
  system_hostname_snapshot: null,
  wave_index: 2,
  state: 'failed',
  reboot_policy_snapshot: 'always',
  reboot_required_fact: null,
  decision_code: 'policy_always',
  decision_details: {},
  scheduled_for_at: null,
  started_at: '2026-01-05T02:00:00Z',
  completed_at: null,
  transport_kind: 'ssh',
  command_snapshot: 'systemctl reboot',
  exit_signal_kind: null,
  dispatch_details: {},
  verified_at: null,
  verification_details: {},
  attempt_count: 1,
  verification_attempt_count: 2,
  next_verification_at: null,
  verification_deadline_at: null,
  hold: null,
  acknowledgement: { reason: 'looking', actor_username: null, at: '2026-01-05T03:00:00Z' },
  history: [
    { event: 'sent', at: '2026-01-05T02:00:00Z', old_state: 'scheduled', new_state: 'rebooting', actor_username: 'ops', reason: 'due' },
    { event: 'checked', at: '2026-01-05T02:00:00Z', old_state: 'rebooting', new_state: 'rebooting' },
  ],
  available_actions: [],
};

const queue = (rows: RebootRow[], batch: RebootQueueRead['batch']): RebootQueueRead => ({
  execution_id: 4,
  execution_state: 'succeeded',
  plan_id: 9,
  summary: { row_count: rows.length, state_counts: {}, decision_counts: {}, reconciliation: null },
  rows,
  batch,
});

const batch = (over: Partial<RebootBatch>): RebootBatch => ({
  state: 'active',
  source: null,
  reason: null,
  actor_username: null,
  changed_at: null,
  threshold: null,
  ...over,
});
const section = () => screen.getByRole('region', { name: 'Reboots' }).textContent ?? '';
const mount = (canWrite: boolean, onChanged = vi.fn()) =>
  render(<RebootQueuePanel executionId={4} canWrite={canWrite} onChanged={onChanged} reportError={vi.fn()} />);

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset());
  api.getRebootWorkerHealth.mockRejectedValue(new Error('unavailable'));
});
afterEach(cleanup);

describe('reboot queue panel states', () => {
  it('reports an unreadable queue and worker', async () => {
    api.getExecutionRebootQueue.mockRejectedValue(new Error('down'));
    mount(true);
    expect((await screen.findByRole('alert')).textContent).toBe('The reboot queue could not be read.');
    expect(section()).toContain('Reboot worker status could not be read.');
    expect(screen.queryByRole('button', { name: /queue/ })).toBeNull();
  });

  it('offers only initialization for an empty queue', async () => {
    api.getExecutionRebootQueue.mockResolvedValue(queue([], batch({})));
    api.reconcileExecutionReboots.mockResolvedValue({});
    const onChanged = vi.fn();
    mount(true, onChanged);
    fireEvent.click(await screen.findByRole('button', { name: 'Initialize queue' }));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
    expect(toast.success).toHaveBeenCalledWith('Reboot queue reconciled');
    expect(section()).toContain('No reboot is queued for this execution.');
    expect(screen.queryByRole('button', { name: 'Pause reboots' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Cancel reboots' })).toBeNull();
  });

  it('shows a paused batch, a removed host and its history to a read-only viewer', async () => {
    api.getExecutionRebootQueue.mockResolvedValue(
      queue([row], batch({ state: 'paused', source: 'threshold', reason: 'too many', changed_at: '2026-01-05T04:00:00Z' })),
    );
    mount(false);
    await screen.findByText('system removed');
    expect(section()).toContain('the failure threshold was exceeded. too many (2026-01-05T04:00:00Z)');
    expect(section()).toContain('Acknowledged by an operator: looking');
    expect(section()).toContain('Not recorded over ssh');
    expect(section()).toContain('(scheduled to rebooting) by ops: due');
    expect(section()).toContain('Reboot controls require the admin or maintainer role.');
    expect(screen.queryByRole('button', { name: 'Resume reboots' })).toBeNull();
  });

  it('resumes a batch paused by a person through the reason dialog', async () => {
    api.getExecutionRebootQueue.mockResolvedValue(queue([row], batch({ state: 'paused', actor_username: 'sam' })));
    api.setRebootBatch.mockResolvedValue({});
    mount(true);
    await screen.findByText('system removed');
    expect(section()).toContain('Reboots paused by sam.');
    fireEvent.click(screen.getByRole('button', { name: 'Resume reboots' }));
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: ' fixed ' } });
    const confirm = screen.getAllByRole('button', { name: 'Resume reboots' });
    fireEvent.click(confirm[confirm.length - 1]);
    await waitFor(() => expect(api.setRebootBatch).toHaveBeenCalledWith(4, 'resume', 'fixed'));
    expect(toast.success).toHaveBeenCalledWith('Resume reboots: done');
  });
});
