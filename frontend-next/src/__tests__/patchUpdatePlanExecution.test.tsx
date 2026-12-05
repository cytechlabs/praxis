// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { toast } from 'sonner';
import PlanPage from '@/pages/patch-update-plans/[id]';
import { PatchUpdateExecutionApiError, type PatchUpdateExecutionDetail } from '@/services/patchExecutionService';

vi.mock('next/head', () => ({ default: () => null }));
vi.mock('next/router', () => {
  const router = { query: { id: '9' }, push: vi.fn(), isReady: true };
  return { useRouter: () => router };
});
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock('@/components/MainLayout', () => ({
  default: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));
const auth = vi.hoisted(() => ({ canWrite: true }));
vi.mock('@/context/AuthContext', () => ({ useAuth: () => ({ canWrite: auth.canWrite, isAdmin: false }) }));
vi.mock('@/context/TimestampPreferencesContext', () => ({
  useFormatTimestamp: () => (value: string | null) => value ?? '-',
}));
vi.mock('@/components/ExportButton', () => ({
  default: ({ label }: { label: string }) => <button type="button">{label}</button>,
}));
vi.mock('@/components/patch/DispatchNextControl', () => ({
  refusalSummary: () => '',
  default: ({ dispatchable, onSettled }: { dispatchable: boolean; onSettled: () => unknown }) => (
    <button type="button" data-dispatchable={String(dispatchable)} onClick={() => onSettled()}>
      dispatch stub
    </button>
  ),
}));
vi.mock('@/components/patch/PlanReboots', () => ({ default: () => <div data-testid="plan-reboots" /> }));
vi.mock('@/components/patch/PlanRollbackSummary', () => ({ default: () => null }));
vi.mock('@/components/patch/RollbackPanel', () => ({
  default: ({ executionId, planRefresh }: { executionId: number | null; planRefresh: () => unknown }) => (
    <button type="button" onClick={() => planRefresh()}>{`rollback ${executionId}`}</button>
  ),
}));
const plans = vi.hoisted(() => ({ getPatchUpdatePlan: vi.fn() }));
vi.mock('@/services/patchUpdatePlanService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchUpdatePlanService')>(
    '@/services/patchUpdatePlanService',
  );
  return { ...actual, ...plans };
});
const runs = vi.hoisted(() => ({
  getLatestExecutionForPlan: vi.fn(),
  startPatchUpdateExecution: vi.fn(),
  pausePatchUpdateExecution: vi.fn(),
  resumePatchUpdateExecution: vi.fn(),
  cancelPatchUpdateExecution: vi.fn(),
}));
vi.mock('@/services/patchExecutionService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchExecutionService')>(
    '@/services/patchExecutionService',
  );
  return { ...actual, ...runs };
});

const plan = (state: string) => ({
  id: 9,
  policy_id: 1,
  name: 'Weekly',
  description: null,
  state,
  scheduled_start_at: null,
  maintenance_window_id: null,
  reboot_window_id: null,
  policy_snapshot: {},
  ring_sequence_snapshot: [],
  request_snapshot: {},
  block_reasons: [],
  created_by: 1,
  archived_at: null,
  archived_by: null,
  archive_reason: null,
  has_lifecycle_history: false,
  can_hard_delete: false,
  can_archive: false,
  created_at: '2026-01-01T00:00:00',
  updated_at: '2026-01-01T00:00:00',
  hosts: [],
  approval: null,
});

const byState = { pending: 0, running: 1, succeeded: 2, failed: 0, skipped: 0, paused: 0, canceled: 0 };

const execution = (over: Partial<PatchUpdateExecutionDetail> = {}) =>
  ({
    id: 4,
    plan_id: 9,
    state: 'running',
    started_at: '2026-01-02T00:00:00',
    completed_at: null,
    max_parallel_per_wave: 3,
    failure_threshold_percent: 25,
    pause_reason: null,
    cancel_reason: null,
    progress: {
      host_count: 3,
      host_counts_by_state: byState,
      selected_package_count: 7,
      package_outcome_counts: { succeeded: 2, failed: 1, skipped: 1, pending: 1, ignored: 0 },
      completed_wave_indexes: [0],
      threshold_pause: {
        code: 'failure_threshold',
        failure_threshold_percent: 25,
        failed_terminal_hosts: 1,
        terminal_hosts: 2,
        failure_percent: 50,
      },
      waves: [{ wave_index: 0, host_count: 3, selected_package_count: 7, host_counts_by_state: byState }],
    },
    hosts: [
      {
        id: 11,
        execution_id: 4,
        plan_host_id: 1,
        system_id_snapshot: 5,
        system_hostname_snapshot: 'web-1',
        wave_index: 0,
        state: 'running',
        selected_package_count: 7,
        skip_reasons: [],
        error_details: {},
        started_at: null,
        completed_at: null,
        created_at: '2026-01-02T00:00:00',
        updated_at: '2026-01-02T00:00:00',
      },
    ],
    ...over,
  }) as unknown as PatchUpdateExecutionDetail;

const panel = () => screen.getByRole('heading', { name: 'Execution' }).closest('section') as HTMLElement;
const button = (name: string) => screen.queryByRole('button', { name });

async function open(planState: string, latest: PatchUpdateExecutionDetail | null) {
  plans.getPatchUpdatePlan.mockResolvedValue(plan(planState));
  if (latest) runs.getLatestExecutionForPlan.mockResolvedValue(latest);
  else runs.getLatestExecutionForPlan.mockRejectedValue(new PatchUpdateExecutionApiError(404, 'none'));
  render(<PlanPage />);
  await waitFor(() => expect(panel().textContent).not.toContain('Loading execution'));
}

beforeEach(() => {
  auth.canWrite = true;
  [...Object.values(runs), ...Object.values(plans)].forEach((fn) => fn.mockReset());
  vi.mocked(toast.success).mockReset();
  vi.mocked(toast.error).mockReset();
});
afterEach(cleanup);

describe('plan execution panel', () => {
  it('offers a start for an approved plan with no execution and reloads after it', async () => {
    await open('approved', null);
    expect(panel().textContent).toContain('No execution started yet for this plan.');
    expect(screen.queryByTestId('plan-reboots')).toBeNull();
    expect(button('rollback null')).toBeTruthy();
    runs.startPatchUpdateExecution.mockResolvedValue({});
    fireEvent.click(screen.getByRole('button', { name: 'Start execution' }));
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Execution started'));
    expect(runs.startPatchUpdateExecution).toHaveBeenCalledWith({ plan_id: 9 });
    expect(runs.getLatestExecutionForPlan).toHaveBeenCalledTimes(2);
    expect(plans.getPatchUpdatePlan).toHaveBeenCalledTimes(2);
  });

  it('explains when execution is not yet available', async () => {
    await open('draft', null);
    expect(panel().textContent).toContain('Execution becomes available once the plan is approved or scheduled.');
    expect(button('Start execution')).toBeNull();
  });

  it('shows progress, the threshold pause, waves, outcomes and hosts of a running execution', async () => {
    await open('approved', execution());
    const text = panel().textContent ?? '';
    expect(text).toContain('max parallel 3 \u00b7 failure threshold 25%');
    expect(text).toContain('Auto-paused: failure threshold exceeded.');
    expect(text).toContain('1 of 2 terminal hosts failed (50% > 25% threshold)');
    expect(text).toContain('Completed waves:wave 0');
    expect(text).toContain('Hosts:running: 1succeeded: 2');
    expect(text).toContain('7 selected packages');
    expect(text).toContain('Package outcomes:succeeded: 2failed: 1skipped: 1pending: 1');
    expect(text).toContain('web-1');
    expect(button('Export reboots')).toBeTruthy();
    expect(button('Pause')).toBeTruthy();
    expect(button('Resume')).toBeNull();
    expect(button('Start execution')).toBeNull();
    expect(screen.getByRole('button', { name: 'dispatch stub' }).getAttribute('data-dispatchable')).toBe('true');
    expect(screen.getByTestId('plan-reboots')).toBeTruthy();
  });

  it.each([
    ['running', 'Pause', 'pausePatchUpdateExecution', 'Execution paused'],
    ['paused', 'Resume', 'resumePatchUpdateExecution', 'Execution resumed'],
    ['paused', 'Cancel', 'cancelPatchUpdateExecution', 'Execution canceled'],
  ] as const)('acts on a %s execution with %s', async (state, name, call, message) => {
    await open('approved', execution({ state }));
    runs[call].mockResolvedValue({});
    fireEvent.click(screen.getByRole('button', { name }));
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith(message));
    expect(runs[call]).toHaveBeenCalledWith(4);
  });

  it('reads both again when a dispatch settles, a rollback changes or Refresh is used', async () => {
    await open('approved', execution());
    fireEvent.click(screen.getByRole('button', { name: 'dispatch stub' }));
    await waitFor(() => expect(plans.getPatchUpdatePlan).toHaveBeenCalledTimes(2));
    fireEvent.click(screen.getByRole('button', { name: 'rollback 4' }));
    await waitFor(() => expect(plans.getPatchUpdatePlan).toHaveBeenCalledTimes(3));
    expect(runs.getLatestExecutionForPlan).toHaveBeenCalledTimes(3);
    fireEvent.click(within(panel()).getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(runs.getLatestExecutionForPlan).toHaveBeenCalledTimes(4));
  });

  it('shows a finished execution to a read-only viewer without exports', async () => {
    auth.canWrite = false;
    const base = execution();
    await open('approved', execution({
      state: 'canceled',
      completed_at: '2026-01-03T00:00:00',
      pause_reason: 'held',
      cancel_reason: 'superseded',
      failure_threshold_percent: null,
      progress: { ...base.progress, threshold_pause: null, completed_wave_indexes: [], package_outcome_counts: {}, waves: [] },
      hosts: [],
    }));
    const text = panel().textContent ?? '';
    expect(text).toContain('Completed 2026-01-03T00:00:00');
    expect(text).toContain('Paused: held');
    expect(text).toContain('Canceled: superseded');
    expect(text).not.toContain('failure threshold');
    expect(text).not.toContain('Completed waves');
    expect(text).not.toContain('Package outcomes');
    expect(screen.getByTestId('patch-execution-exports-rbac-required')).toBeTruthy();
    expect(button('Export reboots')).toBeNull();
    expect(button('Cancel')).toBeNull();
    expect(button('Start execution')).toBeTruthy();
  });

  it('reports a load failure other than a missing execution', async () => {
    plans.getPatchUpdatePlan.mockResolvedValue(plan('approved'));
    runs.getLatestExecutionForPlan.mockRejectedValue(new Error('boom'));
    render(<PlanPage />);
    await waitFor(() => expect(toast.error).toHaveBeenCalledWith('Load execution: boom'));
  });
});
