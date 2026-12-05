// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import UpdateOperationRecord from './UpdateOperationRecord';
import { fetchUpdateOperation, runDueReboots } from '@/services/packageService';

vi.mock('@/services/packageService', () => ({
  cancelUpdateOperation: vi.fn(),
  fetchUpdateOperation: vi.fn(),
  reconcileRebootQueue: vi.fn(),
  resolveUnresolvedHost: vi.fn(),
  runDueReboots: vi.fn(),
}));
vi.mock('@/context/TimestampPreferencesContext', () => ({
  useFormatTimestamp: () => (value: string) => value,
}));
vi.mock('sonner', () => ({ toast: { success: vi.fn(), info: vi.fn(), error: vi.fn(), warning: vi.fn() } }));

const fetchRecord = vi.mocked(fetchUpdateOperation);

const record = (host: Record<string, unknown>) =>
  ({
    id: 12,
    requested_username: null,
    created_at: '2026-12-03T10:00:00',
    status: 'completed',
    request: { system_ids: [7], package_names: [], security_only: false, max_parallel: 1 },
    hosts: [
      {
        system_id: 7,
        hostname: 'web-01',
        status: 'succeeded',
        message: 'host note',
        policy: null,
        approval_required: false,
        approval: null,
        maintenance_window: null,
        reboot_window: null,
        reboot_behavior: null,
        plan_id: null,
        execution_id: null,
        packages: [],
        verification: { status: 'pending', message: null },
        reboot: null,
        reboot_evidence: null,
        pending_action: null,
        ...host,
      },
    ],
  }) as unknown as Awaited<ReturnType<typeof fetchUpdateOperation>>;

const host = () => screen.getByRole('region', { name: 'web-01' });

beforeEach(() => {
  fetchRecord.mockReset();
  vi.mocked(runDueReboots).mockReset();
});
afterEach(cleanup);

describe('update operation host record states', () => {
  it('shows a host with no plan, decision, evidence or pending action', async () => {
    fetchRecord.mockResolvedValue(record({}));
    render(<UpdateOperationRecord operationId={12} />);
    await screen.findByText('host note');
    expect(host().textContent).toContain('No decision yet');
    expect(host().textContent).toContain('Not collected');
    expect(host().textContent).toContain('Governance');
    expect(host().textContent).not.toContain('Pending action');
    expect(host().textContent).not.toContain('Approval request');
    expect(host().querySelector('a')).toBeNull();
  });

  it('shows an approval, a negative reboot report and a decision without a schedule', async () => {
    fetchRecord.mockResolvedValue(
      record({
        approval: { status: 'pending' },
        reboot: { state: 'not_required', decision_code: 'not_required', reboot_required: false, scheduled_for_at: null },
        reboot_evidence: { value: false, source: 'marker', outcome: 'success', collected_at: null },
      }),
    );
    render(<UpdateOperationRecord operationId={12} />);
    await screen.findByText('The host reports that no reboot is needed');
    expect(host().textContent).toContain('Approval request');
    expect(host().textContent).not.toContain('scheduled ');
  });

  it('offers verification for sent reboots and links to the plan controls', async () => {
    fetchRecord.mockResolvedValue(
      record({
        plan_id: 31,
        execution_id: 41,
        reboot: { state: 'rebooting', decision_code: 'required', reboot_required: true, scheduled_for_at: null },
        pending_action: { code: 'verify_reboot', message: 'Waiting for the host.' },
      }),
    );
    vi.mocked(runDueReboots).mockResolvedValue({ succeeded_count: 1, failed_count: 0, no_due: false } as never);
    render(<UpdateOperationRecord operationId={12} />);
    expect((await screen.findByRole('link', { name: 'Open reboot controls' })).getAttribute('href')).toBe('/patch-update-plans/31');
    fireEvent.click(screen.getByRole('button', { name: 'Verify reboots' }));
    fireEvent.click(screen.getByRole('button', { name: 'Verify now' }));
    await waitFor(() => expect(runDueReboots).toHaveBeenCalledWith(41, 'verify-due'));
  });

  it('offers no reboot or reconcile control without an execution', async () => {
    fetchRecord.mockResolvedValue(record({ pending_action: { code: 'dispatch_reboot', message: 'Due.' } }));
    render(<UpdateOperationRecord operationId={12} />);
    await screen.findByText('Due.');
    expect(screen.queryByRole('button', { name: /reboot|Reconcile/i })).toBeNull();
  });
});
