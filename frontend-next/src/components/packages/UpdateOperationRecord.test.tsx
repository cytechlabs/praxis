// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react';
import UpdateOperationRecord from './UpdateOperationRecord';
import {
  cancelUpdateOperation,
  fetchUpdateOperation,
  reconcileRebootQueue,
  resolveUnresolvedHost,
  runDueReboots,
} from '@/services/packageService';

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
vi.mock('sonner', () => ({
  toast: { success: vi.fn(), info: vi.fn(), error: vi.fn(), warning: vi.fn() },
}));

const mockFetch = fetchUpdateOperation as unknown as ReturnType<typeof vi.fn>;
const mockCancel = cancelUpdateOperation as unknown as ReturnType<typeof vi.fn>;
const mockReboots = runDueReboots as unknown as ReturnType<typeof vi.fn>;

function operationFixture(host: Record<string, unknown> = {}, status = 'action_required') {
  return {
    id: 12,
    requested_username: 'ops',
    created_at: '2026-12-03T10:00:00',
    status,
    request: { system_ids: [7], package_names: ['openssl'], security_only: false, max_parallel: 1 },
    hosts: [
      {
        system_id: 7,
        hostname: 'web-01.example.com',
        status,
        message: null,
        policy: null,
        approval_required: false,
        approval: null,
        maintenance_window: null,
        reboot_window: null,
        reboot_behavior: null,
        plan_id: 31,
        execution_id: 41,
        packages: [
          {
            name: 'openssl',
            installed_version: '3.0.1',
            target_version: '3.0.2',
            update_type: 'security',
            state: 'selected',
            message: null,
            outcome: 'succeeded',
            installed_after: '3.0.2',
          },
        ],
        verification: { status: 'passed', message: 'installed versions match' },
        reboot: {
          state: 'scheduled',
          decision_code: 'required',
          reboot_required: true,
          scheduled_for_at: '2026-12-05T01:00:00',
        },
        reboot_evidence: { value: true, source: 'marker', outcome: 'success', collected_at: null },
        pending_action: { code: 'dispatch_reboot', message: 'A reboot is due. Send it when ready.' },
        ...host,
      },
    ],
  };
}

beforeEach(() => {
  mockFetch.mockReset();
  mockCancel.mockReset();
  mockReboots.mockReset();
});
afterEach(cleanup);

describe('UpdateOperationRecord', () => {
  it('shows outcomes, verification, reboot decision and pending action from one record', async () => {
    mockFetch.mockResolvedValue(operationFixture());
    render(<UpdateOperationRecord operationId={12} />);

    await screen.findByText('web-01.example.com');
    expect(screen.getByText('now 3.0.2')).toBeTruthy();
    expect(screen.getByText('installed versions match')).toBeTruthy();
    expect(screen.getByText('The host reports that it needs a reboot')).toBeTruthy();
    expect(screen.getByText('A reboot is due. Send it when ready.')).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Plan 31' }).getAttribute('href')).toBe(
      '/patch-update-plans/31',
    );
  });

  it('sends a due reboot only after a separate confirmation', async () => {
    mockFetch.mockResolvedValue(operationFixture());
    mockReboots.mockResolvedValue({ succeeded_count: 1, failed_count: 0, not_due_count: 0, no_due: false });
    render(<UpdateOperationRecord operationId={12} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Send due reboots' }));
    expect(mockReboots).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Reboot' }));
    await waitFor(() => expect(mockReboots).toHaveBeenCalledWith(41, 'dispatch-due'));
    await waitFor(() => expect(mockFetch).toHaveBeenCalledTimes(2));
  });

  it('reports unknown reboot evidence as unknown and offers no reboot button', async () => {
    mockFetch.mockResolvedValue(
      operationFixture({
        reboot: null,
        reboot_evidence: { value: null, source: 'marker', outcome: 'timeout', collected_at: null },
        pending_action: { code: 'resolve_reboot_evidence', message: 'Reboot need is unknown.' },
      }),
    );
    render(<UpdateOperationRecord operationId={12} />);

    await screen.findByText('Unknown (timeout)');
    expect(screen.queryByRole('button', { name: 'Send due reboots' })).toBeNull();
  });

  it('cancels pending work after confirmation', async () => {
    mockFetch.mockResolvedValue(operationFixture({ pending_action: null }, 'pending_approval'));
    mockCancel.mockResolvedValue({});
    render(<UpdateOperationRecord operationId={12} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Cancel operation' }));
    expect(mockCancel).not.toHaveBeenCalled();
    const buttons = screen.getAllByRole('button', { name: 'Cancel operation' });
    fireEvent.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(mockCancel).toHaveBeenCalledWith(12));
  });

  it('offers a reconcile, and no send, while the reboot evidence is unknown', async () => {
    mockFetch.mockResolvedValue(
      operationFixture({
        reboot: {
          state: 'pending',
          decision_code: 'reboot_evidence_unknown',
          reboot_required: null,
          scheduled_for_at: null,
        },
        pending_action: { code: 'resolve_reboot_evidence', message: 'Nothing is scheduled.' },
      }),
    );
    (reconcileRebootQueue as unknown as ReturnType<typeof vi.fn>).mockResolvedValue({});
    render(<UpdateOperationRecord operationId={12} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Reconcile reboot queue' }));

    await waitFor(() => expect(reconcileRebootQueue).toHaveBeenCalledWith(41));
    expect(screen.queryByRole('button', { name: 'Send due reboots' })).toBeNull();
  });

  const unresolved = (host: Record<string, unknown> = {}) =>
    operationFixture(
      {
        ...host,
        reboot: null,
        verification: { status: 'not_run' },
        pending_action: { code: 'send_unconfirmed', message: 'Package work is still running.' },
      },
      'running',
    );

  it('lets an administrator resolve a host only with a reason and a stated check', async () => {
    mockFetch.mockResolvedValue(unresolved());
    (resolveUnresolvedHost as unknown as ReturnType<typeof vi.fn>).mockResolvedValue({});
    render(<UpdateOperationRecord operationId={12} isAdmin />);

    const button = await screen.findByRole('button', { name: 'Check and resolve' });
    expect(button.hasAttribute('disabled')).toBe(true);
    fireEvent.change(screen.getByLabelText('Reason'), {
      target: { value: 'the host was rebuilt from its image' },
    });
    expect(button.hasAttribute('disabled')).toBe(true);
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(button);

    await waitFor(() =>
      expect(resolveUnresolvedHost).toHaveBeenCalledWith(
        12,
        7,
        'the host was rebuilt from its image',
        false,
      ),
    );
  });

  it('asks separately that a command which may be queued can no longer arrive', async () => {
    mockFetch.mockResolvedValue(unresolved({ delivery: 'agent', delivery_confirmation_required: true }));
    (resolveUnresolvedHost as unknown as ReturnType<typeof vi.fn>).mockResolvedValue({});
    render(<UpdateOperationRecord operationId={12} isAdmin />);

    const button = await screen.findByRole('button', { name: 'Check and resolve' });
    fireEvent.change(screen.getByLabelText('Reason'), {
      target: { value: 'the broker and agent were restarted' },
    });
    const [checked, unqueued] = screen.getAllByRole('checkbox');
    fireEvent.click(checked);
    expect(button.hasAttribute('disabled')).toBe(true);
    fireEvent.click(unqueued);
    fireEvent.click(button);

    await waitFor(() =>
      expect(resolveUnresolvedHost).toHaveBeenCalledWith(
        12,
        7,
        'the broker and agent were restarted',
        true,
      ),
    );
  });

  it('offers no resolution to anyone but an administrator', async () => {
    mockFetch.mockResolvedValue(unresolved());
    render(<UpdateOperationRecord operationId={12} />);

    await screen.findByText('An administrator can resolve it after checking the host.');
    expect(screen.queryByRole('button', { name: 'Check and resolve' })).toBeNull();
  });
});
