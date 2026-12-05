import { describe, it, expect, vi } from 'vitest';
import { notifyBulkUpdateResult, notifyUpdateResult } from './updateResult';
import type { ApplyUpdatesResult } from '@/services/packageService';

const toastApi = () => ({ success: vi.fn(), info: vi.fn(), warning: vi.fn(), error: vi.fn() });

const base: ApplyUpdatesResult = {
  system_id: 7,
  hostname: 'web-01.example.com',
  status: 'success',
  packages_updated: 2,
  operation_id: 12,
};

describe('notifyUpdateResult', () => {
  it('never reports waiting work as applied, and links to its record', () => {
    const toast = toastApi();
    const open = vi.fn();
    notifyUpdateResult(
      {
        ...base,
        status: 'pending_approval',
        packages_updated: 0,
        pending_action: { code: 'pending_approval', message: 'Waiting for approval' },
      },
      toast,
      open,
    );
    expect(toast.success).not.toHaveBeenCalled();
    expect(toast.info.mock.calls[0][0]).toBe('web-01.example.com: Waiting for approval');
    toast.info.mock.calls[0][1].action.onClick();
    expect(open).toHaveBeenCalledWith('/package-management/operations/12');
  });

  it('reports applied packages together with the action still required', () => {
    const toast = toastApi();
    notifyUpdateResult(
      { ...base, pending_action: { code: 'dispatch_reboot', message: 'A reboot is due' } },
      toast,
      vi.fn(),
    );
    expect(toast.success.mock.calls[0][0]).toContain('Updated 2 package(s)');
    expect(toast.warning.mock.calls.map((c) => c[0])).toContain('A reboot is due');
  });

  it('reports a failed host as an error', () => {
    const toast = toastApi();
    notifyUpdateResult({ ...base, status: 'error', message: 'apt failed' }, toast, vi.fn());
    expect(toast.error.mock.calls[0][0]).toBe('apt failed');
    expect(toast.success).not.toHaveBeenCalled();
  });
});

describe('notifyBulkUpdateResult', () => {
  it('counts waiting systems separately from updated ones', () => {
    const toast = toastApi();
    notifyBulkUpdateResult(
      {
        total_systems: 3,
        total_updated: 4,
        total_skipped: 0,
        total_errors: 0,
        total_pending: 2,
        operation_id: 12,
        results: [],
      },
      toast,
      vi.fn(),
    );
    expect(toast.success).not.toHaveBeenCalled();
    expect(toast.info.mock.calls[0][0]).toContain('2 system(s) waiting');
  });
});
