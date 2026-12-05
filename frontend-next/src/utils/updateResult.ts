import type { ApplyUpdatesResult, BulkUpdateResponse } from '@/services/packageService';
import { notifyRebootStatus } from '@/utils/rebootStatus';

interface ToastOptions {
  action?: { label: string; onClick: () => void };
}

export interface UpdateToastApi {
  success: (message: string, options?: ToastOptions) => void;
  info: (message: string, options?: ToastOptions) => void;
  warning: (message: string, options?: ToastOptions) => void;
  error: (message: string, options?: ToastOptions) => void;
}

function recordLink(
  operationId: number | undefined,
  open: (path: string) => void,
): ToastOptions | undefined {
  if (!operationId) return undefined;
  return {
    action: {
      label: 'View operation',
      onClick: () => open(`/package-management/operations/${operationId}`),
    },
  };
}

/**
 * Report what a single-host update did. Only `success` means packages were
 * applied; `error` means the host was handled and failed; anything else is
 * accepted work that is still waiting on something.
 */
export function notifyUpdateResult(
  result: ApplyUpdatesResult,
  toastApi: UpdateToastApi,
  open: (path: string) => void,
): void {
  const link = recordLink(result.operation_id, open);
  if (result.status === 'success') {
    toastApi.success(`Updated ${result.packages_updated} package(s) on ${result.hostname}`, link);
    notifyRebootStatus(result, toastApi);
    if (result.packages_skipped) {
      toastApi.info(`${result.packages_skipped} held package(s) skipped`);
    }
    if (result.pending_action) toastApi.warning(result.pending_action.message, link);
    return;
  }
  if (result.status === 'error') {
    toastApi.error(result.message || `Update failed on ${result.hostname}`, link);
    return;
  }
  const waiting = result.pending_action?.message || result.message || result.status;
  toastApi.info(`${result.hostname}: ${waiting}`, link);
}

/** Report a bulk update as counts, with a link to the per-host record. */
export function notifyBulkUpdateResult(
  result: BulkUpdateResponse,
  toastApi: UpdateToastApi,
  open: (path: string) => void,
): void {
  const parts = [`${result.total_updated} package(s) updated across ${result.total_systems} system(s)`];
  if (result.total_pending > 0) parts.push(`${result.total_pending} system(s) waiting`);
  if (result.total_skipped > 0) parts.push(`${result.total_skipped} held package(s) skipped`);
  if (result.total_errors > 0) parts.push(`${result.total_errors} system(s) had errors`);
  const message = parts.join(', ');
  const link = recordLink(result.operation_id, open);
  if (result.total_errors > 0) toastApi.error(message, link);
  else if (result.total_pending > 0) toastApi.info(message, link);
  else toastApi.success(message, link);
}
