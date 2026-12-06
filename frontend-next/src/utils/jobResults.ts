import type { JobResultEntry } from '@/services/jobService';

/**
 * Presentation for a job run's per-system results.
 *
 * The API decodes the stored result payload before returning it, so both views
 * receive a `JobResultEntry[]` or `null` and neither parses JSON.
 */

// Older runs recorded a host not started because of a cancel as "skipped" with
// this exact message, and a busy host as `already_running`.
const LEGACY_CANCEL_MESSAGE = 'Cancelled before execution';

type HostOutcome = 'succeeded' | 'failed' | 'skipped' | 'not_run';

function hostOutcome(entry: JobResultEntry): HostOutcome {
  const status = entry.result?.status;
  if (status === 'cancelled') return 'not_run';
  if (status === 'skipped' && entry.result?.message === LEGACY_CANCEL_MESSAGE) return 'not_run';
  if (status === 'skipped' || status === 'maintenance_skipped' || status === 'already_running') {
    return 'skipped';
  }
  return status === 'success' ? 'succeeded' : 'failed';
}

/** What a successful host did, by job type; unknown types just say "succeeded". */
function successVerb(jobType?: string): string {
  if (jobType === 'update' || jobType === 'security_update') return 'updated';
  if (jobType === 'package_scan' || jobType === 'audit') return 'scanned';
  return 'succeeded';
}

/** Compact cell text for a run's results; a run with no results reads as a dash.
 *  Only successful hosts count as updated/scanned; failed, skipped and not-run
 *  hosts are named separately so a partial run never reads as a clean one. */
export function summarizeJobResult(result: JobResultEntry[] | null, jobType?: string): string {
  if (!result) return '-';
  const counts: Record<HostOutcome, number> = { succeeded: 0, failed: 0, skipped: 0, not_run: 0 };
  result.forEach((entry) => {
    counts[hostOutcome(entry)] += 1;
  });
  const verb = successVerb(jobType);
  if (counts.succeeded === result.length) return `${result.length} systems ${verb}`;
  const parts = [`${counts.succeeded} of ${result.length} systems ${verb}`];
  if (counts.failed > 0) parts.push(`${counts.failed} failed`);
  if (counts.skipped > 0) parts.push(`${counts.skipped} skipped`);
  if (counts.not_run > 0) parts.push(`${counts.not_run} not run`);
  return parts.join(', ');
}

/** Expanded detail text, or null when the run recorded no results. */
export function formatJobResultDetail(result: JobResultEntry[] | null): string | null {
  if (!result) return null;
  return JSON.stringify(result, null, 2);
}
