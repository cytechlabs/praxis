/**
 * Wording for one row of an execution's reboot queue.
 */
import type { RebootRow } from '@/services/patchExecutionService';
import { humanizeStatus } from '@/utils/humanize';

interface Evidence {
  outcome?: string;
  value?: boolean | null;
}

/** What the host said about needing the reboot. An unanswered check is never
 * worded as "no reboot needed". */
export function rebootEvidenceText(row: RebootRow): string {
  const evidence = row.decision_details?.reboot_evidence as Evidence | undefined;
  if (!evidence?.outcome) {
    return row.reboot_policy_snapshot === 'always'
      ? 'The policy reboots every host'
      : 'No evidence collected';
  }
  if (evidence.outcome === 'success' && evidence.value === true) {
    return 'The host reports that it needs a reboot';
  }
  if (evidence.outcome === 'success' && evidence.value === false) {
    return 'The host reports that no reboot is needed';
  }
  return `Unknown (${evidence.outcome.replace(/_/g, ' ')})`;
}

const text = (value: unknown): string | null =>
  typeof value === 'string' && value ? value : null;

/** What happened to the reboot so far, or what it is waiting for. */
export function rebootResultText(row: RebootRow): string {
  const verification = row.verification_details ?? {};
  const reason = text(verification.reason);
  const unrecorded =
    verification.dispatch_result === 'not_recorded'
      ? ' The result of the send was never recorded.'
      : '';
  switch (row.state) {
    case 'scheduled':
    case 'pending': {
      if (row.hold) return `Not sent: ${row.hold.message}`;
      const scheduling = row.decision_details?.scheduling as { outcome?: string } | undefined;
      if (row.state === 'pending' && scheduling?.outcome) {
        return `Not scheduled: ${humanizeStatus(scheduling.outcome)}`;
      }
      return row.state === 'scheduled' ? 'Waiting for its time' : 'Not scheduled';
    }
    case 'rebooting':
    case 'verifying':
      return `${
        reason
          ? `Waiting for the host. Last check: ${humanizeStatus(reason)}.`
          : 'Waiting for the host.'
      }${unrecorded}`;
    case 'healthy':
      return reason ? `Verified: ${humanizeStatus(reason)}` : 'Verified';
    case 'failed': {
      if (reason) return `Verification failed: ${humanizeStatus(reason)}.${unrecorded}`;
      const cause = text(row.dispatch_details?.error) ?? row.exit_signal_kind;
      return cause ? `Send failed: ${humanizeStatus(cause)}` : 'Failed';
    }
    default:
      return '-';
  }
}

/** A `datetime-local` value read as UTC, or `null` when it is incomplete. */
export function rescheduleInstant(value: string): string | null {
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})(:\d{2})?$/.exec(value);
  if (!match) return null;
  const instant = `${match[1]}${match[2] ?? ':00'}Z`;
  return Number.isNaN(Date.parse(instant)) ? null : instant;
}
