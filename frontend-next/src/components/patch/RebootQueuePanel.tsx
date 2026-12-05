/**
 * The reboot queue of one execution: what the background worker is doing, what
 * each host's reboot waits for, and the operator controls that fit it.
 *
 * Which controls fit a row is reported by the backend, which also decides
 * whether a caller may use them and whether a requested reboot may be sent.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { toast } from 'sonner';
import { Badge, Button, Modal, StatusBadge } from '@/components/ui';
import { useFormatTimestamp } from '@/context/TimestampPreferencesContext';
import RebootReconciliationWarning from '@/components/patch/RebootReconciliationWarning';
import {
  getExecutionRebootQueue,
  getRebootWorkerHealth,
  type RebootQueueRead,
  type RebootRow,
  type RebootRowAction,
  type RebootWorkerHealth,
  reconcileExecutionReboots,
  runRebootRowAction,
  setRebootBatch,
} from '@/services/patchExecutionService';
import { humanizeStatus } from '@/utils/humanize';
import {
  rebootEvidenceText,
  rebootResultText,
  rescheduleInstant,
} from '@/utils/rebootQueue';

const REFRESH_MS = 15000;
const REASON_MAX = 500;

type BatchChange = 'pause' | 'resume' | 'cancel';
type Control = RebootRowAction | BatchChange;

interface ControlText {
  label: string;
  explain: string;
  reasonRequired: boolean;
  destructive?: boolean;
}

const CONTROLS: Record<Control, ControlText> = {
  dispatch: {
    label: 'Send now',
    explain:
      'Reboots the host now instead of at its scheduled time. The reboot window must be open and every other send check still applies.',
    reasonRequired: true,
    destructive: true,
  },
  skip: {
    label: 'Skip',
    explain:
      'This reboot will not be sent. Later rollout waves no longer wait for it. This cannot be undone for this run.',
    reasonRequired: true,
    destructive: true,
  },
  reschedule: {
    label: 'Reschedule',
    explain: 'Moves the send to a later time at which the reboot window is open.',
    reasonRequired: true,
  },
  verify: {
    label: 'Verify now',
    explain: 'Asks the host now whether it came back from the reboot. Nothing is sent to reboot it.',
    reasonRequired: false,
  },
  retry_verification: {
    label: 'Retry verification',
    explain:
      'Puts the failed reboot back under verification, to be judged from what the host reports. Nothing is sent to reboot it.',
    reasonRequired: true,
  },
  reset: {
    label: 'Reset',
    explain:
      'Queues the failed reboot again, due at once if its window is open. If it was sent, the host is read first and the reset is refused unless it shows that it never rebooted.',
    reasonRequired: true,
    destructive: true,
  },
  recheck_evidence: {
    label: 'Re-check evidence',
    explain: 'Asks the host again whether it needs the reboot. Only a clear answer changes anything.',
    reasonRequired: false,
  },
  acknowledge: {
    label: 'Acknowledge',
    explain:
      'Records that you have seen this and are handling it. The state does not change and later waves keep waiting.',
    reasonRequired: true,
  },
  pause: {
    label: 'Pause reboots',
    explain: 'No further reboot of this execution is sent until it is resumed. Verification continues.',
    reasonRequired: true,
  },
  resume: {
    label: 'Resume reboots',
    explain:
      'Pending reboots may be sent again. Results recorded so far no longer count against the failure threshold; a later send or verification does.',
    reasonRequired: true,
  },
  cancel: {
    label: 'Cancel reboots',
    explain:
      'Every reboot of this execution that has not been sent is skipped, and later waves do not run. This cannot be undone.',
    reasonRequired: true,
    destructive: true,
  },
};

interface Pending {
  control: Control;
  row?: RebootRow;
}

interface ControlDialogProps {
  pending: Pending;
  busy: boolean;
  onClose: () => void;
  onSubmit: (reason: string, scheduledFor: string | null) => void;
}

const ControlDialog: React.FC<ControlDialogProps> = ({ pending, busy, onClose, onSubmit }) => {
  const text = CONTROLS[pending.control];
  const [reason, setReason] = useState('');
  const [when, setWhen] = useState('');
  const rescheduling = pending.control === 'reschedule';
  const instant = rescheduling ? rescheduleInstant(when) : null;
  const ready =
    (!text.reasonRequired || reason.trim().length > 0) && (!rescheduling || instant !== null);
  const title = pending.row
    ? `${text.label}: ${pending.row.system_hostname_snapshot ?? `host ${pending.row.id}`}`
    : text.label;
  return (
    <Modal open onClose={onClose} title={title} maxWidth="max-w-md">
      <form
        className="space-y-3 text-sm"
        onSubmit={(event) => {
          event.preventDefault();
          if (ready && !busy) onSubmit(reason.trim(), instant);
        }}
      >
        <p className="text-content-muted">{text.explain}</p>
        {rescheduling && (
          <label className="block text-content">
            New send time (UTC)
            <input
              type="datetime-local"
              className="mt-1 w-full rounded border border-border bg-surface p-2 text-content"
              value={when}
              onChange={(event) => setWhen(event.target.value)}
            />
          </label>
        )}
        <label className="block text-content">
          {text.reasonRequired ? 'Reason' : 'Reason (optional)'}
          <textarea
            className="mt-1 w-full rounded border border-border bg-surface p-2 text-content"
            rows={3}
            maxLength={REASON_MAX}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
          />
        </label>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose} disabled={busy}>
            Close
          </Button>
          <Button
            type="submit"
            variant={text.destructive ? 'danger' : 'primary'}
            disabled={!ready}
            loading={busy}
          >
            {text.label}
          </Button>
        </div>
      </form>
    </Modal>
  );
};

const WorkerHealth: React.FC<{ health: RebootWorkerHealth | null }> = ({ health }) => {
  const formatTimestamp = useFormatTimestamp();
  if (!health) {
    return <p className="text-content-muted">Reboot worker status could not be read.</p>;
  }
  const { backlog, sweep, row_failures: rows } = health;
  const counts: Array<[string, number]> = [
    ['due', backlog.due],
    ['overdue', backlog.overdue],
    ['held', backlog.held],
    ['awaiting verification', backlog.rebooting],
    ['failed', backlog.failed],
    ['awaiting evidence', backlog.awaiting_evidence],
    ['paused batches', backlog.paused_batches],
  ];
  return (
    <div
      data-testid="reboot-worker-health"
      className={`rounded-md border p-2 ${
        health.healthy ? 'border-praxis-border' : 'border-warning/40 bg-warning/10'
      }`}
      role="status"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-content">Reboot worker</span>
        <Badge variant={health.healthy ? 'success' : 'warning'}>
          {health.healthy ? 'Sweeping' : 'Not sweeping'}
        </Badge>
        <span className="text-content-muted">
          Last successful sweep:{' '}
          {sweep.last_succeeded_at ? formatTimestamp(sweep.last_succeeded_at) : 'never'}
        </span>
      </div>
      {!health.healthy && (
        <p className="mt-1 text-content">
          Due reboots are not being sent or verified on their own.
          {sweep.last_error ? ` Last error: ${sweep.last_error}.` : ''}
        </p>
      )}
      {rows.consecutive_failures > 0 && rows.last_error && (
        <p className="mt-1 text-content">
          Recent error on a reboot: {rows.last_error}
          {rows.last_failed_at ? ` at ${formatTimestamp(rows.last_failed_at)}` : ''}.
        </p>
      )}
      <p className="mt-1 text-content-muted">
        Across your hosts: {counts.map(([label, n]) => `${n} ${label}`).join(', ')}.
      </p>
    </div>
  );
};

const RowDetails: React.FC<{ row: RebootRow }> = ({ row }) => {
  const formatTimestamp = useFormatTimestamp();
  const times: Array<[string, string | null]> = [
    ['Sent', row.started_at],
    ['Next verification', row.next_verification_at],
    ['Verification deadline', row.verification_deadline_at],
    ['Verified', row.verified_at],
    ['Completed', row.completed_at],
  ];
  return (
    <details>
      <summary className="cursor-pointer text-content-muted">Details</summary>
      <dl className="mt-1 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5">
        {times
          .filter(([, value]) => value)
          .map(([label, value]) => (
            <React.Fragment key={label}>
              <dt className="text-content-subtle">{label}</dt>
              <dd>{formatTimestamp(value)}</dd>
            </React.Fragment>
          ))}
        {row.command_snapshot && (
          <>
            <dt className="text-content-subtle">Command</dt>
            <dd className="font-mono break-all">{row.command_snapshot}</dd>
            <dt className="text-content-subtle">Send result</dt>
            <dd>
              {row.exit_signal_kind ? humanizeStatus(row.exit_signal_kind) : 'Not recorded'}
              {row.transport_kind ? ` over ${row.transport_kind}` : ''}
            </dd>
          </>
        )}
      </dl>
      {row.history.length > 0 && (
        <ol className="mt-1 space-y-0.5" aria-label="Reboot history">
          {row.history.map((entry, index) => (
            <li key={`${entry.at}-${index}`}>
              <span className="text-content-subtle">{formatTimestamp(entry.at)}</span>{' '}
              {humanizeStatus(entry.event)}
              {entry.old_state && entry.new_state && entry.old_state !== entry.new_state
                ? ` (${entry.old_state} to ${entry.new_state})`
                : ''}
              {entry.actor_username ? ` by ${entry.actor_username}` : ''}
              {entry.reason ? `: ${entry.reason}` : ''}
            </li>
          ))}
        </ol>
      )}
    </details>
  );
};

interface RowControlProps {
  row: RebootRow;
  /** Only decides what is offered; the backend decides who may act. */
  canWrite: boolean;
  busy: boolean;
  onChoose: (pending: Pending) => void;
}

const RowControls: React.FC<RowControlProps> = ({ row, canWrite, busy, onChoose }) => {
  if (!canWrite || row.available_actions.length === 0) {
    return <span className="text-content-muted">-</span>;
  }
  return (
    <div className="flex flex-wrap gap-1">
      {row.available_actions.map((action) => (
        <Button
          key={action}
          size="sm"
          variant="secondary"
          disabled={busy}
          onClick={() => onChoose({ control: action, row })}
        >
          {CONTROLS[action].label}
        </Button>
      ))}
    </div>
  );
};

const ScheduledTime: React.FC<{ row: RebootRow }> = ({ row }) => {
  const formatTimestamp = useFormatTimestamp();
  const shown = row.scheduled_for_at && !['not_required', 'skipped'].includes(row.state);
  return <>{shown ? formatTimestamp(row.scheduled_for_at) : '-'}</>;
};

const ResultCell: React.FC<{ row: RebootRow }> = ({ row }) => (
  <td className="px-2 py-1 max-w-xs space-y-1">
    <div>{rebootResultText(row)}</div>
    {row.acknowledgement && (
      <div className="text-content-muted">
        Acknowledged by {row.acknowledgement.actor_username ?? 'an operator'}:{' '}
        {row.acknowledgement.reason}
      </div>
    )}
    <RowDetails row={row} />
  </td>
);

const RowView: React.FC<RowControlProps> = ({ row, canWrite, busy, onChoose }) => (
  <tr className="border-t border-praxis-border align-top">
    <td className="px-2 py-1 font-mono">{row.wave_index}</td>
    <td className="px-2 py-1">
      {row.system_hostname_snapshot ?? `system ${row.system_id_snapshot ?? 'removed'}`}
    </td>
    <td className="px-2 py-1">
      <StatusBadge status={row.state} />
    </td>
    <td className="px-2 py-1">
      <div>{humanizeStatus(row.decision_code)}</div>
      <div className="text-content-muted">{rebootEvidenceText(row)}</div>
    </td>
    <td className="px-2 py-1">
      <ScheduledTime row={row} />
    </td>
    <td className="px-2 py-1 whitespace-nowrap">
      <div>{row.attempt_count} sent</div>
      <div className="text-content-muted">{row.verification_attempt_count} checks</div>
    </td>
    <ResultCell row={row} />
    <td className="px-2 py-1">
      <RowControls row={row} canWrite={canWrite} busy={busy} onChoose={onChoose} />
    </td>
  </tr>
);

const ROW_HEADINGS = [
  'Wave',
  'Host',
  'State',
  'Decision and evidence',
  'Scheduled',
  'Attempts',
  'Result',
  'Controls',
];

const HeadingCell: React.FC<{ heading: string }> = ({ heading }) => (
  <th className="px-2 py-1 text-left font-medium">
    {heading}
  </th>
);

const RowsHead: React.FC = () => (
  <thead className="bg-praxis-surface text-praxis-text-muted">
    <tr>
      {ROW_HEADINGS.map((heading) => (
        <HeadingCell key={heading} heading={heading} />
      ))}
    </tr>
  </thead>
);

const RowsTable: React.FC<Omit<RowControlProps, 'row'> & { rows: RebootRow[] }> = ({
  rows,
  canWrite,
  busy,
  onChoose,
}) => (
  <div className="overflow-auto rounded-md border border-praxis-border">
    <table className="min-w-full">
      <RowsHead />
      <tbody>
        {rows.map((row) => (
          <RowView key={row.id} row={row} canWrite={canWrite} busy={busy} onChoose={onChoose} />
        ))}
      </tbody>
    </table>
  </div>
);

const BatchButton: React.FC<{
  control: BatchChange;
  variant: 'secondary' | 'outline';
  busy: boolean;
  onChoose: (pending: Pending) => void;
}> = ({ control, variant, busy, onChoose }) => (
  <Button size="sm" variant={variant} disabled={busy} onClick={() => onChoose({ control })}>
    {CONTROLS[control].label}
  </Button>
);

const BatchToolbar: React.FC<{
  hasRows: boolean;
  batchState: string;
  busy: boolean;
  onReconcile: () => unknown;
  onChoose: (pending: Pending) => void;
}> = ({ hasRows, batchState, busy, onReconcile, onChoose }) => (
  <div className="flex flex-wrap gap-1.5">
    <Button size="sm" variant="secondary" disabled={busy} onClick={onReconcile}>
      {hasRows ? 'Reconcile queue' : 'Initialize queue'}
    </Button>
    {hasRows && batchState === 'active' && (
      <BatchButton control="pause" variant="secondary" busy={busy} onChoose={onChoose} />
    )}
    {batchState === 'paused' && (
      <BatchButton control="resume" variant="secondary" busy={busy} onChoose={onChoose} />
    )}
    {hasRows && batchState !== 'canceled' && (
      <BatchButton control="cancel" variant="outline" busy={busy} onChoose={onChoose} />
    )}
  </div>
);

const BatchNotice: React.FC<{ batch: RebootQueueRead['batch'] | undefined }> = ({ batch }) => {
  const formatTimestamp = useFormatTimestamp();
  if (!batch || batch.state === 'active') return null;
  return (
    <div role="status" className="rounded-md border border-warning/40 bg-warning/10 p-2 text-content">
      {batch.source === 'threshold'
        ? 'Reboots paused automatically: the failure threshold was exceeded.'
        : `Reboots ${batch.state} by ${batch.actor_username ?? 'an operator'}.`}
      {batch.reason ? ` ${batch.reason}` : ''}
      {batch.changed_at ? ` (${formatTimestamp(batch.changed_at)})` : ''}
    </div>
  );
};

/** The queue and worker health, read again while any reboot is still moving. */
function useRebootQueue(executionId: number, revision: unknown) {
  const [queue, setQueue] = useState<RebootQueueRead | null>(null);
  const [health, setHealth] = useState<RebootWorkerHealth | null>(null);
  const [failed, setFailed] = useState(false);
  const generation = useRef(0);

  const load = useCallback(async () => {
    const current = ++generation.current;
    const [read, worker] = await Promise.allSettled([
      getExecutionRebootQueue(executionId),
      getRebootWorkerHealth(),
    ]);
    if (current !== generation.current) return;
    if (read.status === 'fulfilled') setQueue(read.value);
    setFailed(read.status === 'rejected');
    setHealth(worker.status === 'fulfilled' ? worker.value : null);
  }, [executionId]);

  useEffect(() => {
    load();
    return () => {
      generation.current += 1;
    };
  }, [load, revision]);

  const rows = queue?.rows ?? [];
  const moving = rows.some((row) => ['scheduled', 'rebooting', 'verifying'].includes(row.state));
  useEffect(() => {
    if (!moving) return undefined;
    const timer = setInterval(load, REFRESH_MS);
    return () => clearInterval(timer);
  }, [moving, load]);

  return { queue, rows, health, failed, load };
}

interface ControlOptions {
  executionId: number;
  load: () => Promise<void>;
  onChanged?: () => unknown;
  reportError: (label: string, e: unknown) => void;
}

/** The operator's chosen control and the requests it sends. */
function useRebootControls({ executionId, load, onChanged, reportError }: ControlOptions) {
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<Pending | null>(null);

  const perform = async (label: string, work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
      setPending(null);
    } catch (e) {
      reportError(label, e);
    } finally {
      setBusy(false);
      await load();
      await onChanged?.();
    }
  };

  const reconcile = () =>
    perform('Reconcile reboot queue', async () => {
      await reconcileExecutionReboots(executionId);
      toast.success('Reboot queue reconciled');
    });

  const submit = (reason: string, scheduledFor: string | null) => {
    if (!pending) return undefined;
    const { control, row } = pending;
    const { label } = CONTROLS[control];
    return perform(label, async () => {
      if (!row) {
        await setRebootBatch(executionId, control as BatchChange, reason);
        toast.success(`${label}: done`);
        return;
      }
      const result = await runRebootRowAction(executionId, row.id, control as RebootRowAction, {
        ...(reason ? { reason } : {}),
        ...(scheduledFor ? { scheduled_for_at: scheduledFor } : {}),
      });
      if (result.hold) toast.warning(`Not sent: ${result.hold.message}`);
      else toast.success(`${label}: the reboot is ${result.state.replace(/_/g, ' ')}`);
    });
  };

  return { busy, pending, setPending, reconcile, submit };
}

interface Props {
  executionId: number;
  /** Only decides what is offered; the backend decides who may act. */
  canWrite: boolean;
  /** Changes whenever the surrounding view was read again. */
  revision?: unknown;
  onChanged?: () => unknown;
  reportError: (label: string, e: unknown) => void;
}

const QueueHeader: React.FC<{
  queue: RebootQueueRead | null;
  hasRows: boolean;
  /** Only decides what is offered; the backend decides who may act. */
  canWrite: boolean;
  busy: boolean;
  onReconcile: () => unknown;
  onChoose: (pending: Pending) => void;
}> = ({ queue, hasRows, canWrite, busy, onReconcile, onChoose }) => {
  const batch = queue?.batch;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-2">
        <h3 className="text-sm font-semibold text-content">Reboots</h3>
        {batch && batch.state !== 'active' && <StatusBadge status={batch.state} />}
      </div>
      {canWrite && queue && (
        <BatchToolbar
          hasRows={hasRows}
          batchState={queue.batch?.state ?? 'active'}
          busy={busy}
          onReconcile={onReconcile}
          onChoose={onChoose}
        />
      )}
    </div>
  );
};

const RebootQueuePanel: React.FC<Props> = ({
  executionId,
  canWrite,
  revision,
  onChanged,
  reportError,
}) => {
  const { queue, rows, health, failed, load } = useRebootQueue(executionId, revision);
  const { busy, pending, setPending, reconcile, submit } = useRebootControls({
    executionId,
    load,
    onChanged,
    reportError,
  });

  return (
    <section aria-label="Reboots" className="space-y-2 text-xs">
      <QueueHeader
        queue={queue}
        hasRows={rows.length > 0}
        canWrite={canWrite}
        busy={busy}
        onReconcile={reconcile}
        onChoose={setPending}
      />

      <WorkerHealth health={health} />
      <RebootReconciliationWarning reconciliation={queue?.summary?.reconciliation} />
      {failed && (
        <p role="alert" className="text-danger">
          The reboot queue could not be read.
        </p>
      )}

      <BatchNotice batch={queue?.batch} />

      {queue && rows.length === 0 && (
        <p className="text-content-muted">No reboot is queued for this execution.</p>
      )}

      {rows.length > 0 && (
        <RowsTable rows={rows} canWrite={canWrite} busy={busy} onChoose={setPending} />
      )}

      {!canWrite && (
        <p className="text-content-muted">Reboot controls require the admin or maintainer role.</p>
      )}

      {pending && (
        <ControlDialog
          key={`${pending.control}-${pending.row?.id ?? 'batch'}`}
          pending={pending}
          busy={busy}
          onClose={() => setPending(null)}
          onSubmit={submit}
        />
      )}
    </section>
  );
};

export default RebootQueuePanel;
