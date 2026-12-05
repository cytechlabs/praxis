import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { toast } from 'sonner';
import { Button, Card, CardBody, ConfirmModal } from '@/components/ui';
import { useFormatTimestamp } from '@/context/TimestampPreferencesContext';
import {
  cancelUpdateOperation,
  fetchUpdateOperation,
  reconcileRebootQueue,
  resolveUnresolvedHost,
  runDueReboots,
  UpdateOperation,
  UpdateOperationHost,
} from '@/services/packageService';
import { GovernanceFacts, UpdatePackageList, updateStatusBadge } from './UpdateGovernance';

/** States that change without an operator doing anything. */
const MOVING = ['running', 'queued', 'pending', 'pending_approval', 'waiting_window'];
const CANCELABLE = ['pending_approval', 'waiting_window', 'queued', 'pending', 'paused', 'running'];
/** Pending actions that a fresh reconcile of the reboot queue can resolve. */
const RECONCILABLE = [
  'resolve_reboot_evidence',
  'reboot_window_unset',
  'reboot_pending',
  'reboot_not_sent',
  'reconcile_reboot_queue',
];
/** Pending actions under which sending due reboots can make progress. */
const SENDABLE = ['dispatch_reboot', 'reboot_baseline_unavailable', 'waiting_capacity'];
const REFRESH_MS = 5000;
const REASON_MIN = 10;

interface PendingConfirm {
  title: string;
  message: string;
  confirmLabel: string;
  run: () => Promise<void>;
}

interface ResolveHostProps {
  host: UpdateOperationHost;
  busy: boolean;
  onResolve: (host: UpdateOperationHost, reason: string, queuedConfirmed: boolean) => void;
}

/** Closing a host without a result is a decision, so it takes a reason and an
 * explicit statement that the host was checked. A command that may still be
 * queued also takes a statement that it can no longer arrive. */
const ResolveHost: React.FC<ResolveHostProps> = ({ host, busy, onResolve }) => {
  const [reason, setReason] = useState('');
  const [checked, setChecked] = useState(false);
  const [unqueued, setUnqueued] = useState(false);
  const queued = Boolean(host.delivery_confirmation_required);
  const id = `resolve-reason-${host.system_id}`;
  return (
    <details className="mt-2">
      <summary className="cursor-pointer text-content">Resolve this host</summary>
      <div className="mt-2 space-y-2">
        <p className="text-content-muted">
          Praxis checks the host again. It refuses while package work is running there. A host
          it can read is settled from what it reports; otherwise it is closed as failed with
          its installed versions unknown, and frees its place in this operation.
        </p>
        {queued && (
          <p className="text-content-muted">
            This command may still be queued for delivery, for example by the agent. Reading the
            host cannot rule that out. Make sure it can no longer arrive before resolving, for
            example by restarting the agent broker and the agent on the host.
          </p>
        )}
        <label htmlFor={id} className="block text-content">
          Reason
        </label>
        <textarea
          id={id}
          className="w-full rounded border border-border bg-surface p-2 text-content"
          rows={2}
          maxLength={500}
          value={reason}
          onChange={(event) => setReason(event.target.value)}
        />
        <label className="flex items-start gap-2 text-content">
          <input
            type="checkbox"
            className="mt-1"
            checked={checked}
            onChange={(event) => setChecked(event.target.checked)}
          />
          <span>I checked {host.hostname} and no package work is running on it.</span>
        </label>
        {queued && (
          <label className="flex items-start gap-2 text-content">
            <input
              type="checkbox"
              className="mt-1"
              checked={unqueued}
              onChange={(event) => setUnqueued(event.target.checked)}
            />
            <span>I made sure a command still queued for {host.hostname} can no longer reach it.</span>
          </label>
        )}
        <Button
          variant="danger"
          size="sm"
          disabled={busy || !checked || (queued && !unqueued) || reason.trim().length < REASON_MIN}
          onClick={() => onResolve(host, reason.trim(), queued && unqueued)}
        >
          Check and resolve
        </Button>
      </div>
    </details>
  );
};

interface HostRecordProps {
  host: UpdateOperationHost;
  busy: boolean;
  isAdmin: boolean;
  onResolve: (host: UpdateOperationHost, reason: string, queuedConfirmed: boolean) => void;
  onSendReboots: (host: UpdateOperationHost) => void;
  onVerifyReboots: (host: UpdateOperationHost) => void;
  onReconcile: (host: UpdateOperationHost) => void;
}

type ActionProps = HostRecordProps & {
  action: NonNullable<UpdateOperationHost['pending_action']>;
};

/** Sends or reconciles the reboot, where the pending action calls for it. */
const RebootActions: React.FC<ActionProps> = ({ action, host, busy, onSendReboots, onReconcile }) => (
  <>
    {SENDABLE.includes(action.code) && host.reboot?.state === 'scheduled' && host.execution_id && (
      <Button
        className="mt-2"
        variant="danger"
        size="sm"
        disabled={busy}
        onClick={() => onSendReboots(host)}
      >
        Send due reboots
      </Button>
    )}
    {RECONCILABLE.includes(action.code) && host.execution_id && (
      <Button
        className="mt-2"
        variant="secondary"
        size="sm"
        disabled={busy}
        onClick={() => onReconcile(host)}
      >
        Reconcile reboot queue
      </Button>
    )}
  </>
);

const Unconfirmed: React.FC<ActionProps> = ({ host, busy, isAdmin, onResolve }) =>
  isAdmin ? (
    <ResolveHost host={host} busy={busy} onResolve={onResolve} />
  ) : (
    <p className="mt-2 text-content-muted">
      An administrator can resolve it after checking the host.
    </p>
  );

const RebootFollowUp: React.FC<ActionProps> = ({ action, host, busy, onVerifyReboots }) => (
  <>
    {host.reboot && host.plan_id && (
      <Link
        href={`/patch-update-plans/${host.plan_id}`}
        className="mt-2 block text-link hover:text-link-hover"
      >
        Open reboot controls
      </Link>
    )}
    {action.code === 'verify_reboot' && host.execution_id && (
      <Button
        className="mt-2"
        variant="secondary"
        size="sm"
        disabled={busy}
        onClick={() => onVerifyReboots(host)}
      >
        Verify reboots
      </Button>
    )}
  </>
);

const PendingActionNotice: React.FC<ActionProps> = (props) => {
  const { action } = props;
  return (
    <div role="status" className="border border-warning/40 bg-warning/10 rounded p-3 text-sm">
      <div className="font-medium text-content">Pending action</div>
      <div className="text-content-muted">{action.message}</div>
      <RebootActions {...props} />
      {action.code === 'send_unconfirmed' && <Unconfirmed {...props} />}
      <RebootFollowUp {...props} />
    </div>
  );
};

const VerificationFact: React.FC<{ verification: UpdateOperationHost['verification'] }> = ({
  verification,
}) => (
  <>
    <dt className="text-content-subtle">Verification</dt>
    <dd className="flex flex-wrap items-center gap-2">
      {updateStatusBadge(verification.status)}
      {verification.message && (
        <span className="text-content-muted">{verification.message}</span>
      )}
    </dd>
  </>
);

const RebootDecision: React.FC<{ reboot: UpdateOperationHost['reboot'] }> = ({ reboot }) => {
  const formatTimestamp = useFormatTimestamp();
  if (!reboot) return <>No decision yet</>;
  return (
    <span className="flex flex-wrap items-center gap-2">
      {updateStatusBadge(reboot.state)}
      {updateStatusBadge(reboot.decision_code)}
      {reboot.scheduled_for_at && (
        <span className="text-content-muted">
          scheduled {formatTimestamp(reboot.scheduled_for_at)}
        </span>
      )}
    </span>
  );
};

function evidenceText(evidence: UpdateOperationHost['reboot_evidence']): string {
  if (!evidence) return 'Not collected';
  if (evidence.outcome !== 'success') return `Unknown (${evidence.outcome.replace(/_/g, ' ')})`;
  return evidence.value
    ? 'The host reports that it needs a reboot'
    : 'The host reports that no reboot is needed';
}

const HostOutcome: React.FC<{ host: UpdateOperationHost }> = ({ host }) => (
  <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-sm">
    <VerificationFact verification={host.verification} />
    <dt className="text-content-subtle">Reboot decision</dt>
    <dd className="text-content">
      <RebootDecision reboot={host.reboot} />
    </dd>
    <dt className="text-content-subtle">Reboot evidence</dt>
    <dd className="text-content">
      {evidenceText(host.reboot_evidence)}
    </dd>
    {host.approval && (
      <>
        <dt className="text-content-subtle">Approval request</dt>
        <dd>{updateStatusBadge(host.approval.status)}</dd>
      </>
    )}
  </dl>
);

const HostGovernance: React.FC<{ host: UpdateOperationHost }> = ({ host }) => {
  const formatTimestamp = useFormatTimestamp();
  return (
    <details>
      <summary className="cursor-pointer text-sm text-content-muted">Governance</summary>
      <div className="mt-2">
        <GovernanceFacts
          policy={host.policy}
          approvalRequired={host.approval_required}
          maintenanceWindow={host.maintenance_window}
          rebootWindow={host.reboot_window}
          reboot={host.reboot_behavior}
          formatTimestamp={formatTimestamp}
        />
      </div>
    </details>
  );
};

const HostHeading: React.FC<{ host: UpdateOperationHost }> = ({ host }) => (
  <div className="flex flex-wrap items-center gap-2">
    <h2 className="text-lg font-semibold text-content">{host.hostname}</h2>
    {updateStatusBadge(host.status)}
    {host.plan_id && (
      <Link
        href={`/patch-update-plans/${host.plan_id}`}
        className="text-sm text-link hover:text-link-hover"
      >
        Plan {host.plan_id}
      </Link>
    )}
  </div>
);

const HostRecord: React.FC<HostRecordProps> = (props) => {
  const { host } = props;
  const action = host.pending_action;
  return (
    <Card>
      <CardBody>
        <section aria-label={host.hostname} className="space-y-3">
          <HostHeading host={host} />
          {host.message && <p className="text-sm text-content">{host.message}</p>}
          {action && <PendingActionNotice {...props} action={action} />}
          <UpdatePackageList packages={host.packages} />
          <HostOutcome host={host} />
          <HostGovernance host={host} />
        </section>
      </CardBody>
    </Card>
  );
};

interface UpdateOperationRecordProps {
  operationId: number;
  /** Only decides what is offered; the backend decides who may resolve a host. */
  isAdmin?: boolean;
}

const UpdateOperationRecord: React.FC<UpdateOperationRecordProps> = ({
  operationId,
  isAdmin = false,
}) => {
  const formatTimestamp = useFormatTimestamp();
  const [operation, setOperation] = useState<UpdateOperation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<PendingConfirm | null>(null);
  const generation = useRef(0);

  const load = useCallback(async () => {
    const current = ++generation.current;
    try {
      const result = await fetchUpdateOperation(operationId);
      if (current !== generation.current) return;
      setOperation(result);
      setError(null);
    } catch (err) {
      if (current !== generation.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load the update operation');
    }
  }, [operationId]);

  useEffect(() => {
    setOperation(null);
    load();
    return () => {
      generation.current += 1;
    };
  }, [load]);

  const moving = operation ? MOVING.includes(operation.status) : false;
  useEffect(() => {
    if (!moving) return undefined;
    const timer = setInterval(load, REFRESH_MS);
    return () => clearInterval(timer);
  }, [moving, load]);

  const perform = async (work: () => Promise<void>) => {
    setConfirm(null);
    setBusy(true);
    try {
      await work();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The action failed');
    } finally {
      setBusy(false);
      await load();
    }
  };

  const cancel = () =>
    setConfirm({
      title: 'Cancel update operation',
      message:
        'Withdraw the work that has not been sent to a host. A command that is already running is not interrupted.',
      confirmLabel: 'Cancel operation',
      run: async () => {
        await cancelUpdateOperation(operationId);
        toast.success('Remaining work was canceled');
      },
    });

  const sendReboots = (host: UpdateOperationHost) =>
    setConfirm({
      title: 'Send due reboots',
      message: `Reboot the hosts of execution ${host.execution_id} whose scheduled time has arrived, including ${host.hostname}?`,
      confirmLabel: 'Reboot',
      run: async () => {
        const result = await runDueReboots(host.execution_id as number, 'dispatch-due');
        if (result.no_due) toast.info('No reboot is due yet');
        else if (result.pause_reason && !result.dispatched_count)
          toast.warning('No reboot was sent. The pending action says why.');
        else if (result.failed_count > 0) toast.error(`${result.failed_count} reboot(s) failed to send`);
        else toast.success(`Sent ${result.succeeded_count} reboot(s)`);
      },
    });

  const verifyReboots = (host: UpdateOperationHost) =>
    setConfirm({
      title: 'Verify reboots',
      message: `Check the sent reboots of execution ${host.execution_id} once, now. A host that has not come back yet is recorded as failed. Praxis otherwise keeps checking on its own until each verification deadline.`,
      confirmLabel: 'Verify now',
      run: async () => {
        const result = await runDueReboots(host.execution_id as number, 'verify-due');
        if (result.no_due) toast.info('No reboot is ready to verify yet');
        else if (result.failed_count > 0) toast.error(`${result.failed_count} host(s) failed verification`);
        else toast.success(`Verified ${result.succeeded_count} host(s)`);
      },
    });

  const reconcile = (host: UpdateOperationHost) =>
    perform(async () => {
      await reconcileRebootQueue(host.execution_id as number);
      toast.success('Reboot queue reconciled');
    });

  const resolve = (host: UpdateOperationHost, reason: string, queuedConfirmed: boolean) =>
    perform(async () => {
      await resolveUnresolvedHost(operationId, host.system_id, reason, queuedConfirmed);
      toast.success(`${host.hostname} was resolved`);
    });

  if (!operation) {
    return error ? (
      <p role="alert" className="text-danger">
        {error}
      </p>
    ) : (
      <p className="text-content-muted">Loading operation...</p>
    );
  }

  const cancelable = operation.hosts.some((h) => CANCELABLE.includes(h.status));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-sm text-content-muted">
          {updateStatusBadge(operation.status)}
          <span>
            Requested by {operation.requested_username ?? 'unknown'} on{' '}
            {formatTimestamp(operation.created_at)}
          </span>
        </div>
        <div className="flex gap-2">
          <Button variant="secondary" onClick={load} disabled={busy}>
            Refresh
          </Button>
          {cancelable && (
            <Button variant="outline" onClick={cancel} disabled={busy}>
              Cancel operation
            </Button>
          )}
        </div>
      </div>
      {error && (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      )}
      {operation.hosts.map((host) => (
        <HostRecord
          key={host.system_id}
          host={host}
          busy={busy}
          isAdmin={isAdmin}
          onResolve={resolve}
          onSendReboots={sendReboots}
          onVerifyReboots={verifyReboots}
          onReconcile={reconcile}
        />
      ))}
      <ConfirmModal
        open={confirm !== null}
        onClose={() => setConfirm(null)}
        onConfirm={() => confirm && perform(confirm.run)}
        title={confirm?.title}
        message={confirm?.message ?? ''}
        confirmLabel={confirm?.confirmLabel}
        variant="danger"
      />
    </div>
  );
};

export default UpdateOperationRecord;
