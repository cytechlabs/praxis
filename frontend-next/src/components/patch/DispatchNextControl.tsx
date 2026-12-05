/**
 * "Dispatch next batch" for one execution.
 *
 * A dispatch can run longer than the request that started it is waited for. The
 * control sends it once and follows the backend's record of it to the end,
 * success or refusal, and does the same for a dispatch it finds running when it
 * appears. Only this button is held while that happens, so the execution can
 * still be paused or canceled.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { toast } from 'sonner';
import {
  dispatchNextPatchUpdateExecution,
  type DispatchOutcome,
  followDispatch,
  runningDispatch,
} from '@/services/patchExecutionService';
import { type FollowOptions, isAbort } from '@/services/trackedOperation';

interface Props {
  executionId: number;
  /** Whether the execution is in a state that may dispatch. */
  dispatchable: boolean;
  /** Whether the viewer may dispatch, and so may ask about a running dispatch. */
  canWrite: boolean;
  disabled?: boolean;
  /** Reads the execution and plan again once a dispatch has ended. */
  onSettled: () => Promise<unknown>;
  reportError: (label: string, e: unknown) => void;
}

/**
 * Why a host was refused before anything was installed, from its recorded
 * result: the message and the first reason. Null for any other failure.
 */
export function refusalSummary(details: Record<string, unknown> | null): string | null {
  if (details?.code !== 'candidate_revalidation_failed') return null;
  const failures = details.failures as Array<{ blockers?: Array<{ message?: string }> }> | undefined;
  const reason = failures?.[0]?.blockers?.[0]?.message;
  return [typeof details.message === 'string' ? details.message : 'refused before the install', reason]
    .filter(Boolean)
    .join(': ');
}

const announce = (result: DispatchOutcome) => {
  if (result.no_pending) {
    toast.success('No pending hosts left to dispatch.');
    return;
  }
  const text = `Dispatched ${result.dispatched_count} host(s) - ${result.succeeded_count} ok, ${result.failed_count} failed.`;
  if (result.failed_count > 0) toast.error(text);
  else toast.success(text);
};

const DispatchNextControl: React.FC<Props> = ({
  executionId,
  dispatchable,
  canWrite,
  disabled,
  onSettled,
  reportError,
}) => {
  const [busy, setBusy] = useState(false);
  const [following, setFollowing] = useState(false);
  const active = useRef(false);
  const stop = useRef<AbortController | null>(null);
  const callbacks = useRef({ onSettled, reportError });
  useEffect(() => {
    callbacks.current = { onSettled, reportError };
  }, [onSettled, reportError]);

  const track = useCallback(async (work: (options: FollowOptions) => Promise<DispatchOutcome>) => {
    if (active.current) return;
    active.current = true;
    const controller = new AbortController();
    stop.current = controller;
    setBusy(true);
    try {
      announce(
        await work({ signal: controller.signal, onWaiting: () => setFollowing(true) }),
      );
    } catch (e) {
      if (isAbort(e)) return;
      callbacks.current.reportError('Dispatch next', e);
    }
    try {
      // Read again after a failure too: hosts may have changed all the same.
      if (!controller.signal.aborted) await callbacks.current.onSettled();
    } finally {
      if (stop.current === controller) active.current = false;
      if (!controller.signal.aborted) {
        setBusy(false);
        setFollowing(false);
      }
    }
  }, []);

  useEffect(
    () => () => {
      stop.current?.abort();
      active.current = false;
    },
    [],
  );

  useEffect(() => {
    if (!canWrite) return undefined;
    let current = true;
    runningDispatch(executionId)
      .then((operationId) => {
        if (current && operationId) {
          void track((options) => followDispatch(executionId, operationId, options));
        }
      })
      // The page works without the answer; dispatching still refuses a second run.
      .catch(() => undefined);
    return () => {
      current = false;
    };
  }, [executionId, canWrite, track]);

  return (
    <>
      {dispatchable && (
        <button
          type="button"
          disabled={disabled || busy}
          onClick={() =>
            void track((options) => dispatchNextPatchUpdateExecution(executionId, options))
          }
          className="inline-flex items-center rounded-md bg-praxis-primary px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
        >
          Dispatch next batch
        </button>
      )}
      {busy && (
        <span
          role="status"
          data-testid="dispatch-running"
          className="basis-full text-right text-[11px] text-praxis-text-muted"
        >
          {following
            ? 'The dispatch is still running. Its result will appear here; there is no need to reload or dispatch again.'
            : 'Dispatching.'}
        </span>
      )}
    </>
  );
};

export default DispatchNextControl;
