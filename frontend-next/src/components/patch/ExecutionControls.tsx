/**
 * The controls of the plan's execution. Which are offered follows the state the
 * backend reports; the backend decides whether each request is accepted.
 */
import React from 'react';
import { RefreshCcw } from 'lucide-react';
import DispatchNextControl from '@/components/patch/DispatchNextControl';
import {
  cancelPatchUpdateExecution,
  type ExecutionState,
  pausePatchUpdateExecution,
  type PatchUpdateExecutionDetail,
  resumePatchUpdateExecution,
} from '@/services/patchExecutionService';

const PLAIN =
  'inline-flex items-center rounded-md border border-praxis-border bg-praxis-surface px-2 py-1 text-xs disabled:opacity-50';
const DESTRUCTIVE =
  'inline-flex items-center rounded-md border border-red-300 bg-red-50 px-2 py-1 text-xs text-red-800 disabled:opacity-50';

interface StateControl {
  label: string;
  done: string;
  offeredIn: ExecutionState[];
  send: (executionId: number) => Promise<unknown>;
  className: string;
}

const STATE_CONTROLS: StateControl[] = [
  {
    label: 'Pause',
    done: 'Execution paused',
    offeredIn: ['running'],
    send: (id) => pausePatchUpdateExecution(id),
    className: PLAIN,
  },
  {
    label: 'Resume',
    done: 'Execution resumed',
    offeredIn: ['paused'],
    send: (id) => resumePatchUpdateExecution(id),
    className: PLAIN,
  },
  {
    label: 'Cancel',
    done: 'Execution canceled',
    offeredIn: ['pending', 'running', 'paused'],
    send: (id) => cancelPatchUpdateExecution(id),
    className: DESTRUCTIVE,
  },
];

interface Props {
  execution: PatchUpdateExecutionDetail | null;
  canStart: boolean;
  canWrite: boolean;
  busy: boolean;
  onStart: () => void;
  guarded: (label: string, op: () => Promise<unknown>) => unknown;
  onSettled: () => Promise<unknown>;
  onRefresh: () => unknown;
  reportError: (label: string, e: unknown) => void;
}

const StateButtons: React.FC<Pick<Props, 'busy' | 'guarded'> & {
  execution: PatchUpdateExecutionDetail;
}> = ({ execution, busy, guarded }) => (
  <>
    {STATE_CONTROLS.filter((control) => control.offeredIn.includes(execution.state)).map(
      (control) => (
        <button
          key={control.label}
          type="button"
          disabled={busy}
          onClick={() => guarded(control.done, () => control.send(execution.id))}
          className={control.className}
        >
          {control.label}
        </button>
      ),
    )}
  </>
);

const ExecutionControls: React.FC<Props> = ({
  execution,
  canStart,
  canWrite,
  busy,
  onStart,
  guarded,
  onSettled,
  onRefresh,
  reportError,
}) => (
  <div className="flex flex-wrap gap-1.5">
    {canStart && (
      <button
        type="button"
        disabled={busy}
        onClick={onStart}
        className="inline-flex items-center rounded-md bg-praxis-primary px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
      >
        Start execution
      </button>
    )}
    {execution && (
      <DispatchNextControl
        key={execution.id}
        executionId={execution.id}
        dispatchable={execution.state === 'running'}
        canWrite={canWrite}
        disabled={busy}
        onSettled={onSettled}
        reportError={reportError}
      />
    )}
    {execution && <StateButtons execution={execution} busy={busy} guarded={guarded} />}
    <button
      type="button"
      disabled={busy}
      onClick={() => onRefresh()}
      className="inline-flex items-center gap-1 rounded-md border border-praxis-border bg-praxis-surface px-2 py-1 text-xs disabled:opacity-50"
    >
      <RefreshCcw size={12} />
      Refresh
    </button>
  </div>
);

export default ExecutionControls;
