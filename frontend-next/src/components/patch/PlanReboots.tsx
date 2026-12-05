/**
 * The reboot views of a plan. The latest execution is shown first; an earlier
 * one that queued reboots can be chosen, so work it left is not out of sight.
 */
import React, { useEffect, useState } from 'react';
import RebootQueuePanel from '@/components/patch/RebootQueuePanel';
import { nativeSelectClass } from '@/components/ui';
import { useFormatTimestamp } from '@/context/TimestampPreferencesContext';
import { getPlanRebootExecutions, type PlanRebootExecution } from '@/services/patchExecutionService';
import { humanizeStatus } from '@/utils/humanize';

const UNFINISHED = ['pending', 'scheduled', 'rebooting', 'verifying', 'failed'];

export function unfinishedReboots(execution: PlanRebootExecution): number {
  return UNFINISHED.reduce(
    (total, state) => total + (execution.summary.state_counts?.[state] ?? 0),
    0,
  );
}

interface Props {
  planId: number;
  latestExecutionId: number;
  canWrite: boolean;
  revision?: unknown;
  reportError: (label: string, e: unknown) => void;
}

const PlanReboots: React.FC<Props> = ({ planId, latestExecutionId, ...panel }) => {
  const formatTimestamp = useFormatTimestamp();
  const [executions, setExecutions] = useState<PlanRebootExecution[]>([]);
  const [selected, setSelected] = useState(latestExecutionId);

  useEffect(() => {
    let current = true;
    getPlanRebootExecutions(planId)
      .then((read) => current && setExecutions(read))
      // The latest execution is still shown below, and reports its own errors.
      .catch(() => current && setExecutions([]));
    return () => {
      current = false;
    };
  }, [planId, panel.revision]);

  const earlier = executions.filter(
    (e) => e.execution_id !== latestExecutionId && e.summary.row_count > 0,
  );

  return (
    <div className="space-y-2">
      {earlier.length > 0 && (
        <label className="flex flex-wrap items-center gap-2 text-xs text-content">
          Reboots of execution
          <select
            className={`rounded border border-border p-1 ${nativeSelectClass}`}
            value={selected}
            onChange={(event) => setSelected(Number(event.target.value))}
          >
            <option value={latestExecutionId}>{latestExecutionId} (latest)</option>
            {earlier.map((e) => (
              <option key={e.execution_id} value={e.execution_id}>
                {e.execution_id}: {humanizeStatus(e.execution_state)}, started{' '}
                {formatTimestamp(e.started_at)}, {unfinishedReboots(e)} unfinished
              </option>
            ))}
          </select>
        </label>
      )}
      <RebootQueuePanel key={selected} executionId={selected} {...panel} />
    </div>
  );
};

export default PlanReboots;
