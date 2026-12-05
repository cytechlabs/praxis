/** State, timing, exports and recorded reasons of one execution. */
import React from 'react';
import ExportButton from '@/components/ExportButton';
import Badge from '@/components/ui/Badge';
import { useFormatTimestamp } from '@/context/TimestampPreferencesContext';
import { type PatchUpdateExecutionDetail } from '@/services/patchExecutionService';
import { humanizeStatus } from '@/utils/humanize';
import { EXECUTION_STATE_BADGE } from './executionBadges';

/** Exports are offered only to roles the export routes accept. */
const ExecutionExports: React.FC<{ executionId: number; canWrite: boolean }> = ({
  executionId,
  canWrite,
}) =>
  canWrite ? (
    <>
      <ExportButton
        endpoint={`/api/backend/patch/update-executions/${executionId}/reboots/export`}
        filename={`patch-reboots-execution-${executionId}`}
        label="Export reboots"
      />
      <ExportButton
        endpoint={`/api/backend/patch/update-executions/${executionId}/rollback/export`}
        filename={`patch-rollback-execution-${executionId}`}
        label="Export rollback"
      />
    </>
  ) : (
    <span
      className="text-[11px] text-praxis-text-muted"
      title="Bulk export requires the admin or maintainer role."
      data-testid="patch-execution-exports-rbac-required"
    >
      Export requires admin or maintainer
    </span>
  );

const ExecutionOutcomeNotes: React.FC<{ execution: PatchUpdateExecutionDetail }> = ({
  execution,
}) => {
  const formatTimestamp = useFormatTimestamp();
  return (
    <>
      {execution.completed_at && (
        <span className="text-praxis-text-muted">
          Completed {formatTimestamp(execution.completed_at)}
        </span>
      )}
      {execution.pause_reason && (
        <span className="text-amber-700">
          Paused: {execution.pause_reason}
        </span>
      )}
      {execution.cancel_reason && (
        <span className="text-red-700">
          Canceled: {execution.cancel_reason}
        </span>
      )}
    </>
  );
};

const ExecutionStatusLine: React.FC<{
  execution: PatchUpdateExecutionDetail;
  canWrite: boolean;
}> = ({ execution, canWrite }) => {
  const formatTimestamp = useFormatTimestamp();
  return (
    <div className="flex flex-wrap items-center gap-3 text-xs">
      <Badge variant={EXECUTION_STATE_BADGE[execution.state]}>
        {humanizeStatus(execution.state)}
      </Badge>
      <span className="text-praxis-text-muted">
        Started {formatTimestamp(execution.started_at)} · max parallel{' '}
        {execution.max_parallel_per_wave}
        {execution.failure_threshold_percent !== null
          ? ` · failure threshold ${execution.failure_threshold_percent}%`
          : ''}
      </span>
      <ExecutionExports executionId={execution.id} canWrite={canWrite} />
      <ExecutionOutcomeNotes execution={execution} />
    </div>
  );
};

export default ExecutionStatusLine;
