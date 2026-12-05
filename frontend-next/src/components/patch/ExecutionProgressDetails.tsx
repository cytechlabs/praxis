/** How far an execution has come: pauses, hosts, package outcomes and waves. */
import React from 'react';
import TableColumns from '@/components/patch/TableColumns';
import Badge from '@/components/ui/Badge';
import {
  type ExecutionHostState,
  type ExecutionProgress,
  type ExecutionWaveProgress,
  type PackageOutcome,
  type ThresholdPauseContext,
} from '@/services/patchExecutionService';
import { EXECUTION_HOST_STATE_BADGE } from './executionBadges';

const WAVE_COLUMNS = ['Wave', 'Hosts', 'Selected packages', 'By state'];

export function outcomeTone(outcome: string): 'success' | 'danger' | 'warning' | 'neutral' {
  if (outcome === 'succeeded') return 'success';
  if (outcome === 'failed') return 'danger';
  return outcome === 'skipped' ? 'warning' : 'neutral';
}

const ThresholdPause: React.FC<{ pause: ThresholdPauseContext | null | undefined }> = ({
  pause,
}) => {
  if (!pause) return null;
  return (
    <div className="rounded-md border border-amber-300 bg-amber-50 p-2 text-xs text-amber-900">
      <strong>Auto-paused: failure threshold exceeded.</strong>{' '}
      {pause.failed_terminal_hosts} of{' '}
      {pause.terminal_hosts} terminal hosts
      failed (
      {pause.failure_percent}% &gt;{' '}
      {pause.failure_threshold_percent}%
      threshold). Resume to retry the remaining pending hosts, or cancel
      the execution.
    </div>
  );
};

const CompletedWaves: React.FC<{ waves: number[] | undefined }> = ({ waves }) => {
  if (!waves || waves.length === 0) return null;
  return (
    <div className="flex flex-wrap gap-1.5 text-xs">
      <span className="text-praxis-text-muted">Completed waves:</span>
      {waves.map((w) => (
        <Badge key={w} variant="success">
          wave {w}
        </Badge>
      ))}
    </div>
  );
};

const StateBadges: React.FC<{ counts: Record<ExecutionHostState, number> }> = ({ counts }) => (
  <>
    {(Object.keys(counts) as ExecutionHostState[])
      .filter((s) => counts[s] > 0)
      .map((s) => (
        <Badge key={s} variant={EXECUTION_HOST_STATE_BADGE[s]}>
          {s}: {counts[s]}
        </Badge>
      ))}
  </>
);

const HostCounts: React.FC<{ progress: ExecutionProgress }> = ({ progress }) => (
  <div className="flex flex-wrap gap-1.5 text-xs">
    <span className="text-praxis-text-muted">Hosts:</span>
    <StateBadges counts={progress.host_counts_by_state} />
    <span className="text-praxis-text-muted">
      · {progress.selected_package_count} selected packages
    </span>
  </div>
);

const PackageOutcomes: React.FC<{ counts: Record<string, number> | undefined }> = ({
  counts,
}) => {
  if (!counts || !Object.values(counts).some((n) => n > 0)) return null;
  return (
    <div className="flex flex-wrap gap-1.5 text-xs">
      <span className="text-praxis-text-muted">Package outcomes:</span>
      {(Object.entries(counts) as [PackageOutcome, number][])
        .filter(([, n]) => n > 0)
        .map(([outcome, n]) => (
          <Badge key={outcome} variant={outcomeTone(outcome)}>
            {outcome}: {n}
          </Badge>
        ))}
    </div>
  );
};

const StateCounts: React.FC<{ counts: Record<ExecutionHostState, number> }> = ({ counts }) => (
  <div className="flex flex-wrap gap-1">
    <StateBadges counts={counts} />
  </div>
);

const WaveRow: React.FC<{ wave: ExecutionWaveProgress }> = ({ wave }) => (
  <tr className="border-t border-praxis-border">
    <td className="px-2 py-1 font-mono">{wave.wave_index}</td>
    <td className="px-2 py-1">{wave.host_count}</td>
    <td className="px-2 py-1">{wave.selected_package_count}</td>
    <td className="px-2 py-1">
      <StateCounts counts={wave.host_counts_by_state} />
    </td>
  </tr>
);

const WaveTable: React.FC<{ waves: ExecutionWaveProgress[] }> = ({ waves }) => {
  if (waves.length === 0) return null;
  return (
    <div className="overflow-auto rounded-md border border-praxis-border">
      <table className="min-w-full text-xs">
        <TableColumns
          columns={WAVE_COLUMNS}
          className="bg-praxis-surface text-praxis-text-muted"
          cellClassName="px-2 py-1 text-left font-medium"
        />
        <tbody>
          {waves.map((w) => (
            <WaveRow key={w.wave_index} wave={w} />
          ))}
        </tbody>
      </table>
    </div>
  );
};

const ExecutionProgressDetails: React.FC<{ progress: ExecutionProgress }> = ({ progress }) => (
  <>
    <ThresholdPause pause={progress.threshold_pause} />
    <CompletedWaves waves={progress.completed_wave_indexes} />
    <HostCounts progress={progress} />
    <PackageOutcomes counts={progress.package_outcome_counts} />
    <WaveTable waves={progress.waves} />
  </>
);

export default ExecutionProgressDetails;
