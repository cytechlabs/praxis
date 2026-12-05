/**
 * A ranked list of findings. Each row shows the rank, the score, the verdict,
 * the next action with its reason, and opens to the full evidence. Verdicts and
 * next actions are separate columns: what is true of the host is never merged
 * with what to do about it.
 */
import React, { useState } from 'react';
import Link from 'next/link';
import TableColumns from '@/components/patch/TableColumns';
import { Badge } from '@/components/ui';
import FindingDetail from '@/components/patch-findings/FindingDetail';
import {
  BAND_LABELS,
  BAND_TONE,
  type Finding,
  NEXT_ACTION_TONE,
  packageLabel,
  VERDICT_LABELS,
  VERDICT_TONE,
} from '@/services/patchFindingService';

interface Props {
  findings: Finding[];
  firstRank?: number;
  canReview: boolean;
  onReviewed?: () => void;
  showHost?: boolean;
}

const COLUMNS = ['#', 'Priority', 'CVE', 'Host', 'Package', 'Verdict', 'Next action'];

const PriorityBadges: React.FC<Pick<Finding, 'priority' | 'exploitation'>> = ({
  priority,
  exploitation,
}) => {
  if (!priority) return <span className="text-content-subtle">not ranked</span>;
  return (
    <>
      <Badge variant={BAND_TONE[priority.band]}>
        {BAND_LABELS[priority.band]} {priority.score}
      </Badge>
      {exploitation.status === 'listed' && (
        <Badge variant="danger" className="ml-1">
          Known exploited
        </Badge>
      )}
      {priority.confidence === 'reduced' && (
        <span
          className="ml-1 text-xs text-content-subtle"
          title={[...priority.missing_inputs, ...priority.stale_evidence].join(', ')}
        >
          incomplete inputs
        </span>
      )}
    </>
  );
};

const CveReference: React.FC<{ finding: Finding }> = ({ finding: f }) => {
  if (!f.cve_id) return <>{f.finding_key}</>;
  return (
    <Link
      className="text-link hover:text-link-hover"
      href={`/patch-priorities/cve/${f.cve_id}`}
    >
      {f.cve_id}
    </Link>
  );
};

const HostCell: React.FC<{ finding: Finding }> = ({ finding: f }) => (
  <td className="px-3 py-1.5 text-content">
    <Link
      className="text-link hover:text-link-hover"
      href={`/systems/${f.system_id}`}
    >
      {f.hostname}
    </Link>
  </td>
);

const PackageCell: React.FC<{ finding: Finding }> = ({ finding: f }) => (
  <td className="px-3 py-1.5 font-mono text-content">
    {packageLabel(f)}
    <div className="text-xs text-content-subtle">
      {f.package.installed_version ?? 'unknown'}
      {f.package.fixed_version ? ` to ${f.package.fixed_version}` : ''}
    </div>
  </td>
);

const VerdictCell: React.FC<{ finding: Finding }> = ({ finding: f }) => (
  <td className="px-3 py-1.5">
    <Badge variant={VERDICT_TONE[f.verdict]}>{VERDICT_LABELS[f.verdict]}</Badge>
    {!f.evaluation.current && (
      <div
        className="mt-1 max-w-xs text-xs text-content-subtle"
        data-testid={`not-current-${f.id}`}
      >
        Last evaluated as {VERDICT_LABELS[f.evaluated_verdict].toLowerCase()};
        not current
      </div>
    )}
    {f.backport_released && (
      <div className="mt-1">
        <Badge variant="success">Backport released</Badge>
      </div>
    )}
  </td>
);

const NextActionCell: React.FC<{ finding: Finding }> = ({ finding: f }) => (
  <td className="px-3 py-1.5">
    <Badge variant={NEXT_ACTION_TONE[f.next_action.state]}>
      {f.next_action.label}
    </Badge>
    <div className="mt-1 max-w-xs text-xs text-content-subtle">
      {f.next_action.why}
    </div>
  </td>
);

interface RowProps {
  finding: Finding;
  rank: number;
  showHost: boolean;
  expanded: boolean;
  onToggle: () => void;
}

const SummaryRow: React.FC<Pick<RowProps, 'finding' | 'rank' | 'showHost'>> = ({
  finding: f,
  rank,
  showHost,
}) => (
  <tr data-testid={`finding-${f.id}`}>
    <td className="px-3 py-1.5 text-content-subtle">
      {f.priority ? rank : '-'}
    </td>
    <td className="px-3 py-1.5">
      <PriorityBadges priority={f.priority} exploitation={f.exploitation} />
    </td>
    <td className="px-3 py-1.5 font-mono text-content">
      <CveReference finding={f} />
    </td>
    {showHost && <HostCell finding={f} />}
    <PackageCell finding={f} />
    <VerdictCell finding={f} />
    <NextActionCell finding={f} />
  </tr>
);

const FindingRows: React.FC<RowProps & Pick<Props, 'canReview' | 'onReviewed'>> = ({
  finding: f,
  rank,
  showHost,
  expanded,
  onToggle,
  canReview,
  onReviewed,
}) => (
  <>
    <SummaryRow finding={f} rank={rank} showHost={showHost} />
    <tr>
      <td colSpan={showHost ? 7 : 6} className="px-3 pb-2 pt-0">
        <button
          type="button"
          className="text-xs text-content-muted hover:text-content"
          aria-expanded={expanded}
          onClick={onToggle}
        >
          {expanded ? 'Hide' : 'Show'} evidence for {f.cve_id ?? f.finding_key} /{' '}
          {f.package.name}
        </button>
        {expanded && (
          <FindingDetail finding={f} canReview={canReview} onReviewed={onReviewed} />
        )}
      </td>
    </tr>
  </>
);

const FindingsTable: React.FC<Props> = ({
  findings,
  firstRank = 1,
  canReview,
  onReviewed,
  showHost = true,
}) => {
  const [open, setOpen] = useState<string | null>(null);
  if (findings.length === 0) {
    return <p className="text-sm text-content-muted">No findings match.</p>;
  }
  return (
    <div className="overflow-x-auto rounded border border-border">
      <table className="w-full text-sm" data-testid="findings-table">
        <TableColumns
          columns={showHost ? COLUMNS : COLUMNS.filter((title) => title !== 'Host')}
          className="border-b border-border text-left text-content-muted"
          cellClassName="px-3 py-2"
        />
        <tbody className="divide-y divide-border">
          {findings.map((f, index) => (
            <FindingRows
              key={f.id}
              finding={f}
              rank={firstRank + index}
              showHost={showHost}
              expanded={open === f.id}
              onToggle={() => setOpen(open === f.id ? null : f.id)}
              canReview={canReview}
              onReviewed={onReviewed}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
};

export default FindingsTable;
