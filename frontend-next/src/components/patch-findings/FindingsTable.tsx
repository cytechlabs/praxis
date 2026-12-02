/**
 * A ranked list of findings. Each row shows the rank, the score, the verdict,
 * the next action with its reason, and opens to the full evidence. Verdicts and
 * next actions are separate columns: what is true of the host is never merged
 * with what to do about it.
 */
import React, { Fragment, useState } from 'react';
import Link from 'next/link';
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
        <thead className="border-b border-border text-left text-content-muted">
          <tr>
            <th className="px-3 py-2">#</th>
            <th className="px-3 py-2">Priority</th>
            <th className="px-3 py-2">CVE</th>
            {showHost && <th className="px-3 py-2">Host</th>}
            <th className="px-3 py-2">Package</th>
            <th className="px-3 py-2">Verdict</th>
            <th className="px-3 py-2">Next action</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {findings.map((f, index) => {
            const expanded = open === f.id;
            return (
              <Fragment key={f.id}>
                <tr data-testid={`finding-${f.id}`}>
                  <td className="px-3 py-1.5 text-content-subtle">
                    {f.priority ? firstRank + index : '-'}
                  </td>
                  <td className="px-3 py-1.5">
                    {f.priority ? (
                      <>
                        <Badge variant={BAND_TONE[f.priority.band]}>
                          {BAND_LABELS[f.priority.band]} {f.priority.score}
                        </Badge>
                        {f.exploitation.status === 'listed' && (
                          <Badge variant="danger" className="ml-1">
                            Known exploited
                          </Badge>
                        )}
                        {f.priority.confidence === 'reduced' && (
                          <span
                            className="ml-1 text-xs text-content-subtle"
                            title={[...f.priority.missing_inputs, ...f.priority.stale_evidence].join(', ')}
                          >
                            incomplete inputs
                          </span>
                        )}
                      </>
                    ) : (
                      <span className="text-content-subtle">not ranked</span>
                    )}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-content">
                    {f.cve_id ? (
                      <Link
                        className="text-link hover:text-link-hover"
                        href={`/patch-priorities/cve/${f.cve_id}`}
                      >
                        {f.cve_id}
                      </Link>
                    ) : (
                      f.finding_key
                    )}
                  </td>
                  {showHost && (
                    <td className="px-3 py-1.5 text-content">
                      <Link
                        className="text-link hover:text-link-hover"
                        href={`/systems/${f.system_id}`}
                      >
                        {f.hostname}
                      </Link>
                    </td>
                  )}
                  <td className="px-3 py-1.5 font-mono text-content">
                    {packageLabel(f)}
                    <div className="text-xs text-content-subtle">
                      {f.package.installed_version ?? 'unknown'}
                      {f.package.fixed_version ? ` to ${f.package.fixed_version}` : ''}
                    </div>
                  </td>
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
                  <td className="px-3 py-1.5">
                    <Badge variant={NEXT_ACTION_TONE[f.next_action.state]}>
                      {f.next_action.label}
                    </Badge>
                    <div className="mt-1 max-w-xs text-xs text-content-subtle">
                      {f.next_action.why}
                    </div>
                  </td>
                </tr>
                <tr>
                  <td colSpan={showHost ? 7 : 6} className="px-3 pb-2 pt-0">
                    <button
                      type="button"
                      className="text-xs text-content-muted hover:text-content"
                      aria-expanded={expanded}
                      onClick={() => setOpen(expanded ? null : f.id)}
                    >
                      {expanded ? 'Hide' : 'Show'} evidence for {f.cve_id ?? f.finding_key} /{' '}
                      {f.package.name}
                    </button>
                    {expanded && (
                      <FindingDetail finding={f} canReview={canReview} onReviewed={onReviewed} />
                    )}
                  </td>
                </tr>
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
};

export default FindingsTable;
