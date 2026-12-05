/**
 * PRA-163 #4: per-host applicable-advisories card.
 *
 * Renders the host's `patch_advisory_host_applicability` rows
 * (joined with their source advisories) plus a state-counts
 * summary, an explicit "host facts missing" callout when the
 * resolver couldn't compute applicability, and an operator-
 * triggered manual recompute that surfaces the row delta inline.
 *
 * Slice 4 design lock: the recompute trigger uses the existing
 * Slice 2 `compute_host_applicability` resolver and emits the
 * existing `patch_advisory.applicable_recomputed` audit. No new
 * audit event was added.
 */
import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { toast } from 'sonner';
import TableColumns from '@/components/patch/TableColumns';
import { Badge, Button, Card, CardBody, CardHeader } from '@/components/ui';
import AdvisoryEvidence from '@/components/patch-advisories/AdvisoryEvidence';
import HostCveMatches from '@/components/patch-advisories/HostCveMatches';
import HostPatchFindings from '@/components/patch-findings/HostPatchFindings';
import KevBadge from '@/components/patch-advisories/KevBadge';
import {
  APPLICABILITY_STATE_LABELS,
  describeRowState,
  ELIGIBILITY_LABELS,
  ELIGIBILITY_TONE,
  APPLICABILITY_STATE_VALUES,
  type ApplicabilityState,
  getHostAdvisoryCounts,
  type HostAdvisoryCounts,
  type HostAdvisoryRow,
  listHostAdvisories,
  recomputeHostAdvisories,
  SEVERITY_LABELS,
} from '@/services/patchAdvisoryService';

interface Props {
  systemId: number;
}

const COLUMNS = [
  'Advisory',
  'Severity',
  'Class',
  'Package',
  'Installed',
  'Required',
  'State',
  'Reason',
];

const AdvisoryCell: React.FC<{ row: HostAdvisoryRow }> = ({ row: r }) => (
  <td className="px-3 py-1.5">
    <Link
      href={`/patch-advisories/${r.advisory_id}`}
      className="font-mono text-link hover:text-link-hover"
    >
      {r.advisory.source_advisory_id}
    </Link>
    <KevBadge prioritization={r.prioritization} className="ml-2" />
  </td>
);

const PackageCell: React.FC<{ row: HostAdvisoryRow }> = ({ row: r }) => (
  <td className="px-3 py-1.5 font-mono text-content">
    {r.package_name}
    {r.package_arch ? (
      <span className="ml-1 text-xs text-content-subtle">
        {r.package_arch}
      </span>
    ) : null}
  </td>
);

/** A fix from a corrected statement is struck through rather than required. */
const RequiredVersion: React.FC<{ row: HostAdvisoryRow }> = ({ row: r }) => {
  if (r.evidence?.eligibility !== 'pending_reassessment') return <>{r.required_version ?? '-'}</>;
  return (
    <>
      <span className="line-through opacity-60">
        {r.required_version ?? '-'}
      </span>
      <span className="ml-1 text-xs text-content-subtle">
        superseded
      </span>
    </>
  );
};

const EligibilityBadge: React.FC<{ eligibility: keyof typeof ELIGIBILITY_LABELS }> = ({
  eligibility,
}) => (
  <div className="mt-1">
    <Badge variant={ELIGIBILITY_TONE[eligibility]}>
      {ELIGIBILITY_LABELS[eligibility]}
    </Badge>
  </div>
);

const StateCell: React.FC<{ row: HostAdvisoryRow }> = ({ row: r }) => {
  const rowState = describeRowState(r.state, r.required_version);
  return (
    <td className="px-3 py-1.5">
      <Badge variant={rowState.tone}>{rowState.label}</Badge>
      {r.evidence && <EligibilityBadge eligibility={r.evidence.eligibility} />}
    </td>
  );
};

const SummaryRow: React.FC<{ row: HostAdvisoryRow }> = ({ row: r }) => (
  <tr className="hover:bg-surface-overlay/40">
    <AdvisoryCell row={r} />
    <td className="px-3 py-1.5 text-content">
      {SEVERITY_LABELS[r.advisory.severity]}
    </td>
    <td className="px-3 py-1.5 text-content">
      {r.advisory.advisory_class}
    </td>
    <PackageCell row={r} />
    <td className="px-3 py-1.5 font-mono text-content">
      {r.installed_version ?? '-'}
    </td>
    <td className="px-3 py-1.5 font-mono text-content">
      <RequiredVersion row={r} />
    </td>
    <StateCell row={r} />
    <td className="px-3 py-1.5 text-xs text-content-subtle">
      {r.reason ?? ''}
    </td>
  </tr>
);

const EvidenceDisclosure: React.FC<{ row: HostAdvisoryRow }> = ({ row: r }) => (
  <details>
    <summary className="cursor-pointer text-xs text-content-muted hover:text-content">
      Evidence for {r.advisory.source_advisory_id} /{' '}
      {r.package_name}
    </summary>
    <AdvisoryEvidence
      className="mt-2"
      evidence={r.evidence}
      advisoryRevision={r.advisory_revision}
    />
  </details>
);

const AdvisoryRows: React.FC<{ row: HostAdvisoryRow }> = ({ row: r }) => (
  <>
    <SummaryRow row={r} />
    <tr>
      <td colSpan={8} className="px-3 pb-2 pt-0">
        <EvidenceDisclosure row={r} />
      </td>
    </tr>
  </>
);

const AdvisoryTable: React.FC<{ rows: HostAdvisoryRow[] }> = ({ rows }) => (
  <div className="overflow-x-auto rounded border border-border">
    <table className="w-full text-sm">
      <TableColumns
        columns={COLUMNS}
        className="border-b border-border text-left text-content-muted"
        cellClassName="px-3 py-2"
      />
      <tbody className="divide-y divide-border">
        {rows.map((r) => (
          <AdvisoryRows key={r.id} row={r} />
        ))}
      </tbody>
    </table>
  </div>
);

const HostFactsNotice: React.FC = () => (
  <div className="mb-3 rounded border border-yellow-900/40 bg-yellow-900/10 p-3 text-sm text-yellow-200">
    <div className="flex items-center gap-2 font-medium">
      <AlertTriangle size={14} /> Host facts unavailable
    </div>
    <p className="mt-1 text-xs text-yellow-300">
      The resolver couldn&apos;t determine applicability because the host
      has no usable distro facts. Once the host reports facts, recompute
      again to populate this card.
    </p>
  </div>
);

const StateTile: React.FC<{
  state: ApplicabilityState;
  count: number;
  selected: boolean;
  onSelect: (state: ApplicabilityState | '') => void;
}> = ({ state: s, count, selected, onSelect }) => (
  <button
    onClick={() => onSelect(selected ? '' : s)}
    className={`rounded-lg border px-3 py-2 text-left text-sm transition-colors ${
      selected
        ? 'border-blue-500 bg-blue-900/20'
        : 'border-border bg-surface-raised/30 hover:bg-white/[0.03]'
    }`}
  >
    <div className="text-xs uppercase tracking-wide text-content-subtle">
      {APPLICABILITY_STATE_LABELS[s]}
    </div>
    <div className="text-2xl font-bold text-content tabular-nums">
      {count}
    </div>
  </button>
);

const StateTiles: React.FC<{
  counts: HostAdvisoryCounts | null;
  stateFilter: ApplicabilityState | '';
  onSelect: (state: ApplicabilityState | '') => void;
}> = ({ counts, stateFilter, onSelect }) => (
  <div className="mb-3 grid grid-cols-2 gap-3 md:grid-cols-4">
    {APPLICABILITY_STATE_VALUES.map((s) => (
      <StateTile
        key={s}
        state={s}
        count={counts?.counts?.[s] ?? 0}
        selected={stateFilter === s}
        onSelect={onSelect}
      />
    ))}
  </div>
);

const NoRows: React.FC<{ stateFilter: ApplicabilityState | '' }> = ({ stateFilter }) => (
  <p className="text-sm text-content-muted">
    {stateFilter
      ? `No advisories in state "${APPLICABILITY_STATE_LABELS[stateFilter as ApplicabilityState]}".`
      : 'No advisory applicability rows have been computed for this host yet.'}
  </p>
);

interface BodyProps {
  systemId: number;
  loading: boolean;
  error: string | null;
  counts: HostAdvisoryCounts | null;
  rows: HostAdvisoryRow[] | null;
  stateFilter: ApplicabilityState | '';
  hostFactsMissing: boolean;
  onSelect: (state: ApplicabilityState | '') => void;
}

const AdvisoryCardBody: React.FC<BodyProps> = ({
  systemId,
  loading,
  error,
  counts,
  rows,
  stateFilter,
  hostFactsMissing,
  onSelect,
}) => {
  if (loading && !counts) {
    return <div className="text-sm text-content-muted">Loading…</div>;
  }
  if (error) {
    return (
      <div className="rounded border border-red-900/40 bg-red-900/10 p-3 text-sm text-red-300">
        {error}
      </div>
    );
  }

  return (
    <div>
      {hostFactsMissing && <HostFactsNotice />}
      <StateTiles counts={counts} stateFilter={stateFilter} onSelect={onSelect} />
      {rows && rows.length > 0 ? <AdvisoryTable rows={rows} /> : <NoRows stateFilter={stateFilter} />}
      <HostPatchFindings systemId={systemId} />
      <HostCveMatches systemId={systemId} />
    </div>
  );
};

const HostAdvisoryCard = ({ systemId }: Props) => {
  const [counts, setCounts] = useState<HostAdvisoryCounts | null>(null);
  const [rows, setRows] = useState<HostAdvisoryRow[] | null>(null);
  const [stateFilter, setStateFilter] = useState<ApplicabilityState | ''>('');
  const [loading, setLoading] = useState(true);
  const [recomputing, setRecomputing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hostFactsMissing, setHostFactsMissing] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [c, r] = await Promise.all([
        getHostAdvisoryCounts(systemId),
        listHostAdvisories(systemId, {
          state: stateFilter || undefined,
        }),
      ]);
      setCounts(c);
      setRows(r);
      // Slice 4-a: counts endpoint now surfaces host_facts_missing
      // directly so the callout renders on initial paint, not just
      // after operator-triggered recompute. Same predicate the Slice
      // 2 resolver uses to short-circuit applicability computation.
      setHostFactsMissing(c.host_facts_missing);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [systemId, stateFilter]);

  useEffect(() => {
    load();
  }, [load]);

  const handleRecompute = async () => {
    setRecomputing(true);
    try {
      const result = await recomputeHostAdvisories(systemId);
      const delta =
        result.rows_added + result.rows_updated + result.rows_removed;
      if (result.host_facts_missing) {
        toast.warning(
          `Host facts missing - applicability could not be recomputed (${result.rows_removed} stale rows pruned).`,
        );
      } else if (delta === 0) {
        toast.success('Already up to date - no rows changed.');
      } else {
        toast.success(
          `Recomputed: +${result.rows_added} added, ~${result.rows_updated} updated, −${result.rows_removed} removed.`,
        );
      }
      setHostFactsMissing(result.host_facts_missing);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setRecomputing(false);
    }
  };

  return (
    <Card className="mt-4">
      <CardHeader
        action={
          <Button
            variant="ghost"
            size="sm"
            onClick={handleRecompute}
            disabled={recomputing}
            aria-label="Recompute host advisory applicability"
          >
            <RefreshCw size={14} className={recomputing ? 'animate-spin' : ''} />
          </Button>
        }
      >
        <div>
          <div>Patch advisories</div>
          <div className="mt-0.5 text-xs font-normal text-content-subtle">
            Joined applicability state from advisory data + host facts
            + installed packages. Recompute updates only this host.
          </div>
        </div>
      </CardHeader>
      <CardBody>
        <AdvisoryCardBody
          systemId={systemId}
          loading={loading}
          error={error}
          counts={counts}
          rows={rows}
          stateFilter={stateFilter}
          hostFactsMissing={hostFactsMissing}
          onSelect={setStateFilter}
        />
      </CardBody>
    </Card>
  );
};

export default HostAdvisoryCard;
