/**
 * Patch priorities.
 *
 * Open findings ranked by explainable risk (vendor severity, host
 * applicability, known exploitation, fleet criticality, age, restart state),
 * with outcome groups, a "potentially vulnerable" filter, coverage totals and an
 * exact CVE lookup. Ranking informs attention only: it never decides whether a
 * host is affected or what may be patched.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import Head from 'next/head';
import MainLayout from '@/components/MainLayout';
import CoveragePanel from '@/components/patch-findings/CoveragePanel';
import CveLookupBox from '@/components/patch-findings/CveLookupBox';
import FindingsTable from '@/components/patch-findings/FindingsTable';
import OutcomeGroups from '@/components/patch-findings/OutcomeGroups';
import { LoadingState, nativeSelectClass, PageHeader } from '@/components/ui';
import { useAuth } from '@/context/AuthContext';
import {
  BAND_LABELS,
  BAND_VALUES,
  type FindingCoverage,
  type FindingList,
  type FindingVerdict,
  getFindingCoverage,
  getOutcomeGroups,
  listFindings,
  type NextAction,
  type OutcomeGroups as Groups,
  type PriorityBand,
  VERDICT_LABELS,
} from '@/services/patchFindingService';

const PAGE_SIZE = 50;

type VerdictFilter = FindingVerdict | '';
const VERDICT_FILTERS: VerdictFilter[] = [
  '',
  'confirmed_affected',
  'potentially_vulnerable',
  'fixed',
  'not_applicable',
  'unknown',
];

const PatchPrioritiesPage: React.FC = () => {
  const { canWrite } = useAuth();
  const [list, setList] = useState<FindingList | null>(null);
  const [coverage, setCoverage] = useState<FindingCoverage | null>(null);
  const [groups, setGroups] = useState<Groups | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [offset, setOffset] = useState(0);
  const [verdict, setVerdict] = useState<VerdictFilter>('');
  const [action, setAction] = useState<NextAction | ''>('');
  const [band, setBand] = useState<PriorityBand | ''>('');
  const [kev, setKev] = useState(false);

  const latest = useRef(0);

  const load = useCallback(async () => {
    const ticket = ++latest.current;
    try {
      const [findings, cov, outcomes] = await Promise.all([
        listFindings({
          verdict: verdict || undefined,
          next_action: action || undefined,
          band: band || undefined,
          kev: kev ? true : undefined,
          offset,
          limit: PAGE_SIZE,
        }),
        getFindingCoverage(),
        getOutcomeGroups(),
      ]);
      // A slower, older response never replaces a newer request's result.
      if (ticket !== latest.current) return;
      setList(findings);
      setCoverage(cov);
      setGroups(outcomes);
      setError(null);
    } catch (e) {
      if (ticket !== latest.current) return;
      // A failed request clears what was shown: it belonged to an earlier
      // filter or scope and must not read as the current answer.
      setList(null);
      setCoverage(null);
      setGroups(null);
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [verdict, action, band, kev, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  const reset = (apply: () => void) => {
    apply();
    setOffset(0);
  };

  return (
    <MainLayout>
      <Head>
        <title>Patch priorities - Praxis</title>
      </Head>
      <div className="space-y-6 p-6">
        <PageHeader
          title="Patch priorities"
          subtitle="What to look at first, and why. Each ranking shows its inputs, and a missing input is never read as low risk."
          actions={<CveLookupBox />}
        />
        {error && (
          <p role="alert" className="text-sm text-danger">
            Could not load patch priorities: {error}
          </p>
        )}
        {!error && !list && <LoadingState />}
        {coverage && <CoveragePanel coverage={coverage} />}
        {list && (
          <section aria-label="Counts" data-testid="finding-counts" className="flex flex-wrap gap-4 text-sm">
            <span>
              Confirmed affected:{' '}
              <strong data-testid="count-confirmed">{list.counts.hosts.confirmed_affected}</strong>{' '}
              hosts
            </span>
            <span>
              Potentially vulnerable:{' '}
              <strong data-testid="count-potential">{list.counts.hosts.potentially_vulnerable}</strong>{' '}
              hosts
            </span>
            <span className="text-content-subtle">
              Potential matches are counted separately and are never added to confirmed ones.
            </span>
          </section>
        )}
        {groups && (
          <OutcomeGroups
            groups={groups}
            active={action}
            onSelect={(state) => reset(() => setAction(state))}
          />
        )}
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <label className="flex items-center gap-2">
            <span className="text-content-subtle">Verdict</span>
            <select
              className={nativeSelectClass}
              value={verdict}
              onChange={(e) => reset(() => setVerdict(e.target.value as VerdictFilter))}
            >
              {VERDICT_FILTERS.map((v) => (
                <option key={v || 'open'} value={v}>
                  {v ? VERDICT_LABELS[v] : 'Open findings'}
                </option>
              ))}
            </select>
          </label>
          <label className="flex items-center gap-2">
            <span className="text-content-subtle">Priority</span>
            <select
              className={nativeSelectClass}
              value={band}
              onChange={(e) => reset(() => setBand(e.target.value as PriorityBand | ''))}
            >
              <option value="">Any</option>
              {BAND_VALUES.map((b) => (
                <option key={b} value={b}>
                  {BAND_LABELS[b]}
                </option>
              ))}
            </select>
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={kev}
              onChange={(e) => reset(() => setKev(e.target.checked))}
            />
            Known exploited only
          </label>
          <button
            type="button"
            className="text-link hover:text-link-hover"
            onClick={() => reset(() => setVerdict('potentially_vulnerable'))}
          >
            Show potentially vulnerable
          </button>
        </div>
        {list && (
          <>
            <p className="text-xs text-content-subtle">{list.order}</p>
            <FindingsTable
              findings={list.items}
              firstRank={list.offset + 1}
              canReview={canWrite}
              onReviewed={() => void load()}
            />
            <div className="flex items-center gap-3 text-sm">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                className="text-link disabled:text-content-subtle"
              >
                Previous
              </button>
              <span className="text-content-muted">
                {list.total === 0 ? 0 : offset + 1}-{Math.min(offset + PAGE_SIZE, list.total)} of{' '}
                {list.total}
              </span>
              <button
                type="button"
                disabled={offset + PAGE_SIZE >= list.total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
                className="text-link disabled:text-content-subtle"
              >
                Next
              </button>
            </div>
          </>
        )}
      </div>
    </MainLayout>
  );
};

export default PatchPrioritiesPage;
