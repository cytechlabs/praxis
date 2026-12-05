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
import PriorityFilters, { type VerdictFilter } from '@/components/patch-findings/PriorityFilters';
import { PriorityCounts, PriorityPager } from '@/components/patch-findings/PriorityListSummary';
import { LoadingState, PageHeader } from '@/components/ui';
import { useAuth } from '@/context/AuthContext';
import {
  type FindingCoverage,
  type FindingList,
  getFindingCoverage,
  getOutcomeGroups,
  listFindings,
  type NextAction,
  type OutcomeGroups as Groups,
  type PriorityBand,
} from '@/services/patchFindingService';

const PAGE_SIZE = 50;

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
          <PriorityCounts counts={list.counts} />
        )}
        {groups && (
          <OutcomeGroups
            groups={groups}
            active={action}
            onSelect={(state) => reset(() => setAction(state))}
          />
        )}
        <PriorityFilters
          verdict={verdict}
          band={band}
          kev={kev}
          onVerdict={(value) => reset(() => setVerdict(value))}
          onBand={(value) => reset(() => setBand(value))}
          onKev={(value) => reset(() => setKev(value))}
        />
        {list && (
          <>
            <p className="text-xs text-content-subtle">{list.order}</p>
            <FindingsTable
              findings={list.items}
              firstRank={list.offset + 1}
              canReview={canWrite}
              onReviewed={() => void load()}
            />
            <PriorityPager
              offset={offset}
              pageSize={PAGE_SIZE}
              total={list.total}
              onOffset={setOffset}
            />
          </>
        )}
      </div>
    </MainLayout>
  );
};

export default PatchPrioritiesPage;
