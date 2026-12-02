/**
 * Exact CVE lookup. The address is bookmarkable and shareable; the server
 * rechecks the viewer's fleet scope on every request, so a shared link shows
 * only the hosts the viewer may see. A CVE absent from the catalog is reported
 * apart from one that was assessed and affects no host in scope.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { useRouter } from 'next/router';
import { ArrowLeft } from 'lucide-react';
import MainLayout from '@/components/MainLayout';
import CveLookupBox from '@/components/patch-findings/CveLookupBox';
import FindingsTable from '@/components/patch-findings/FindingsTable';
import RemediationPanel from '@/components/patch-remediation/RemediationPanel';
import { Badge, Button, LoadingState, nativeSelectClass, PageHeader } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import { useAuth } from '@/context/AuthContext';
import {
  type CveHostGroup,
  type CveLookup,
  type CveLookupHost,
  CVE_LOOKUP_STATUS_LABELS,
  FINDING_VERDICT_VALUES,
  type Finding,
  type FindingVerdict,
  lookupCve,
  NEXT_ACTION_LABELS,
  NEXT_ACTION_VALUES,
  type NextAction,
  REMEDIATION_LABELS,
  REMEDIATION_VALUES,
  type RemediationStatus,
  normalizeCveId,
  VERDICT_LABELS,
  VERDICT_TONE,
} from '@/services/patchFindingService';

const PAGE_SIZE = 50;

/** What the drill-down shows: every finding, one verdict, one outcome, or a
 *  group of hosts. Encoded as `kind:value` for the select. */
export type LookupView =
  | { kind: 'all' }
  | { kind: 'verdict'; value: FindingVerdict }
  | { kind: 'outcome'; value: NextAction }
  | { kind: 'remediation'; value: RemediationStatus }
  | { kind: 'fix'; value: FixFilter }
  | { kind: 'group'; value: CveHostGroup };

/** Hosts for which the vendor names a fixed version. */
export type FixFilter = 'published';
const FIX_LABELS: Record<FixFilter, string> = { published: 'Vendor fix published' };

const GROUP_LABELS: Record<CveHostGroup, string> = {
  with_finding: 'Hosts with a finding',
  assessed_no_finding: 'Assessed hosts without a finding',
  not_current: 'Assessed hosts whose assessment is not current',
  unassessed: 'Hosts that are not assessed',
};

function encodeView(view: LookupView): string {
  return view.kind === 'all' ? 'all' : `${view.kind}:${view.value}`;
}

function decodeView(text: string): LookupView {
  const [kind, value] = text.split(':');
  if (kind === 'verdict') return { kind, value: value as FindingVerdict };
  if (kind === 'outcome') return { kind, value: value as NextAction };
  if (kind === 'remediation') return { kind, value: value as RemediationStatus };
  if (kind === 'fix') return { kind, value: value as FixFilter };
  if (kind === 'group') return { kind, value: value as CveHostGroup };
  return { kind: 'all' };
}

const ALL: LookupView = { kind: 'all' };

/** The view named by a `?view=kind:value` link, or every finding when the link
 *  names nothing this page offers. */
export function viewFromQuery(text: string): LookupView {
  const view = decodeView(text);
  if (view.kind === 'verdict' && FINDING_VERDICT_VALUES.includes(view.value)) return view;
  if (view.kind === 'outcome' && NEXT_ACTION_VALUES.includes(view.value)) return view;
  if (view.kind === 'remediation' && REMEDIATION_VALUES.includes(view.value)) return view;
  if (view.kind === 'fix' && view.value in FIX_LABELS) return view;
  if (view.kind === 'group' && view.value in GROUP_LABELS) return view;
  return ALL;
}

const HostItems: React.FC<{ hosts: CveLookupHost[] }> = ({ hosts }) =>
  hosts.length === 0 ? (
    <p className="text-sm text-content-muted">No hosts in this group.</p>
  ) : (
    <table className="w-full text-left text-sm" data-testid="cve-host-items">
      <thead className="text-xs text-content-subtle">
        <tr>
          <th className="py-1">Host</th>
          <th>Environment</th>
          <th>Distribution</th>
          <th>Inventory</th>
          <th>Assessment</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-border">
        {hosts.map((h) => (
          <tr key={h.system_id}>
            <td className="py-1">
              <Link
                className="text-link hover:text-link-hover"
                href={`/systems/${h.system_id}`}
              >
                {h.hostname}
              </Link>
            </td>
            <td>{h.environment ?? 'unknown'}</td>
            <td>{`${h.distro_id ?? 'unknown'} ${h.release ?? ''}`.trim()}</td>
            <td>{h.inventory_state}</td>
            <td className="text-content-muted">{h.note}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );

const CveLookupPage: React.FC = () => {
  const router = useRouter();
  const { canWrite } = useAuth();
  const raw = typeof router.query.cveId === 'string' ? router.query.cveId : '';
  const cve = normalizeCveId(raw);
  const viewParam = typeof router.query.view === 'string' ? router.query.view : '';
  const [data, setData] = useState<CveLookup | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<LookupView>(() => viewFromQuery(viewParam));
  const [offset, setOffset] = useState(0);
  const latest = useRef(0);

  // A different CVE is a different page: nothing from the previous one stays.
  useEffect(() => {
    latest.current += 1;
    setData(null);
    setError(null);
    const next = viewFromQuery(viewParam);
    // The same view keeps its identity, so a link that names the view the page
    // already opened on does not repeat the request.
    setView((held) => (encodeView(held) === encodeView(next) ? held : next));
    setOffset(0);
  }, [cve, viewParam]);

  const load = useCallback(async () => {
    if (!cve) return;
    const ticket = ++latest.current;
    try {
      const result = await lookupCve(cve, {
        verdict: view.kind === 'verdict' ? view.value : undefined,
        outcome: view.kind === 'outcome' ? view.value : undefined,
        remediation: view.kind === 'remediation' ? view.value : undefined,
        fix: view.kind === 'fix' ? view.value : undefined,
        host_group: view.kind === 'group' ? view.value : undefined,
        offset,
        limit: PAGE_SIZE,
      });
      // A slower, older response never replaces a newer request's result.
      if (ticket !== latest.current) return;
      setData(result);
      setError(null);
    } catch (e) {
      if (ticket !== latest.current) return;
      // A failed request clears the old data: it may belong to another CVE,
      // another filter or an earlier scope, and must not read as the answer.
      setData(null);
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [cve, view, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  const choose = (next: LookupView) => {
    setView(next);
    setOffset(0);
  };
  const toggle = (next: LookupView) =>
    choose(encodeView(view) === encodeView(next) ? ALL : next);

  const from = data && data.total > 0 ? data.offset + 1 : 0;
  const to = data ? data.offset + data.items.length : 0;

  return (
    <MainLayout>
      <Head>
        <title>{cve ?? 'CVE lookup'} - Praxis</title>
      </Head>
      <div className="space-y-5 p-6">
        <Link
          href="/patch-priorities"
          className="inline-flex items-center gap-1 text-sm text-link hover:text-link-hover"
        >
          <ArrowLeft size={14} /> Back to patch priorities
        </Link>
        <PageHeader
          title={cve ?? 'CVE lookup'}
          subtitle={data?.title ?? 'Where this CVE stands across the hosts you can see.'}
          actions={<CveLookupBox initial={cve ?? ''} />}
        />
        {router.isReady && !cve && (
          <p role="alert" className="text-sm text-danger">
            &quot;{raw}&quot; is not a CVE identifier. Use the form CVE-2024-12345.
          </p>
        )}
        {error && (
          <p role="alert" className="text-sm text-danger">
            Could not look up {cve}: {error}
          </p>
        )}
        {cve && !data && !error && <LoadingState />}
        {data && (
          <>
            <section aria-label="Result" data-testid="cve-status" className="space-y-1">
              <Badge variant={data.status === 'affected_hosts' ? 'danger' : 'neutral'}>
                {CVE_LOOKUP_STATUS_LABELS[data.status]}
              </Badge>
              <p className="text-sm text-content-muted">
                {data.status === 'not_in_catalog' &&
                  'No advisory, CVE record or exploitation catalog entry Praxis holds names this CVE. That is different from a CVE that was assessed and affects nothing here.'}
                {data.status === 'assessed_no_affected_hosts' &&
                  'Praxis holds evidence for this CVE, every host in your scope has a current assessment, and none is affected or potentially vulnerable.'}
                {data.status === 'incomplete_assessment' &&
                  'No host is known to be affected, but some hosts are not assessed, are waiting for a recompute, have stale evidence or have findings the evidence cannot decide. They are unknown, not clear.'}
                {data.status === 'no_hosts_in_scope' &&
                  'There are no hosts in your scope to assess for this CVE.'}
                {data.status === 'affected_hosts' &&
                  'At least one host in your scope is confirmed or potentially affected.'}
              </p>
              <p className="text-sm text-content-muted">
                Known exploitation: {data.known_exploited.status.replace('_', ' ')}.{' '}
                <a
                  className="text-link hover:text-link-hover"
                  href={data.links.cve}
                  target="_blank"
                  rel="noreferrer"
                >
                  CVE record
                </a>
              </p>
            </section>
            <section aria-label="Counts" data-testid="cve-counts">
              <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
                {FINDING_VERDICT_VALUES.map((v) => (
                  <button
                    key={v}
                    type="button"
                    onClick={() => toggle({ kind: 'verdict', value: v })}
                    className="rounded border border-border px-3 py-2 text-left"
                    aria-pressed={encodeView(view) === `verdict:${v}`}
                    data-testid={`cve-count-${v}`}
                  >
                    <Badge variant={VERDICT_TONE[v]}>{VERDICT_LABELS[v]}</Badge>
                    <div className="mt-1 text-lg font-semibold text-content">
                      {data.counts.hosts[v]}
                    </div>
                    <div className="text-xs text-content-subtle">hosts</div>
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => toggle({ kind: 'group', value: 'assessed_no_finding' })}
                  className="rounded border border-border px-3 py-2 text-left"
                  aria-pressed={encodeView(view) === 'group:assessed_no_finding'}
                  data-testid="cve-count-no-finding"
                >
                  <Badge variant="neutral">Assessed and current, no finding</Badge>
                  <div className="mt-1 text-lg font-semibold text-content">
                    {data.counts.assessed_hosts_without_finding}
                  </div>
                  <div className="text-xs text-content-subtle">hosts</div>
                </button>
                <button
                  type="button"
                  onClick={() => toggle({ kind: 'group', value: 'not_current' })}
                  className="rounded border border-border px-3 py-2 text-left"
                  aria-pressed={encodeView(view) === 'group:not_current'}
                  data-testid="cve-count-not-current"
                >
                  <Badge variant="warning">Assessment not current</Badge>
                  <div className="mt-1 text-lg font-semibold text-content">
                    {data.counts.not_current_hosts_without_finding}
                  </div>
                  <div className="text-xs text-content-subtle">hosts</div>
                </button>
                <button
                  type="button"
                  onClick={() => toggle({ kind: 'group', value: 'unassessed' })}
                  className="rounded border border-border px-3 py-2 text-left"
                  aria-pressed={encodeView(view) === 'group:unassessed'}
                  data-testid="cve-count-unassessed"
                >
                  <Badge variant="neutral">Unassessed</Badge>
                  <div className="mt-1 text-lg font-semibold text-content">
                    {data.counts.unassessed_hosts}
                  </div>
                  <div className="text-xs text-content-subtle">hosts</div>
                </button>
              </div>
              <p className="mt-2 text-xs text-content-subtle">
                A host counts once per verdict. Potential matches are never added to confirmed
                ones.
              </p>
            </section>
            <section
              aria-label="Coverage"
              data-testid="cve-coverage"
              className="rounded border border-border px-3 py-2 text-sm"
            >
              <Badge variant={data.coverage.complete ? 'success' : 'warning'}>
                {data.coverage.complete ? 'Coverage complete' : 'Coverage incomplete'}
              </Badge>{' '}
              {data.coverage.hosts_assessed} of {data.coverage.hosts_in_scope} hosts assessed,{' '}
              {data.coverage.hosts_with_stale_or_missing_inventory} with stale or missing
              inventory, {data.coverage.hosts_not_current} not current.
              {data.coverage.stale_feeds.length > 0 && (
                <> Stale feeds: {data.coverage.stale_feeds.join(', ')}.</>
              )}
              {data.coverage.oldest_assessment_at && (
                <>
                  {' '}
                  Oldest assessment: <FormattedTimestamp value={data.coverage.oldest_assessment_at} />.
                </>
              )}
              {!data.coverage.complete && (
                <span className="text-content-muted">
                  {' '}
                  Hosts without fresh evidence are unknown, not clear.
                </span>
              )}
            </section>
            {data.by_distribution.length > 0 && (
              <section aria-label="By distribution" data-testid="cve-by-distribution">
                <h2 className="mb-1 text-sm font-medium text-content">By distribution</h2>
                <ul className="text-sm text-content-muted">
                  {data.by_distribution.map((d) => (
                    <li key={d.distribution}>
                      {d.distribution}: {d.hosts.confirmed_affected} confirmed,{' '}
                      {d.hosts.potentially_vulnerable} potential, {d.hosts.fixed} fixed,{' '}
                      {d.hosts.not_applicable} not applicable, {d.hosts.unknown} unknown
                    </li>
                  ))}
                </ul>
              </section>
            )}
            <div className="flex flex-wrap items-center gap-3 text-sm">
              <label className="flex items-center gap-2">
                <span className="text-content-subtle">Show</span>
                <select
                  aria-label="Show"
                  className={nativeSelectClass}
                  value={encodeView(view)}
                  onChange={(e) => choose(decodeView(e.target.value))}
                >
                  <option value="all">All findings</option>
                  <optgroup label="Verdict">
                    {FINDING_VERDICT_VALUES.map((v) => (
                      <option key={v} value={`verdict:${v}`}>
                        {VERDICT_LABELS[v]}
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="Outcome">
                    {NEXT_ACTION_VALUES.map((a) => (
                      <option key={a} value={`outcome:${a}`}>
                        {NEXT_ACTION_LABELS[a]}
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="Remediation">
                    {REMEDIATION_VALUES.filter((r) => r !== 'none').map((r) => (
                      <option key={r} value={`remediation:${r}`}>
                        {REMEDIATION_LABELS[r]}
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="Vendor fix">
                    {(Object.keys(FIX_LABELS) as FixFilter[]).map((f) => (
                      <option key={f} value={`fix:${f}`}>
                        {FIX_LABELS[f]}
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="Hosts">
                    {(Object.keys(GROUP_LABELS) as CveHostGroup[]).map((g) => (
                      <option key={g} value={`group:${g}`}>
                        {GROUP_LABELS[g]}
                      </option>
                    ))}
                  </optgroup>
                </select>
              </label>
              <span className="text-content-muted" data-testid="cve-range">
                {data.total === 0
                  ? `0 ${data.item_kind === 'host' ? 'host(s)' : 'finding(s)'}`
                  : `${from} to ${to} of ${data.total} ${data.item_kind === 'host' ? 'host(s)' : 'finding(s)'}`}
              </span>
              <Button
                size="sm"
                variant="secondary"
                disabled={data.offset <= 0}
                onClick={() => setOffset(Math.max(0, data.offset - PAGE_SIZE))}
              >
                Previous page
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={data.offset + data.items.length >= data.total}
                onClick={() => setOffset(data.offset + PAGE_SIZE)}
              >
                Next page
              </Button>
            </div>
            {data.status !== 'not_in_catalog' && (
              <div className="mb-4">
                <h2 className="mb-2 text-base font-medium text-content">Remediation</h2>
                <RemediationPanel cveId={data.cve_id} canStage={canWrite} />
              </div>
            )}
            {data.item_kind === 'host' ? (
              <HostItems hosts={data.items as CveLookupHost[]} />
            ) : (
              <FindingsTable
                findings={data.items as Finding[]}
                firstRank={data.offset + 1}
                canReview={canWrite}
                onReviewed={() => void load()}
              />
            )}
          </>
        )}
      </div>
    </MainLayout>
  );
};

export default CveLookupPage;
