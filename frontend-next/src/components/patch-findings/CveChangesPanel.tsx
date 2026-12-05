/**
 * Recent CVE status changes for the activity menu.
 *
 * Grouped by CVE for the hosts the viewer may see: each change keeps the time
 * Praxis first observed it and its meaning, while the line beneath reads where
 * those hosts stand now. The server limits every count to the viewer's fleet
 * scope; nothing here derives a verdict or widens what is shown.
 */
import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import {
  type CveChange,
  type CveChangeKind,
  type CveChanges,
  getCveChanges,
  REMEDIATION_LABELS,
  type RemediationStatus,
  VERDICT_LABELS,
  type FindingVerdict,
} from '@/services/patchFindingService';
import type { AdvisoryTone } from '@/services/patchAdvisoryService';

const KIND_TONE: Record<CveChangeKind, AdvisoryTone> = {
  exposure_confirmed: 'danger',
  vendor_fix_published: 'info',
  update_available: 'info',
  verification_pending: 'warning',
  verified_fixed: 'success',
  still_affected: 'danger',
};

const REFRESH_MS = 60_000;

const plural = (n: number, noun: string) => `${n} ${noun}${n === 1 ? '' : 's'}`;

function currentLine(item: CveChange): string {
  const { current } = item;
  const parts = Object.entries(current.by_verdict)
    .filter(([, count]) => count > 0)
    .map(([verdict, count]) =>
      verdict === 'no_finding'
        ? `${count} with no finding`
        : `${count} ${(VERDICT_LABELS[verdict as FindingVerdict] ?? verdict).toLowerCase()}`,
    );
  const remediation = Object.entries(current.by_remediation)
    .filter(([, count]) => count > 0)
    .map(
      ([status, count]) =>
        `${count} ${(REMEDIATION_LABELS[status as RemediationStatus] ?? status).toLowerCase()}`,
    );
  const offers = current.hosts_with_update_offer;
  const tail = [
    remediation.length ? `remediation: ${remediation.join(', ')}` : '',
    offers ? `${plural(offers, 'host')} with an update offered` : '',
  ].filter(Boolean);
  const totals = `Now: ${parts.join(', ') || 'no hosts'} of ${plural(current.hosts, 'host')}`;
  return tail.length ? `${totals}; ${tail.join('; ')}` : totals;
}

interface Props {
  /** When provided, no request is made. */
  changes?: CveChanges | null;
  limit?: number;
}

const CveChangesPanel: React.FC<Props> = ({ changes: provided, limit = 8 }) => {
  const [fetched, setFetched] = useState<CveChanges | null>(null);
  const [error, setError] = useState<string | null>(null);
  const supplied = provided !== undefined;

  useEffect(() => {
    if (supplied) return;
    let cancelled = false;
    const load = () =>
      getCveChanges({ limit })
        .then((data) => {
          if (cancelled) return;
          setFetched(data);
          setError(null);
        })
        .catch((e) => {
          // Keep the last good data on screen; say that it could not refresh.
          if (!cancelled) setError(e instanceof Error ? e.message : String(e));
        });
    void load();
    const timer = setInterval(load, REFRESH_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [supplied, limit]);

  const data = supplied ? provided : fetched;

  return (
    <section data-testid="cve-changes" aria-label="Fleet CVE changes">
      <Link
        href="/patch-priorities"
        className="mb-1.5 block text-[10px] uppercase tracking-wider text-content-subtle font-medium hover:text-content"
      >
        CVE status changes
      </Link>
      {error && (
        <p className="mb-1 text-xs text-danger" role="alert">
          Could not refresh CVE changes: {error}
        </p>
      )}
      {!data && !error && (
        <p className="text-xs text-content-muted" role="status" aria-busy="true">
          Loading CVE changes
        </p>
      )}
      {data && data.items.length === 0 && (
        <p className="text-xs text-content-subtle" data-testid="cve-changes-empty">
          No CVE status changes in the last {data.window_days} days for your hosts.
        </p>
      )}
      {data && data.items.length > 0 && (
        <ul className="space-y-2">
          {data.items.map((item) => (
            <li
              key={item.cve_id}
              className="rounded border border-border bg-surface-raised p-2"
              data-testid={`cve-change-${item.cve_id}`}
            >
              <div className="flex items-center justify-between gap-2">
                <Link
                  href={item.href}
                  className="text-xs font-medium text-link hover:text-link-hover"
                >
                  {item.cve_id}
                </Link>
                {item.latest_change_at && (
                  <span className="text-[10px] text-content-subtle">
                    <FormattedTimestamp value={item.latest_change_at} />
                  </span>
                )}
              </div>
              <ul className="mt-1 space-y-0.5">
                {item.transitions.map((t) => (
                  <li key={t.kind} className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs">
                    <Badge variant={KIND_TONE[t.kind]}>{t.label}</Badge>
                    <Link
                      href={t.href}
                      className="text-content-muted hover:text-content"
                      title={t.first_at ? `First observed ${t.first_at}` : undefined}
                    >
                      {plural(t.hosts, 'host')}
                      {t.current_hosts !== t.hosts ? ` (${t.current_hosts} now)` : ''}
                    </Link>
                    {t.first_at && (
                      <span
                        className="text-[10px] text-content-subtle"
                        title={
                          t.episodes > 1 && t.repeated_hosts
                            ? `Repeated on ${plural(t.repeated_hosts, 'host')}`
                            : undefined
                        }
                      >
                        since <FormattedTimestamp value={t.first_at} />
                        {t.episodes > 1 && t.latest_at && (
                          <>
                            , repeated {t.episodes} times, latest{' '}
                            <FormattedTimestamp value={t.latest_at} />
                          </>
                        )}
                      </span>
                    )}
                    {t.episodes > 1 && t.occurrence_times && t.occurrence_times.length > 1 && (
                      <span
                        className="w-full text-[10px] text-content-subtle"
                        data-testid={`occurrences-${t.kind}`}
                      >
                        Occurred{' '}
                        {t.occurrence_times.map((at, i) => (
                          <React.Fragment key={at + i}>
                            {i > 0 && ', '}
                            <FormattedTimestamp value={at} />
                          </React.Fragment>
                        ))}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
              <p className="mt-1 text-[11px] text-content-muted">{currentLine(item)}</p>
            </li>
          ))}
        </ul>
      )}
      {data && data.total > data.items.length && (
        <Link
          href="/patch-priorities"
          className="mt-1 block text-[11px] text-link hover:text-link-hover"
        >
          {data.total - data.items.length} more CVEs with changes
        </Link>
      )}
    </section>
  );
};

export default CveChangesPanel;
