/**
 * Compact fleet advisory assessment summary.
 *
 * Self-contained: fetches the assessment unless a `summary` is supplied
 * (tests and embedding layouts that already hold the data). Reports how many
 * hosts are affected, how much of the fleet has been assessed, how many
 * findings are waiting on a vendor fix, and the freshness of each advisory
 * feed. Unknown findings are shown separately and never counted as clean.
 */
import React, { useEffect, useState } from 'react';
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import {
  type AssessmentSummary,
  FEED_FRESHNESS_ACCENT,
  FEED_FRESHNESS_LABELS,
  FEED_FRESHNESS_TONE,
  getAssessmentSummary,
} from '@/services/patchAdvisoryService';

interface Props {
  /** When provided, no request is made. */
  summary?: AssessmentSummary | null;
  className?: string;
  /** Narrow layout for side panels: two columns regardless of viewport. */
  compact?: boolean;
}

function formatCoverage(ratio: number | null): string {
  if (ratio === null || Number.isNaN(ratio)) return 'n/a';
  return `${Math.round(ratio * 100)}%`;
}

const Stat: React.FC<{
  label: string;
  value: React.ReactNode;
  hint?: string;
}> = ({ label, value, hint }) => (
  <div>
    <div className="text-xs uppercase tracking-wide text-content-subtle">
      {label}
    </div>
    <div className="text-xl font-bold tabular-nums text-content">{value}</div>
    {hint && <div className="text-xs text-content-subtle">{hint}</div>}
  </div>
);

const AdvisoryAssessmentSummary: React.FC<Props> = ({
  summary: summaryProp,
  className = '',
  compact = false,
}) => {
  const [fetched, setFetched] = useState<AssessmentSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const provided = summaryProp !== undefined;

  useEffect(() => {
    if (provided) return;
    let cancelled = false;
    getAssessmentSummary()
      .then((data) => {
        if (!cancelled) {
          setFetched(data);
          setError(null);
        }
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [provided]);

  const summary = provided ? summaryProp : fetched;
  const shell = `rounded border border-border bg-surface-raised ${compact ? 'p-3' : 'p-4'} ${className}`;
  const grid = compact
    ? 'grid grid-cols-2 gap-3'
    : 'grid grid-cols-2 gap-4 md:grid-cols-5';

  if (error) {
    return (
      <div className={shell} role="alert">
        <p className="text-sm text-danger">
          Could not load the advisory assessment: {error}
        </p>
      </div>
    );
  }
  if (!summary) {
    return (
      <div className={shell} role="status" aria-busy="true">
        <p className="text-sm text-content-muted">Loading assessment</p>
      </div>
    );
  }

  return (
    <div className={shell} data-testid="advisory-assessment-summary">
      <div className={grid}>
        <Stat
          label="Hosts affected"
          value={summary.hosts_affected}
          hint={`of ${summary.hosts_assessed} assessed`}
        />
        <Stat
          label="Hosts assessed"
          value={`${summary.hosts_assessed} / ${summary.hosts_total}`}
          hint={`Coverage ${formatCoverage(summary.coverage_ratio)}`}
        />
        <Stat
          label="Awaiting vendor fix"
          value={summary.awaiting_vendor_fix}
          hint="Affected, no fix published"
        />
        <Stat
          label="Unknown"
          value={summary.hosts_unknown}
          hint="Hosts with insufficient evidence"
        />
        <div>
          <div className="text-xs uppercase tracking-wide text-content-subtle">
            Last assessment
          </div>
          <div className="text-sm text-content">
            {summary.last_assessment_at ? (
              <FormattedTimestamp value={summary.last_assessment_at} />
            ) : (
              'No assessment yet'
            )}
          </div>
        </div>
      </div>

      {summary.kev && (
        <div
          className="mt-4 border-t border-border pt-3 text-sm"
          data-testid="assessment-kev"
        >
          <span className="text-content">Known exploited (CISA KEV): </span>
          {summary.kev.catalog.known ? (
            <>
              <span className="font-medium tabular-nums text-content">
                {summary.kev.findings}
              </span>{' '}
              <span className="text-content-muted">
                applicable finding{summary.kev.findings === 1 ? '' : 's'} on{' '}
                {summary.kev.hosts} host{summary.kev.hosts === 1 ? '' : 's'}
              </span>
              {summary.kev.catalog.freshness === 'stale' && (
                <span className="ml-2 text-xs text-warning">
                  catalog is stale, counts reflect its last load
                </span>
              )}
            </>
          ) : (
            <span className="text-content-muted">
              no catalog loaded, so exploitation status is unknown
            </span>
          )}
        </div>
      )}

      {summary.feeds.length > 0 && (
        <ul className="mt-4 space-y-1 border-t border-border pt-3 text-sm">
          {summary.feeds.map((feed) => (
            <li
              key={feed.source_kind}
              className="flex flex-wrap items-center gap-2"
              data-testid={`assessment-feed-${feed.source_kind}`}
            >
              <span
                className={`inline-block h-2 w-2 rounded-full ${FEED_FRESHNESS_ACCENT[feed.freshness_state]}`}
                aria-hidden="true"
              />
              <span className="text-content">{feed.label}</span>
              <Badge variant={FEED_FRESHNESS_TONE[feed.freshness_state]}>
                {FEED_FRESHNESS_LABELS[feed.freshness_state]}
              </Badge>
              <span className="text-xs text-content-subtle">
                {feed.last_success_at ? (
                  <>
                    Last refreshed{' '}
                    <FormattedTimestamp value={feed.last_success_at} />
                  </>
                ) : feed.enabled ? (
                  'Not refreshed yet'
                ) : (
                  'Not enabled'
                )}
                {feed.offline ? ' (offline mode)' : ''}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
};

export default AdvisoryAssessmentSummary;
