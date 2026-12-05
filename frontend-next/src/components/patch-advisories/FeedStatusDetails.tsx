/** What one feed last did, when it is due, and anything that limits it. */
import React from 'react';
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import {
  FEED_RUN_STATUS_LABELS,
  FEED_RUN_STATUS_TONE,
  type FeedSource,
  isEnrichmentSource,
} from '@/services/patchAdvisoryService';
import { bounded, coverageEntries, RECORD_NOUNS } from './feedFormat';

const Detail: React.FC<{ label: string; children: React.ReactNode }> = ({
  label,
  children,
}) => (
  <div>
    <dt className="text-xs text-content-subtle">{label}</dt>
    <dd className="text-sm text-content">{children}</dd>
  </div>
);

const Timestamp: React.FC<{ value: string | null; missing: string }> = ({ value, missing }) =>
  value ? <FormattedTimestamp value={value} /> : <>{missing}</>;

const Revision: React.FC<{ value: string | null }> = ({ value }) =>
  value ? (
    <span className="break-all font-mono text-xs">
      {value}
    </span>
  ) : (
    <>-</>
  );

const OutcomeDetails: React.FC<{ source: FeedSource }> = ({ source }) => {
  const nouns = RECORD_NOUNS[source.source_kind];
  return (
    <>
      <Detail label="Last successful refresh">
        <Timestamp value={source.last_success_at} missing="Never" />
      </Detail>
      <Detail label="Source timestamp">
        <Timestamp value={source.last_source_timestamp} missing="-" />
      </Detail>
      <Detail label="Revision">
        <Revision value={source.last_revision} />
      </Detail>
      <Detail label={nouns.records}>
        {source.counts.advisories} ({source.counts.withdrawn} {nouns.withdrawn})
      </Detail>
    </>
  );
};

const StaleDeadline: React.FC<{ freshness: FeedSource['freshness'] }> = ({ freshness }) => (
  <Detail label="Stale deadline">
    {freshness.deadline_at ? (
      <>
        <FormattedTimestamp value={freshness.deadline_at} />
        {freshness.overdue && (
          <span className="ml-1 text-xs text-warning">overdue</span>
        )}
      </>
    ) : (
      '-'
    )}
    <div className="text-xs text-content-subtle">
      Stale after {freshness.stale_after_hours} hours without a
      refresh
    </div>
  </Detail>
);

const ScheduleDetails: React.FC<{ source: FeedSource }> = ({ source }) => (
  <>
    <StaleDeadline freshness={source.freshness} />
    <Detail label="Next expected refresh">
      <Timestamp value={source.schedule.next_expected_at} missing="-" />
    </Detail>
    <Detail label="Last attempt">
      <Timestamp value={source.schedule.last_attempt_at} missing="-" />
      {source.last_status && (
        <div className="mt-0.5">
          <Badge variant={FEED_RUN_STATUS_TONE[source.last_status]}>
            {FEED_RUN_STATUS_LABELS[source.last_status]}
          </Badge>
        </div>
      )}
    </Detail>
    <Detail label="Backlog">
      {source.backlog > 0
        ? `${source.backlog} awaiting processing`
        : 'None'}
    </Detail>
  </>
);

const StaleNotice: React.FC<{ freshness: FeedSource['freshness']; enrichment: boolean }> = ({
  freshness,
  enrichment,
}) => {
  if (freshness.state !== 'stale' || !freshness.stale_since) return null;
  return (
    <p className="mt-3 text-xs text-warning">
      Stale since <FormattedTimestamp value={freshness.stale_since} />.
      {enrichment
        ? 'The last loaded data keeps being used, marked with its age, until a refresh succeeds.'
        : 'Hosts are assessed against older advisory data until a refresh succeeds.'}
    </p>
  );
};

const CoverageEntry: React.FC<{ name: string; value: string }> = ({ name, value }) => (
  <li>
    <span className="text-content-muted">{name}:</span> {value}
  </li>
);

const Coverage: React.FC<{ coverage: Array<[string, string]> }> = ({ coverage }) => {
  if (coverage.length === 0) return null;
  return (
    <div className="mt-3">
      <div className="text-xs text-content-subtle">Coverage</div>
      <ul className="text-sm text-content">
        {coverage.map(([key, value]) => (
          <CoverageEntry key={key} name={key} value={value} />
        ))}
      </ul>
    </div>
  );
};

const LastError: React.FC<{ error: string | null; controlId: string }> = ({ error, controlId }) => {
  if (!error) return null;
  return (
    <div
      className="mt-3 max-h-24 overflow-auto rounded border border-danger/40 bg-danger/10 p-2 text-xs text-danger"
      data-testid={`${controlId}-last-error`}
    >
      <span className="font-medium">Last error: </span>
      <span className="break-words">{bounded(error)}</span>
    </div>
  );
};

const FeedStatusDetails: React.FC<{ source: FeedSource; controlId: string; offline: boolean }> = ({
  source,
  controlId,
  offline,
}) => (
  <>
    <dl className="grid grid-cols-2 gap-x-6 gap-y-3 md:grid-cols-4">
      <OutcomeDetails source={source} />
      <ScheduleDetails source={source} />
    </dl>

    <StaleNotice freshness={source.freshness} enrichment={isEnrichmentSource(source.source_kind)} />
    <Coverage coverage={coverageEntries(source.coverage)} />
    <LastError error={source.last_error} controlId={controlId} />
    {offline && source.enabled && (
      <p className="mt-3 text-xs text-content-subtle">
        Advisory feed offline mode is on for this feed.
      </p>
    )}
  </>
);

export default FeedStatusDetails;
