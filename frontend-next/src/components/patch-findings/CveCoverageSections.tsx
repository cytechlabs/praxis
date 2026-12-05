/** How much of the fleet the answer covers, overall and per distribution. */
import React from 'react';
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import { type CveLookup } from '@/services/patchFindingService';

const CoverageCaveats: React.FC<{ coverage: CveLookup['coverage'] }> = ({ coverage }) => (
  <>
    {coverage.stale_feeds.length > 0 && (
      <> Stale feeds: {coverage.stale_feeds.join(', ')}.</>
    )}
    {coverage.oldest_assessment_at && (
      <>
        {' '}
        Oldest assessment: <FormattedTimestamp value={coverage.oldest_assessment_at} />.
      </>
    )}
    {!coverage.complete && (
      <span className="text-content-muted">
        {' '}
        Hosts without fresh evidence are unknown, not clear.
      </span>
    )}
  </>
);

export const CveCoverageSection: React.FC<{ coverage: CveLookup['coverage'] }> = ({
  coverage,
}) => (
  <section
    aria-label="Coverage"
    data-testid="cve-coverage"
    className="rounded border border-border px-3 py-2 text-sm"
  >
    <Badge variant={coverage.complete ? 'success' : 'warning'}>
      {coverage.complete ? 'Coverage complete' : 'Coverage incomplete'}
    </Badge>{' '}
    {coverage.hosts_assessed} of {coverage.hosts_in_scope} hosts assessed,{' '}
    {coverage.hosts_with_stale_or_missing_inventory} with stale or missing
    inventory, {coverage.hosts_not_current} not current.
    <CoverageCaveats coverage={coverage} />
  </section>
);

const DistributionItem: React.FC<{ entry: CveLookup['by_distribution'][number] }> = ({
  entry,
}) => (
  <li>
    {entry.distribution}: {entry.hosts.confirmed_affected} confirmed,{' '}
    {entry.hosts.potentially_vulnerable} potential, {entry.hosts.fixed} fixed,{' '}
    {entry.hosts.not_applicable} not applicable, {entry.hosts.unknown} unknown
  </li>
);

export const CveDistributionSection: React.FC<{
  distributions: CveLookup['by_distribution'];
}> = ({ distributions }) => {
  if (distributions.length === 0) return null;
  return (
    <section aria-label="By distribution" data-testid="cve-by-distribution">
      <h2 className="mb-1 text-sm font-medium text-content">By distribution</h2>
      <ul className="text-sm text-content-muted">
        {distributions.map((d) => (
          <DistributionItem key={d.distribution} entry={d} />
        ))}
      </ul>
    </section>
  );
};
