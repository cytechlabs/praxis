/**
 * What the assessment can and cannot see: assessed and unassessed hosts, stale
 * or missing inventory, supported distributions and the last successful feed
 * refresh. Incomplete coverage is stated plainly so a short list is never read
 * as a clean fleet.
 */
import React from 'react';
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import type { FindingCoverage } from '@/services/patchFindingService';

const Stat: React.FC<{ label: string; value: React.ReactNode; testId?: string }> = ({
  label,
  value,
  testId,
}) => (
  <div className="rounded border border-border px-3 py-2" data-testid={testId}>
    <div className="text-xs text-content-subtle">{label}</div>
    <div className="text-lg font-semibold text-content">{value}</div>
  </div>
);

const CoveragePanel: React.FC<{ coverage: FindingCoverage }> = ({ coverage }) => (
  <section aria-label="Assessment coverage" data-testid="coverage-panel">
    <div className="mb-2 flex items-center gap-2">
      <h2 className="text-sm font-medium text-content">Assessment coverage</h2>
      <Badge variant={coverage.complete ? 'success' : 'warning'}>
        {coverage.complete ? 'Complete' : 'Incomplete'}
      </Badge>
    </div>
    <div className="grid grid-cols-2 gap-2 md:grid-cols-5">
      <Stat label="Hosts assessed" testId="cov-assessed" value={`${coverage.hosts_assessed} of ${coverage.hosts_total}`} />
      <Stat label="Hosts unassessed" testId="cov-unassessed" value={coverage.hosts_unassessed} />
      <Stat label="Assessments not current" testId="cov-not-current" value={coverage.hosts_not_current} />
      <Stat label="Inventory stale" testId="cov-stale" value={coverage.inventory.stale} />
      <Stat label="Inventory missing" testId="cov-missing" value={coverage.inventory.missing} />
      <Stat
        label="Last feed refresh"
        testId="cov-feed"
        value={
          coverage.last_feed_refresh_at ? (
            <FormattedTimestamp value={coverage.last_feed_refresh_at} />
          ) : (
            'never'
          )
        }
      />
    </div>
    <p className="mt-2 text-xs text-content-subtle">
      Inventory older than {coverage.inventory.max_age_hours} hours is stale. A host with stale or
      missing inventory, or no completed assessment, is unknown, not clear.
    </p>
    <p className="mt-1 text-xs text-content-subtle">
      Supported distributions:{' '}
      {coverage.supported_distributions.length
        ? coverage.supported_distributions.map((d) => `${d.distro_id} ${d.release}`).join(', ')
        : 'none (no vendor advisories imported)'}
    </p>
  </section>
);

export default CoveragePanel;
