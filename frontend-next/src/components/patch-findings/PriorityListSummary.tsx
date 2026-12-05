/** Fleet totals above the ranked list and paging below it. */
import React from 'react';
import { type FindingList } from '@/services/patchFindingService';

export const PriorityCounts: React.FC<{ counts: FindingList['counts'] }> = ({ counts }) => (
  <section aria-label="Counts" data-testid="finding-counts" className="flex flex-wrap gap-4 text-sm">
    <span>
      Confirmed affected:{' '}
      <strong data-testid="count-confirmed">{counts.hosts.confirmed_affected}</strong>{' '}
      hosts
    </span>
    <span>
      Potentially vulnerable:{' '}
      <strong data-testid="count-potential">{counts.hosts.potentially_vulnerable}</strong>{' '}
      hosts
    </span>
    <span className="text-content-subtle">
      Potential matches are counted separately and are never added to confirmed ones.
    </span>
  </section>
);

export const PriorityPager: React.FC<{
  offset: number;
  pageSize: number;
  total: number;
  onOffset: (offset: number) => void;
}> = ({ offset, pageSize, total, onOffset }) => (
  <div className="flex items-center gap-3 text-sm">
    <button
      type="button"
      disabled={offset === 0}
      onClick={() => onOffset(Math.max(0, offset - pageSize))}
      className="text-link disabled:text-content-subtle"
    >
      Previous
    </button>
    <span className="text-content-muted">
      {total === 0 ? 0 : offset + 1}-{Math.min(offset + pageSize, total)} of{' '}
      {total}
    </span>
    <button
      type="button"
      disabled={offset + pageSize >= total}
      onClick={() => onOffset(offset + pageSize)}
      className="text-link disabled:text-content-subtle"
    >
      Next
    </button>
  </div>
);
