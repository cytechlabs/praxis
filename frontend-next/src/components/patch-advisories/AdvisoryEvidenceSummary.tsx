/** Eligibility, the host it was judged for, and any correction still pending. */
import React from 'react';
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import {
  ELIGIBILITY_LABELS,
  ELIGIBILITY_TONE,
  type HostAdvisoryEvidence,
} from '@/services/patchAdvisoryService';

type Pending = NonNullable<HostAdvisoryEvidence['pending']>;

export const EligibilityHeader: React.FC<{
  host: HostAdvisoryEvidence['host'];
  eligibility: HostAdvisoryEvidence['eligibility'];
  arch: string | null;
}> = ({ host, eligibility, arch }) => (
  <div className="flex flex-wrap items-center gap-2 text-sm">
    <span className="text-content-subtle">Eligibility</span>
    <Badge variant={ELIGIBILITY_TONE[eligibility]}>
      {ELIGIBILITY_LABELS[eligibility]}
    </Badge>
    <span className="text-xs text-content-subtle">
      Host {host.distro_id ?? 'unknown distro'} {host.release ?? ''}
      {arch ? `, ${arch}` : ''}
      {host.facts_collected_at && (
        <>
          {' '}
          (facts collected{' '}
          <FormattedTimestamp value={host.facts_collected_at} />)
        </>
      )}
    </span>
  </div>
);

const PublishedStatement: React.FC<{ current: Pending['current'] }> = ({ current }) => (
  <>
    {current.source_revision ? (
      <span className="font-mono">
        revision {current.source_revision}
      </span>
    ) : (
      'no revision recorded'
    )}
    {current.observed_at && (
      <>
        {', observed '}
        <FormattedTimestamp value={current.observed_at} />
      </>
    )}
  </>
);

export const PendingReassessment: React.FC<{ pending: Pending }> = ({ pending }) => (
  <div
    role="status"
    data-testid="evidence-pending"
    className="rounded border border-warning/40 bg-warning/10 p-3 text-sm text-warning"
  >
    <div className="font-semibold">Pending reassessment</div>
    <div>{pending.reason}.</div>
    <div className="mt-1 text-xs">
      Now published:{' '}
      <PublishedStatement current={pending.current} />
      . The vendor details below are from the statement this finding was
      evaluated against.
    </div>
  </div>
);
