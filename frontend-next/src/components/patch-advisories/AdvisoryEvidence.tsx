/**
 * Evidence behind one host advisory row, in three separate sections:
 * the vendor release data, the repository candidate observation, and the
 * installed package revision.
 *
 * The sections stay distinct on purpose. "No fix published by the vendor" is a
 * vendor fact, "repository candidate unknown" means no fresh repository
 * observation exists, and neither is the same as "no update available".
 */
import React from 'react';
import { type HostAdvisoryEvidence } from '@/services/patchAdvisoryService';
import { EligibilityHeader, PendingReassessment } from './AdvisoryEvidenceSummary';
import AdvisoryInstalledEvidence from './AdvisoryInstalledEvidence';
import AdvisoryRepositoryEvidence from './AdvisoryRepositoryEvidence';
import AdvisoryVendorEvidence from './AdvisoryVendorEvidence';

interface Props {
  evidence: HostAdvisoryEvidence | null | undefined;
  /** Revision of the advisory when the row was evaluated. */
  advisoryRevision?: string | null;
  className?: string;
}

const AdvisoryEvidence: React.FC<Props> = ({
  evidence,
  advisoryRevision,
  className = '',
}) => {
  if (!evidence) {
    return (
      <p className={`text-sm text-content-muted ${className}`}>
        No evidence was recorded for this row. Recompute this host to collect
        it.
      </p>
    );
  }

  const { host, vendor, repository, installed, eligibility, pending } = evidence;
  const revision = advisoryRevision ?? vendor?.source_revision ?? null;
  const arch = installed?.architecture ?? vendor?.arch ?? null;

  return (
    <div className={`space-y-3 ${className}`} data-testid="advisory-evidence">
      <EligibilityHeader host={host} eligibility={eligibility} arch={arch} />
      {pending && <PendingReassessment pending={pending} />}
      <div className="grid gap-3 md:grid-cols-3">
        <AdvisoryVendorEvidence vendor={vendor} revision={revision} />
        <AdvisoryRepositoryEvidence repository={repository} />
        <AdvisoryInstalledEvidence installed={installed} />
      </div>
    </div>
  );
};

export default AdvisoryEvidence;
