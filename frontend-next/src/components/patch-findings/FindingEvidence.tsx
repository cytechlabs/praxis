/** The observations, vendor statement and links behind one finding. */
import React from 'react';
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import { type Finding } from '@/services/patchFindingService';
import { Row } from './FindingDetailRows';

const RepositoryListing: React.FC<{ repository: Finding['evidence']['repository'] }> = ({
  repository,
}) => (
  <span data-testid="repository-evidence">
    {repository.state ?? 'unknown'}
    {repository.reason
      ? `: ${repository.reason}`
      : ''}
    {repository.observed_at && (
      <>
        {' '}
        observed <FormattedTimestamp value={repository.observed_at} />
      </>
    )}
    {repository.source
      ? ` from ${repository.source}`
      : ''}
  </span>
);

const ObservationRows: React.FC<{ evidence: Finding['evidence'] }> = ({ evidence }) => (
  <>
    <Row label="Installed inventory">
      {evidence.installed.state}
      {evidence.installed.observed_at && (
        <>
          {' '}
          (<FormattedTimestamp value={evidence.installed.observed_at} />)
        </>
      )}
    </Row>
    <Row label="Repository listing">
      <RepositoryListing repository={evidence.repository} />
    </Row>
  </>
);

const VendorRow: React.FC<{
  vendor: Finding['vendor'];
  backportReleased: Finding['backport_released'];
}> = ({
  vendor,
  backportReleased,
}) =>
  vendor ? (
    <Row label="Vendor advisory">
      {vendor.source_advisory_id} ({vendor.severity}), vendor state{' '}
      {vendor.state}
      {backportReleased && (
        <Badge variant="success" className="ml-2">
          Backport released
        </Badge>
      )}
      {vendor.superseded && (
        <Badge variant="warning" className="ml-2">
          Pending reassessment
        </Badge>
      )}
    </Row>
  ) : null;

const ExploitationRow: React.FC<{ exploitation: Finding['exploitation'] }> = ({ exploitation }) =>
  exploitation ? (
    <Row label="Known exploitation">
      {exploitation.status.replace('_', ' ')}
      {exploitation.catalog_freshness
        ? ` (catalog ${exploitation.catalog_freshness})`
        : ''}
    </Row>
  ) : null;

const EvidenceLinks: React.FC<Pick<Finding, 'links' | 'advisories'>> = ({ links, advisories }) => (
  <ul className="mt-1 flex flex-wrap gap-3">
    {links.cve && (
      <li>
        <a
          className="text-link hover:text-link-hover"
          href={links.cve}
          target="_blank"
          rel="noreferrer"
        >
          CVE record
        </a>
      </li>
    )}
    {advisories.map((a) => (
      <li key={a.id}>
        <a className="text-link hover:text-link-hover" href={`/patch-advisories/${a.id}`}>
          {a.source_advisory_id}
        </a>
      </li>
    ))}
  </ul>
);

const FindingEvidence: React.FC<{ finding: Finding }> = ({ finding }) => {
  const { package: pkg } = finding;
  return (
    <section aria-label="Evidence">
      <h4 className="mb-1 font-medium text-content">Evidence</h4>
      <dl>
        <Row label="Package">
          {pkg.name}
          {pkg.arch ? ` (${pkg.arch})` : ''}
        </Row>
        <Row label="Installed">{pkg.installed_version ?? 'unknown'}</Row>
        <Row label="Candidate in repositories">
          {pkg.candidate_version ?? 'none offered by a fresh listing'}
        </Row>
        <Row label="Fixed version">{pkg.fixed_version ?? 'no vendor fix published'}</Row>
        <ObservationRows evidence={finding.evidence} />
        <VendorRow vendor={finding.vendor} backportReleased={finding.backport_released} />
        <ExploitationRow exploitation={finding.exploitation} />
        <Row label="Next action">
          {finding.next_action.label}. {finding.next_action.why}
        </Row>
        <Row label="Last changed">
          {finding.last_change_at ? <FormattedTimestamp value={finding.last_change_at} /> : 'unknown'}
        </Row>
      </dl>
      <EvidenceLinks links={finding.links} advisories={finding.advisories} />
    </section>
  );
};

export default FindingEvidence;
