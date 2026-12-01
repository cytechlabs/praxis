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
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import {
  BACKPORT_LABELS,
  ELIGIBILITY_LABELS,
  ELIGIBILITY_TONE,
  type HostAdvisoryEvidence,
  REPOSITORY_STATE_LABELS,
  VENDOR_STATE_LABELS,
  VENDOR_STATE_TONE,
} from '@/services/patchAdvisoryService';

interface Props {
  evidence: HostAdvisoryEvidence | null | undefined;
  /** Revision of the advisory when the row was evaluated. */
  advisoryRevision?: string | null;
  className?: string;
}

const Section: React.FC<{
  title: string;
  testId: string;
  children: React.ReactNode;
}> = ({ title, testId, children }) => (
  <section
    className="rounded border border-border bg-surface-sunken/40 p-3"
    data-testid={testId}
    aria-label={title}
  >
    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-content-subtle">
      {title}
    </h4>
    <dl className="space-y-1 text-sm">{children}</dl>
  </section>
);

const Field: React.FC<{ label: string; children: React.ReactNode }> = ({
  label,
  children,
}) => (
  <div className="flex flex-wrap gap-x-2">
    <dt className="text-content-subtle">{label}</dt>
    <dd className="text-content">{children}</dd>
  </div>
);

const Mono: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <span className="font-mono">{children}</span>
);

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

      {pending && (
        <div
          role="status"
          data-testid="evidence-pending"
          className="rounded border border-warning/40 bg-warning/10 p-3 text-sm text-warning"
        >
          <div className="font-semibold">Pending reassessment</div>
          <div>{pending.reason}.</div>
          <div className="mt-1 text-xs">
            Now published:{' '}
            {pending.current.source_revision ? (
              <span className="font-mono">
                revision {pending.current.source_revision}
              </span>
            ) : (
              'no revision recorded'
            )}
            {pending.current.observed_at && (
              <>
                {', observed '}
                <FormattedTimestamp value={pending.current.observed_at} />
              </>
            )}
            . The vendor details below are from the statement this finding was
            evaluated against.
          </div>
        </div>
      )}

      <div className="grid gap-3 md:grid-cols-3">
        <Section title="Vendor release" testId="evidence-vendor">
          {vendor ? (
            <>
              <Field label="Release">
                {vendor.distro_id} {vendor.release}
                <span className="ml-2 text-xs text-content-subtle">
                  {vendor.release_exact
                    ? 'Exact release match'
                    : 'Matched the latest stream for this distro'}
                </span>
              </Field>
              <Field label="Vendor state">
                <Badge variant={VENDOR_STATE_TONE[vendor.state]}>
                  {VENDOR_STATE_LABELS[vendor.state]}
                </Badge>
                {vendor.superseded && (
                  <Badge variant="warning" className="ml-2">
                    Superseded
                  </Badge>
                )}
              </Field>
              <Field label="Fixed version">
                {vendor.fixed_version ? (
                  <Mono>{vendor.fixed_version}</Mono>
                ) : (
                  <span className="text-content-muted">
                    No fix published by the vendor
                  </span>
                )}
                {vendor.backport && (
                  <Badge variant="info" className="ml-2">
                    {BACKPORT_LABELS[vendor.backport]}
                  </Badge>
                )}
              </Field>
              <Field label="Package">
                <Mono>{vendor.package_name}</Mono>
                {vendor.package_kind === 'source' && (
                  <span className="ml-2 text-xs text-content-subtle">
                    Source package
                  </span>
                )}
                {vendor.arch ? (
                  <span className="ml-2 text-xs text-content-subtle">
                    {vendor.arch}
                  </span>
                ) : null}
                {vendor.module ? (
                  <span className="ml-2 text-xs text-content-subtle">
                    Module {vendor.module}
                  </span>
                ) : null}
              </Field>
              <Field label="Advisory">
                <Mono>{vendor.source_advisory_id}</Mono>
                {revision && (
                  <span className="ml-2 text-xs text-content-subtle">
                    revision {revision}
                  </span>
                )}
              </Field>
              <Field label="Observed">
                {vendor.observed_at ? (
                  <FormattedTimestamp value={vendor.observed_at} />
                ) : (
                  <span className="text-content-muted">Not observed</span>
                )}
              </Field>
              {vendor.publisher && (
                <Field label="Publisher">{vendor.publisher}</Field>
              )}
              {vendor.urgency && (
                <Field label="Urgency">{vendor.urgency}</Field>
              )}
            </>
          ) : (
            <p className="text-content-muted">
              No vendor release data matched this host.
            </p>
          )}
        </Section>

        <Section title="Repository candidate" testId="evidence-repository">
          <Field label="State">
            {REPOSITORY_STATE_LABELS[repository.state]}
          </Field>
          {repository.candidate_version && (
            <Field label="Candidate version">
              <Mono>
                {repository.candidate_epoch !== null &&
                repository.candidate_epoch !== undefined
                  ? `${repository.candidate_epoch}:`
                  : ''}
                {repository.candidate_version}
              </Mono>
              {repository.candidate_arch && (
                <span className="ml-2 text-xs text-content-subtle">
                  {repository.candidate_arch}
                </span>
              )}
              {repository.update_type && (
                <span className="ml-2 text-xs text-content-subtle">
                  {repository.update_type}
                </span>
              )}
            </Field>
          )}
          <Field label="Observed">
            {repository.observed_at ? (
              <FormattedTimestamp value={repository.observed_at} />
            ) : (
              <span className="text-content-muted">Not observed</span>
            )}
          </Field>
          {repository.state === 'unknown' && (
            <Field label="Reason">
              {repository.reason ?? 'No fresh repository observation'}
            </Field>
          )}
        </Section>

        <Section title="Installed revision" testId="evidence-installed">
          {installed ? (
            <>
              <Field label="Package">
                <Mono>{installed.name}</Mono>
              </Field>
              <Field label="Version">
                <Mono>{installed.version}</Mono>
              </Field>
              {installed.epoch !== null && installed.epoch !== undefined && (
                <Field label="Epoch">
                  <Mono>{installed.epoch}</Mono>
                </Field>
              )}
              {installed.architecture && (
                <Field label="Architecture">{installed.architecture}</Field>
              )}
              {installed.source_name && (
                <Field label="Source package">
                  <Mono>
                    {installed.source_name}
                    {installed.source_version
                      ? ` ${installed.source_version}`
                      : ''}
                  </Mono>
                </Field>
              )}
              <Field label="Observed">
                {installed.observed_at ? (
                  <FormattedTimestamp value={installed.observed_at} />
                ) : (
                  <span className="text-content-muted">Not observed</span>
                )}
              </Field>
            </>
          ) : (
            <p className="text-content-muted">
              The package is not installed or has not been observed on this
              host.
            </p>
          )}
        </Section>
      </div>
    </div>
  );
};

export default AdvisoryEvidence;
