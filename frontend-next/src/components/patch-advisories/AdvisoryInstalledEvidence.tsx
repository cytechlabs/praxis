/** The installed package revision the host was evaluated with. */
import React from 'react';
import { type HostAdvisoryEvidence } from '@/services/patchAdvisoryService';
import { Field, Mono, ObservedAt, Section } from './AdvisoryEvidenceParts';

type Installed = NonNullable<HostAdvisoryEvidence['installed']>;

const SourcePackageField: React.FC<{ installed: Installed }> = ({ installed }) => {
  if (!installed.source_name) return null;
  return (
    <Field label="Source package">
      <Mono>
        {installed.source_name}
        {installed.source_version
          ? ` ${installed.source_version}`
          : ''}
      </Mono>
    </Field>
  );
};

const InstalledFields: React.FC<{ installed: Installed }> = ({ installed }) => (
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
    <SourcePackageField installed={installed} />
    <ObservedAt value={installed.observed_at} />
  </>
);

const AdvisoryInstalledEvidence: React.FC<{ installed: HostAdvisoryEvidence['installed'] }> = ({
  installed,
}) => (
  <Section title="Installed revision" testId="evidence-installed">
    {installed ? (
      <InstalledFields installed={installed} />
    ) : (
      <p className="text-content-muted">
        The package is not installed or has not been observed on this
        host.
      </p>
    )}
  </Section>
);

export default AdvisoryInstalledEvidence;
