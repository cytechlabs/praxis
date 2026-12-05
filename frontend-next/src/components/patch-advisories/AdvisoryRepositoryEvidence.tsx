/** What the host's repositories were last observed to offer. */
import React from 'react';
import { type HostAdvisoryEvidence, REPOSITORY_STATE_LABELS } from '@/services/patchAdvisoryService';
import { Aside, Field, Mono, ObservedAt, Section } from './AdvisoryEvidenceParts';

type Repository = HostAdvisoryEvidence['repository'];

/** The candidate's own epoch, when the listing reported one. */
const epochPrefix = (epoch: number | null | undefined): string =>
  epoch !== null && epoch !== undefined ? `${epoch}:` : '';

const CandidateField: React.FC<{ repository: Repository }> = ({ repository }) => {
  if (!repository.candidate_version) return null;
  return (
    <Field label="Candidate version">
      <Mono>
        {epochPrefix(repository.candidate_epoch)}
        {repository.candidate_version}
      </Mono>
      {repository.candidate_arch && <Aside>{repository.candidate_arch}</Aside>}
      {repository.update_type && <Aside>{repository.update_type}</Aside>}
    </Field>
  );
};

const AdvisoryRepositoryEvidence: React.FC<{ repository: Repository }> = ({ repository }) => (
  <Section title="Repository candidate" testId="evidence-repository">
    <Field label="State">
      {REPOSITORY_STATE_LABELS[repository.state]}
    </Field>
    <CandidateField repository={repository} />
    <ObservedAt value={repository.observed_at} />
    {repository.state === 'unknown' && (
      <Field label="Reason">
        {repository.reason ?? 'No fresh repository observation'}
      </Field>
    )}
  </Section>
);

export default AdvisoryRepositoryEvidence;
