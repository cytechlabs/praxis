// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import AdvisoryEvidence from './AdvisoryEvidence';
import type { HostAdvisoryEvidence } from '@/services/patchAdvisoryService';

vi.mock('@/context/TimestampPreferencesContext', () => ({
  FormattedTimestamp: ({ value }: { value: string }) => <time>{value}</time>,
}));

const sparse: HostAdvisoryEvidence = {
  host: { distro_id: null, release: null, facts_collected_at: null },
  vendor: null,
  repository: { state: 'candidate', reason: null, observed_at: null, candidate_version: null, update_type: null },
  installed: null,
  eligibility: 'unknown',
};

const full: HostAdvisoryEvidence = {
  host: { distro_id: 'rhel', release: '9', facts_collected_at: '2026-11-01T00:00:00Z' },
  vendor: {
    source_kind: 'redhat_updateinfo',
    source_advisory_id: 'RHSA-1',
    source_revision: 'v4',
    observed_at: '2026-11-02T00:00:00Z',
    origin: 'feed',
    distro_id: 'rhel',
    release: '9',
    release_exact: true,
    state: 'fixed',
    package_kind: 'binary',
    package_name: 'nodejs',
    arch: 'x86_64',
    module: 'nodejs:20',
    fixed_version: '20.1',
    backport: null,
    publisher: null,
    urgency: null,
  },
  repository: {
    state: 'candidate',
    reason: null,
    observed_at: '2026-11-03T00:00:00Z',
    candidate_version: '20.2',
    candidate_epoch: 0,
    candidate_arch: 'x86_64',
    update_type: 'security',
  },
  installed: {
    name: 'nodejs',
    version: '20.0',
    epoch: 1,
    architecture: null,
    source_name: 'nodejs-src',
    source_version: null,
    compared_revision: null,
    distro_id: 'rhel',
    release: '9',
    observed_at: null,
  },
  eligibility: 'eligible',
  pending: { reason: 'corrected upstream', current: { source_revision: null, observed_at: null } },
};

const body = (id: string) => screen.getByTestId(id).textContent ?? '';

afterEach(cleanup);

describe('AdvisoryEvidence sections', () => {
  it.each([null, undefined])('asks for a recompute when the evidence is %s', (evidence) => {
    render(<AdvisoryEvidence evidence={evidence} />);
    expect(screen.getByText(/No evidence was recorded/)).toBeTruthy();
  });

  it('states what is unknown when nothing was matched or observed', () => {
    render(<AdvisoryEvidence evidence={sparse} />);
    expect(body('advisory-evidence')).toContain('Host unknown distro');
    expect(body('evidence-vendor')).toContain('No vendor release data matched this host.');
    expect(body('evidence-repository')).toContain('Not observed');
    expect(body('evidence-repository')).not.toContain('Candidate version');
    expect(body('evidence-installed')).toContain('not installed or has not been observed');
    expect(screen.queryByTestId('evidence-pending')).toBeNull();
  });

  it('shows module, epochs, architectures and a pending correction without a revision', () => {
    render(<AdvisoryEvidence evidence={full} />);
    expect(body('advisory-evidence')).toContain('Host rhel 9, x86_64');
    expect(body('evidence-vendor')).toContain('Module nodejs:20');
    expect(body('evidence-vendor')).toContain('revision v4');
    expect(body('evidence-vendor')).not.toContain('Publisher');
    expect(body('evidence-repository')).toContain('0:20.2');
    expect(body('evidence-repository')).toContain('security');
    expect(body('evidence-installed')).toContain('Epoch1');
    expect(body('evidence-installed')).toContain('Source packagenodejs-src');
    expect(body('evidence-installed')).toContain('ObservedNot observed');
    expect(body('evidence-pending')).toContain('Now published: no revision recorded.');
  });
});
