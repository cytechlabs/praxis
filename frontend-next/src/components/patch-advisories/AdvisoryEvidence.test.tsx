// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import AdvisoryEvidence from './AdvisoryEvidence';
import type { HostAdvisoryEvidence } from '@/services/patchAdvisoryService';

const VENDOR: NonNullable<HostAdvisoryEvidence['vendor']> = {
  source_kind: 'debian_security',
  source_advisory_id: 'DSA-5000-1',
  source_revision: 'r7',
  observed_at: '2026-11-02T03:00:00Z',
  origin: 'feed',
  distro_id: 'debian',
  release: '12',
  release_exact: true,
  state: 'fixed',
  package_kind: 'binary',
  package_name: 'openssl',
  arch: null,
  fixed_version: '3.0.11-1',
  backport: null,
  publisher: 'Debian Security Team',
  urgency: 'high',
};

const INSTALLED: NonNullable<HostAdvisoryEvidence['installed']> = {
  name: 'openssl',
  version: '3.0.9-1',
  epoch: null,
  architecture: 'amd64',
  source_name: null,
  source_version: null,
  compared_revision: '3.0.9-1',
  distro_id: 'debian',
  release: '12',
  observed_at: '2026-11-01T02:00:00Z',
};

function evidence(over: Partial<HostAdvisoryEvidence> = {}): HostAdvisoryEvidence {
  return {
    host: {
      distro_id: 'debian',
      release: '12',
      facts_collected_at: '2026-11-01T00:00:00Z',
    },
    vendor: { ...VENDOR },
    repository: {
      state: 'candidate',
      reason: null,
      observed_at: '2026-11-01T01:00:00Z',
      candidate_version: '3.0.11-1',
      update_type: 'security',
    },
    installed: { ...INSTALLED },
    eligibility: 'eligible',
    ...over,
  };
}

const vendor = () => within(screen.getByTestId('evidence-vendor'));
const repo = () => within(screen.getByTestId('evidence-repository'));
const installed = () => within(screen.getByTestId('evidence-installed'));

afterEach(cleanup);

describe('AdvisoryEvidence', () => {
  it('renders the three sections separately', () => {
    render(<AdvisoryEvidence evidence={evidence()} advisoryRevision="r7" />);
    expect(vendor().getByText('3.0.11-1')).toBeTruthy();
    expect(vendor().getByText('DSA-5000-1')).toBeTruthy();
    expect(vendor().getByText(/revision r7/)).toBeTruthy();
    expect(vendor().getByText('Exact release match')).toBeTruthy();
    expect(repo().getByText('Candidate available')).toBeTruthy();
    expect(installed().getByText('3.0.9-1')).toBeTruthy();
    expect(installed().getByText('amd64')).toBeTruthy();
  });

  it('shows the vendor observation time apart from revision, repository and installed times', () => {
    render(<AdvisoryEvidence evidence={evidence()} advisoryRevision="r7" />);
    const observed = (section: ReturnType<typeof vendor>) =>
      section.getByText('Observed').parentElement?.textContent ?? '';
    const vendorSeen = observed(vendor());
    const repositorySeen = observed(repo());
    const installedSeen = observed(installed());
    expect(vendorSeen).toMatch(/Observed/);
    // three different observations, never one time standing in for another
    expect(new Set([vendorSeen, repositorySeen, installedSeen]).size).toBe(3);
    expect(vendor().getByText(/revision r7/)).toBeTruthy();
  });

  it('says the vendor data was not observed when no observation time exists', () => {
    render(
      <AdvisoryEvidence
        evidence={evidence({
          vendor: { ...VENDOR, observed_at: null },
        })}
      />,
    );
    const field = vendor().getByText('Observed').parentElement;
    expect(field?.textContent).toMatch(/Not observed/);
  });

  it('shows a superseded finding as pending, keeping revision, fix and time of one statement', () => {
    render(
      <AdvisoryEvidence
        advisoryRevision="r7"
        evidence={evidence({
          eligibility: 'pending_reassessment',
          vendor: { ...VENDOR, superseded: true, fixed_version: '2' },
          pending: {
            reason:
              'the publisher corrected this advisory and the host has not been reassessed against it yet',
            current: { source_revision: 'r8', observed_at: '2026-11-05T09:00:00Z' },
          },
        })}
      />,
    );
    const root = screen.getByTestId('advisory-evidence');
    expect(within(root).getAllByText('Pending reassessment').length).toBeGreaterThan(1);
    const banner = within(screen.getByTestId('evidence-pending'));
    expect(banner.getByText(/has not been reassessed against it yet/)).toBeTruthy();
    expect(banner.getByText(/revision r8/)).toBeTruthy();
    // the vendor section still describes the statement the finding was built
    // from: its own revision, fix and observation time, marked superseded
    expect(vendor().getByText('Superseded')).toBeTruthy();
    expect(vendor().getByText(/revision r7/)).toBeTruthy();
    expect(vendor().queryByText(/revision r8/)).toBeNull();
    expect(vendor().getByText('2')).toBeTruthy();
    const vendorTime = vendor().getByText('Observed').parentElement?.textContent ?? '';
    const bannerText = screen.getByTestId('evidence-pending').textContent ?? '';
    expect(vendorTime).not.toBe('');
    expect(bannerText).toMatch(/observed/);
  });

  it('shows no pending notice once the finding is current', () => {
    render(<AdvisoryEvidence evidence={evidence()} advisoryRevision="r7" />);
    expect(screen.queryByTestId('evidence-pending')).toBeNull();
    expect(screen.queryByText('Superseded')).toBeNull();
  });

  it('reads a pending vendor fix as awaiting, not as unknown or fixed', () => {
    render(
      <AdvisoryEvidence
        evidence={evidence({
          eligibility: 'awaiting_vendor_fix',
          vendor: {
            ...VENDOR,
            state: 'affected',
            fixed_version: null,
          },
        })}
      />,
    );
    const root = screen.getByTestId('advisory-evidence');
    expect(within(root).getByText('Awaiting vendor fix')).toBeTruthy();
    expect(vendor().getByText('Affected, no fix published')).toBeTruthy();
    expect(vendor().getByText('No fix published by the vendor')).toBeTruthy();
    expect(within(root).queryByText(/Insufficient evidence/)).toBeNull();
    expect(within(root).queryByText('Fixed')).toBeNull();
  });

  it('reads insufficient evidence as unknown, not as awaiting a fix', () => {
    render(
      <AdvisoryEvidence evidence={evidence({ eligibility: 'unknown', vendor: null })} />,
    );
    const root = screen.getByTestId('advisory-evidence');
    expect(within(root).getByText('Insufficient evidence')).toBeTruthy();
    expect(within(root).queryByText(/Awaiting vendor fix/)).toBeNull();
    expect(vendor().getByText(/No vendor release data matched/)).toBeTruthy();
  });

  it('shows the reason for an unknown repository state, never "no update"', () => {
    render(
      <AdvisoryEvidence
        evidence={evidence({
          eligibility: 'repository_unknown',
          repository: {
            state: 'unknown',
            reason: 'Repository metadata is older than 7 days',
            observed_at: null,
            candidate_version: null,
            update_type: null,
          },
        })}
      />,
    );
    expect(repo().getAllByText('Repository candidate unknown').length).toBeGreaterThan(0);
    expect(repo().getByText('Repository metadata is older than 7 days')).toBeTruthy();
    expect(repo().getByText('Not observed')).toBeTruthy();
    expect(screen.getByTestId('advisory-evidence').textContent).not.toMatch(
      /no update available/i,
    );
  });

  it('shows a backport badge only when a backport is recorded', () => {
    const base = evidence();
    const { unmount } = render(<AdvisoryEvidence evidence={base} />);
    expect(screen.queryByText('Vendor backport')).toBeNull();
    expect(screen.queryByText('Upstream version')).toBeNull();
    unmount();

    render(
      <AdvisoryEvidence
        evidence={evidence({
          vendor: { ...VENDOR, backport: 'vendor_backport' },
        })}
      />,
    );
    expect(vendor().getByText('Vendor backport')).toBeTruthy();
  });

  it('shows the installed epoch only when it is present', () => {
    const base = evidence();
    const { unmount } = render(<AdvisoryEvidence evidence={base} />);
    expect(installed().queryByText('Epoch')).toBeNull();
    unmount();

    render(
      <AdvisoryEvidence
        evidence={evidence({ installed: { ...INSTALLED, epoch: 0 } })}
      />,
    );
    expect(installed().getByText('Epoch')).toBeTruthy();
    expect(installed().getByText('0')).toBeTruthy();
  });

  it('names the source package for source targets and the release stream match', () => {
    render(
      <AdvisoryEvidence
        evidence={evidence({
          vendor: {
            ...VENDOR,
            package_kind: 'source',
            package_name: 'openssl-src',
            release_exact: false,
          },
          installed: {
            ...INSTALLED,
            source_name: 'openssl-src',
            source_version: '3.0.9',
          },
        })}
      />,
    );
    expect(vendor().getByText('openssl-src')).toBeTruthy();
    expect(vendor().getByText('Source package')).toBeTruthy();
    expect(vendor().getByText('Matched the latest stream for this distro')).toBeTruthy();
    expect(installed().getByText('openssl-src 3.0.9')).toBeTruthy();
  });

  it('explains missing evidence on old rows', () => {
    render(<AdvisoryEvidence evidence={null} />);
    expect(screen.getByText(/No evidence was recorded for this row/)).toBeTruthy();
  });
});
