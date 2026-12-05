// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import type {
  HostAdvisoryEvidence,
  HostAdvisoryRow,
} from '@/services/patchAdvisoryService';

vi.mock('sonner', () => ({
  toast: { success: vi.fn(), warning: vi.fn(), error: vi.fn() },
}));

const service = vi.hoisted(() => ({
  listHostAdvisories: vi.fn(),
  getHostAdvisoryCounts: vi.fn(),
  recomputeHostAdvisories: vi.fn(),
  listHostCveMatches: vi.fn().mockResolvedValue([]),
}));

vi.mock('@/context/AuthContext', () => ({
  useAuth: () => ({ canWrite: true, isAdmin: true }),
}));

vi.mock('@/services/patchFindingService', async () => {
  const actual = await vi.importActual<
    typeof import('@/services/patchFindingService')
  >('@/services/patchFindingService');
  return {
    ...actual,
    getHostFindings: vi.fn().mockResolvedValue({
      host: null,
      items: [],
      counts: {
        findings: {},
        hosts: {},
        host_findings: {},
      },
    }),
  };
});

vi.mock('@/services/patchAdvisoryService', async () => {
  const actual = await vi.importActual<
    typeof import('@/services/patchAdvisoryService')
  >('@/services/patchAdvisoryService');
  return { ...actual, ...service };
});

import HostAdvisoryCard from './HostAdvisoryCard';

function vendor(over: Record<string, unknown>) {
  return {
    source_kind: 'debian_security',
    source_advisory_id: 'CVE-2024-0727',
    source_revision: 'rev-old',
    observed_at: '2026-11-01T00:00:00Z',
    origin: 'feed',
    distro_id: 'debian',
    release: 'bookworm',
    release_exact: true,
    state: 'fixed',
    package_kind: 'source',
    package_name: 'openssl',
    arch: null,
    fixed_version: '2',
    backport: null,
    publisher: 'debian-security-tracker',
    urgency: 'high',
    ...over,
  };
}

function evidence(over: Partial<HostAdvisoryEvidence>): HostAdvisoryEvidence {
  return {
    host: { distro_id: 'debian', release: '12', facts_collected_at: null },
    vendor: vendor({}) as HostAdvisoryEvidence['vendor'],
    repository: {
      state: 'candidate',
      reason: null,
      observed_at: '2026-11-01T01:00:00Z',
      candidate_version: '2',
      update_type: 'security',
    },
    installed: {
      name: 'libssl3',
      version: '1',
      epoch: null,
      architecture: 'amd64',
      source_name: 'openssl',
      source_version: '1',
      compared_revision: '1',
      distro_id: 'debian',
      release: '12',
      observed_at: '2026-11-01T02:00:00Z',
    },
    eligibility: 'eligible',
    ...over,
  } as HostAdvisoryEvidence;
}

function row(required: string, rev: string, ev: HostAdvisoryEvidence): HostAdvisoryRow {
  return {
    id: 1,
    system_id: 7,
    advisory_id: 11,
    fixed_package_id: 5,
    package_name: 'libssl3',
    package_arch: 'amd64',
    installed_version: '1',
    required_version: required,
    state: 'applicable',
    reason: null,
    evaluated_at: '2026-11-01T03:00:00Z',
    advisory_revision: rev,
    evidence: ev,
    advisory: {
      id: 11,
      source_kind: 'debian_security',
      source_advisory_id: 'CVE-2024-0727',
      severity: 'high',
      advisory_class: 'security',
    },
  } as unknown as HostAdvisoryRow;
}

function advisoryRow(): HTMLTableRowElement {
  const found = screen.getByRole('link', { name: 'CVE-2024-0727' }).closest('tr');
  if (!found) throw new Error('the advisory link is not inside a table row');
  return found;
}

const counts = {
  system_id: 7,
  counts: { applicable: 1, fixed: 0, not_applicable: 0, unknown: 0 },
  host_facts_missing: false,
};

beforeEach(() => {
  service.getHostAdvisoryCounts.mockResolvedValue(counts);
  service.recomputeHostAdvisories.mockResolvedValue({
    rows_added: 0,
    rows_updated: 1,
    rows_removed: 0,
    host_facts_missing: false,
  });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('HostAdvisoryCard with a publisher correction', () => {
  it('shows the finding as pending while reassessment is paused, then the corrected fix', async () => {
    const pendingEvidence = evidence({
      eligibility: 'pending_reassessment',
      vendor: vendor({ superseded: true }) as HostAdvisoryEvidence['vendor'],
      pending: {
        reason:
          'the publisher corrected this advisory and the host has not been reassessed against it yet',
        current: { source_revision: 'rev-new', observed_at: '2026-11-02T00:00:00Z' },
      },
    });
    service.listHostAdvisories.mockResolvedValue([row('2', 'rev-old', pendingEvidence)]);
    render(<HostAdvisoryCard systemId={7} />);

    await waitFor(() => expect(advisoryRow()).toBeTruthy());
    const tr = advisoryRow();
    expect(within(tr).getByText('Pending reassessment')).toBeTruthy();
    // the stale fix is shown as superseded, never as the requirement
    expect(within(tr).getByText('superseded')).toBeTruthy();
    expect(within(tr).getByText('2').className).toMatch(/line-through/);
    expect(within(tr).queryByText('Fix available to install')).toBeNull();
    // the evidence names the statement the finding was built from, and the one now published
    fireEvent.click(screen.getByText(/Evidence for CVE-2024-0727/));
    const banner = within(screen.getByTestId('evidence-pending'));
    expect(banner.getByText(/revision rev-new/)).toBeTruthy();
    const vendorSection = within(screen.getByTestId('evidence-vendor'));
    expect(vendorSection.getByText('Superseded')).toBeTruthy();
    expect(vendorSection.getByText(/revision rev-old/)).toBeTruthy();
    expect(vendorSection.queryByText(/revision rev-new/)).toBeNull();

    // the host is reassessed: fix 3, repository still at 2
    const behind = evidence({
      eligibility: 'repository_behind',
      vendor: vendor({
        fixed_version: '3',
        source_revision: 'rev-new',
        observed_at: '2026-11-02T00:00:00Z',
      }) as HostAdvisoryEvidence['vendor'],
    });
    service.listHostAdvisories.mockResolvedValue([row('3', 'rev-new', behind)]);
    fireEvent.click(screen.getByLabelText('Recompute host advisory applicability'));
    await waitFor(() => expect(screen.queryByText('Pending reassessment')).toBeNull());
    const after = advisoryRow();
    expect(within(after).getByText('3')).toBeTruthy();
    expect(within(after).getByText('Repository behind vendor fix')).toBeTruthy();
    expect(within(after).queryByText('superseded')).toBeNull();
    fireEvent.click(screen.getByText(/Evidence for CVE-2024-0727/));
    const vendorAfter = within(screen.getByTestId('evidence-vendor'));
    expect(vendorAfter.getByText(/revision rev-new/)).toBeTruthy();
    expect(vendorAfter.queryByText('Superseded')).toBeNull();
    expect(screen.queryByTestId('evidence-pending')).toBeNull();
  });
});
