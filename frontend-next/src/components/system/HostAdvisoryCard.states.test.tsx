// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { toast } from 'sonner';
import HostAdvisoryCard from './HostAdvisoryCard';
import type { HostAdvisoryRow } from '@/services/patchAdvisoryService';

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }));
vi.mock('@/components/patch-advisories/HostCveMatches', () => ({ default: () => <div data-testid="matches" /> }));
vi.mock('@/components/patch-findings/HostPatchFindings', () => ({ default: () => <div data-testid="findings" /> }));
const service = vi.hoisted(() => ({
  getHostAdvisoryCounts: vi.fn(),
  listHostAdvisories: vi.fn(),
  recomputeHostAdvisories: vi.fn(),
}));
vi.mock('@/services/patchAdvisoryService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchAdvisoryService')>(
    '@/services/patchAdvisoryService',
  );
  return { ...actual, ...service };
});

const bare = {
  id: 1,
  system_id: 7,
  advisory_id: 11,
  fixed_package_id: 5,
  package_name: 'libssl3',
  package_arch: null,
  installed_version: null,
  required_version: null,
  state: 'unknown',
  reason: null,
  evaluated_at: '2026-11-01T03:00:00Z',
  advisory_revision: 'r1',
  evidence: null,
  advisory: { id: 11, source_kind: 'debian_security', source_advisory_id: 'DSA-1', severity: 'high', advisory_class: 'security' },
  prioritization: null,
} as unknown as HostAdvisoryRow;

const counts = (host_facts_missing = false) => ({
  system_id: 7,
  counts: { applicable: 1, fixed: 0, not_applicable: 0, unknown: 2 },
  host_facts_missing,
});
const recompute = () => fireEvent.click(screen.getByLabelText('Recompute host advisory applicability'));

beforeEach(() => {
  Object.values(service).forEach((fn) => fn.mockReset());
  Object.values(toast).forEach((fn) => vi.mocked(fn).mockReset());
  service.getHostAdvisoryCounts.mockResolvedValue(counts());
  service.listHostAdvisories.mockResolvedValue([]);
});
afterEach(cleanup);

describe('host advisory card states', () => {
  it('shows loading, then an empty list with the other host sections', async () => {
    render(<HostAdvisoryCard systemId={7} />);
    expect(screen.getByText('Loading\u2026')).toBeTruthy();
    expect(await screen.findByText('No advisory applicability rows have been computed for this host yet.')).toBeTruthy();
    expect(screen.getByTestId('matches')).toBeTruthy();
    expect(screen.getByTestId('findings')).toBeTruthy();
    expect(screen.queryByRole('table')).toBeNull();
  });

  it('shows a load failure instead of the body', async () => {
    service.listHostAdvisories.mockRejectedValue(new Error('scope refused'));
    render(<HostAdvisoryCard systemId={7} />);
    expect(await screen.findByText('scope refused')).toBeTruthy();
    expect(screen.queryByTestId('matches')).toBeNull();
  });

  it('filters by a state and clears the filter on a second press', async () => {
    render(<HostAdvisoryCard systemId={7} />);
    const tile = (await screen.findByText('Unknown')).closest('button') as HTMLButtonElement;
    expect(tile.textContent).toContain('2');
    fireEvent.click(tile);
    expect(await screen.findByText('No advisories in state "Unknown".')).toBeTruthy();
    expect(service.listHostAdvisories).toHaveBeenLastCalledWith(7, { state: 'unknown' });
    fireEvent.click(screen.getByText('Unknown').closest('button') as HTMLButtonElement);
    await waitFor(() => expect(service.listHostAdvisories).toHaveBeenLastCalledWith(7, { state: undefined }));
  });

  it('shows dashes for a row with nothing known and warns about missing facts', async () => {
    service.getHostAdvisoryCounts.mockResolvedValue(counts(true));
    service.listHostAdvisories.mockResolvedValue([bare]);
    render(<HostAdvisoryCard systemId={7} />);
    expect(await screen.findByText('Host facts unavailable')).toBeTruthy();
    const row = screen.getByRole('link', { name: 'DSA-1' }).closest('tr') as HTMLElement;
    expect(row.textContent).toContain('libssl3--');
    expect(screen.getByText(/Evidence for DSA-1/)).toBeTruthy();
  });

  it.each([
    [{ rows_added: 0, rows_updated: 0, rows_removed: 0, host_facts_missing: false }, 'success', 'Already up to date - no rows changed.'],
    [{ rows_added: 1, rows_updated: 2, rows_removed: 3, host_facts_missing: false }, 'success', 'Recomputed: +1 added, ~2 updated, \u22123 removed.'],
    [{ rows_added: 0, rows_updated: 0, rows_removed: 4, host_facts_missing: true }, 'warning', 'Host facts missing - applicability could not be recomputed (4 stale rows pruned).'],
  ] as const)('reports a recompute answered with %o', async (answer, kind, message) => {
    service.recomputeHostAdvisories.mockResolvedValue(answer);
    render(<HostAdvisoryCard systemId={7} />);
    await screen.findByTestId('matches');
    recompute();
    await waitFor(() => expect(toast[kind]).toHaveBeenCalledWith(message));
    await waitFor(() => expect(service.listHostAdvisories).toHaveBeenCalledTimes(2));
  });
});
