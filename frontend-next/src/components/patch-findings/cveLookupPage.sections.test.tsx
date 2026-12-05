// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import CveLookupPage from '@/pages/patch-priorities/cve/[cveId]';
import { finding } from './fixtures';
import type { CveLookup } from '@/services/patchFindingService';

const route = vi.hoisted(() => ({ cveId: 'CVE-2023-4911', ready: true }));
vi.mock('next/router', () => ({
  useRouter: () => ({ query: { cveId: route.cveId }, isReady: route.ready, push: vi.fn() }),
}));
vi.mock('next/head', () => ({ default: () => null }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));
vi.mock('@/components/MainLayout', () => ({
  default: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));
vi.mock('@/context/AuthContext', () => ({ useAuth: () => ({ canWrite: false }) }));
vi.mock('@/context/TimestampPreferencesContext', () => ({
  FormattedTimestamp: ({ value }: { value: string }) => <time>{value}</time>,
}));
vi.mock('@/components/patch-remediation/RemediationPanel', () => ({ default: () => <div /> }));
const lookup = vi.hoisted(() => vi.fn());
vi.mock('@/services/patchFindingService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchFindingService')>(
    '@/services/patchFindingService',
  );
  return { ...actual, lookupCve: lookup };
});

const verdicts = { confirmed_affected: 1, potentially_vulnerable: 2, fixed: 3, not_applicable: 4, unknown: 5 };
const coverage = {
  hosts_in_scope: 3,
  hosts_assessed: 3,
  hosts_unassessed: 0,
  hosts_with_stale_or_missing_inventory: 0,
  hosts_not_current: 0,
  stale_feeds: [] as string[],
  complete: true,
  oldest_assessment_at: null as string | null,
  kev_catalog: {},
  feeds: {},
};
const result = (over: Partial<CveLookup> = {}) =>
  ({
    cve_id: 'CVE-2023-4911',
    status: 'affected_hosts',
    title: null,
    known_exploited: { status: 'not_listed' },
    links: { cve: 'https://example.test/cve' },
    counts: {
      hosts: verdicts,
      assessed_hosts_without_finding: 6,
      not_current_hosts_without_finding: 7,
      unassessed_hosts: 8,
    },
    coverage,
    by_distribution: [],
    filter: { verdict: null, outcome: null, host_group: null },
    item_kind: 'finding',
    total: 1,
    offset: 0,
    limit: 50,
    items: [finding()],
    generated_at: '2026-12-01T00:00:00',
    ...over,
  }) as unknown as CveLookup;

const text = (id: string) => screen.getByTestId(id).textContent ?? '';

beforeEach(() => {
  route.cveId = 'CVE-2023-4911';
  route.ready = true;
  lookup.mockReset();
});
afterEach(cleanup);

describe('CVE lookup page sections', () => {
  it.each([
    ['not_in_catalog', 'names this CVE'],
    ['assessed_no_affected_hosts', 'none is affected'],
    ['incomplete_assessment', 'They are unknown, not clear.'],
    ['no_hosts_in_scope', 'There are no hosts in your scope'],
    ['affected_hosts', 'At least one host in your scope'],
  ] as const)('explains the %s status', async (status, expected) => {
    lookup.mockResolvedValue(result({ status }));
    render(<CveLookupPage />);
    await screen.findByTestId('cve-status');
    expect(text('cve-status')).toContain(expected);
    expect(text('cve-status')).toContain('Known exploitation: not listed.');
  });

  it('shows complete coverage without caveats or a distribution list', async () => {
    lookup.mockResolvedValue(result());
    render(<CveLookupPage />);
    await screen.findByTestId('cve-coverage');
    expect(text('cve-coverage')).toContain('Coverage complete');
    expect(text('cve-coverage')).not.toContain('Stale feeds');
    expect(text('cve-coverage')).not.toContain('Oldest assessment');
    expect(text('cve-coverage')).not.toContain('unknown, not clear');
    expect(screen.queryByTestId('cve-by-distribution')).toBeNull();
    expect(text('cve-counts')).toContain('6');
  });

  it('shows stale feeds, the oldest assessment and each distribution', async () => {
    lookup.mockResolvedValue(
      result({
        coverage: { ...coverage, complete: false, stale_feeds: ['kev', 'usn'], oldest_assessment_at: '2026-11-01T00:00:00' },
        by_distribution: [{ distribution: 'debian 12', hosts: verdicts }] as CveLookup['by_distribution'],
      }),
    );
    render(<CveLookupPage />);
    await screen.findByTestId('cve-by-distribution');
    expect(text('cve-coverage')).toContain('Stale feeds: kev, usn.');
    expect(text('cve-coverage')).toContain('Oldest assessment: 2026-11-01T00:00:00.');
    expect(text('cve-coverage')).toContain('unknown, not clear');
    expect(text('cve-by-distribution')).toContain('debian 12: 1 confirmed, 2 potential, 3 fixed, 4 not applicable, 5 unknown');
  });

  it('toggles a count drill-down and selects a view from the list', async () => {
    lookup.mockResolvedValue(result({ item_kind: 'host', items: [], total: 0 }));
    render(<CveLookupPage />);
    await screen.findByTestId('cve-counts');
    expect(screen.getByText('No hosts in this group.')).toBeTruthy();
    expect(text('cve-range')).toBe('0 host(s)');
    for (const id of ['cve-count-fixed', 'cve-count-no-finding', 'cve-count-not-current', 'cve-count-unassessed']) {
      fireEvent.click(screen.getByTestId(id));
      await waitFor(() => expect(screen.getByTestId(id).getAttribute('aria-pressed')).toBe('true'));
      fireEvent.click(screen.getByTestId(id));
      await waitFor(() => expect(screen.getByTestId(id).getAttribute('aria-pressed')).toBe('false'));
    }
    fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'fix:published' } });
    await waitFor(() => expect(lookup).toHaveBeenLastCalledWith('CVE-2023-4911', expect.objectContaining({ fix: 'published' })));
  });

  it('refuses an address that is not a CVE identifier', () => {
    route.cveId = 'openssl';
    render(<CveLookupPage />);
    expect(screen.getByRole('alert').textContent).toContain('"openssl" is not a CVE identifier.');
    expect(lookup).not.toHaveBeenCalled();
  });
});
