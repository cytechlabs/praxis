// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { CveLookup, CveLookupHost } from '@/services/patchFindingService';
import { finding } from './fixtures';

const route = vi.hoisted(() => ({
  cveId: 'CVE-2023-4911',
  view: undefined as string | undefined,
}));
const lookup = vi.hoisted(() => vi.fn());

vi.mock('next/router', () => ({
  useRouter: () => ({
    query: { cveId: route.cveId, view: route.view },
    isReady: true,
    push: vi.fn(),
  }),
}));
vi.mock('next/head', () => ({ default: () => null }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock('@/components/MainLayout', () => ({
  default: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));
vi.mock('@/context/AuthContext', () => ({ useAuth: () => ({ canWrite: false }) }));
vi.mock('@/components/patch-remediation/RemediationPanel', () => ({
  default: ({ cveId }: { cveId: string }) => <div data-testid="remediation-panel">{cveId}</div>,
}));
vi.mock('@/services/patchFindingService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchFindingService')>(
    '@/services/patchFindingService',
  );
  return { ...actual, lookupCve: lookup };
});

import CveLookupPage, { viewFromQuery } from '@/pages/patch-priorities/cve/[cveId]';

const zero = {
  confirmed_affected: 0,
  potentially_vulnerable: 0,
  fixed: 0,
  not_applicable: 0,
  unknown: 0,
};

function result(over: Partial<CveLookup> = {}): CveLookup {
  return {
    cve_id: 'CVE-2023-4911',
    status: 'affected_hosts',
    catalog: { present: true, sources: ['advisory'] },
    links: { cve: 'https://www.cve.org/CVERecord?id=CVE-2023-4911' },
    title: 'glibc',
    known_exploited: { status: 'listed', entry: null },
    counts: {
      hosts: { ...zero, confirmed_affected: 120 },
      findings: { ...zero, confirmed_affected: 120 },
      unassessed_hosts: 2,
      assessed_hosts_without_finding: 5,
      not_current_hosts_without_finding: 0,
      hosts_by_outcome: {},
    },
    coverage: {
      hosts_in_scope: 127,
      hosts_assessed: 125,
      hosts_unassessed: 2,
      hosts_with_stale_or_missing_inventory: 0,
      hosts_not_current: 0,
      stale_feeds: [],
      complete: false,
      oldest_assessment_at: null,
      kev_catalog: {},
      feeds: {},
    },
    by_distribution: [],
    filter: { verdict: null, outcome: null, host_group: null },
    item_kind: 'finding',
    total: 120,
    offset: 0,
    limit: 50,
    items: [finding()],
    generated_at: '2026-12-01T00:00:00',
    ...over,
  };
}

function hostItem(name: string): CveLookupHost {
  return {
    kind: 'host',
    system_id: 31,
    hostname: name,
    environment: 'production',
    distro_id: 'debian',
    release: '12',
    assessed: false,
    inventory_state: 'missing',
    inventory_observed_at: null,
    assessed_at: null,
    outcome: 'unassessed',
    not_current_reasons: [],
    note: 'not assessed, so this CVE is unknown for this host',
  };
}

beforeEach(() => {
  lookup.mockReset();
  route.cveId = 'CVE-2023-4911';
  route.view = undefined;
});
afterEach(cleanup);

describe('CVE lookup page', () => {
  it('offers remediation for a CVE the catalog knows, and not for one it does not', async () => {
    lookup.mockResolvedValue(result());
    render(<CveLookupPage />);
    expect((await screen.findByTestId('remediation-panel')).textContent).toBe('CVE-2023-4911');
    cleanup();
    lookup.mockResolvedValue(result({ status: 'not_in_catalog', items: [], total: 0 }));
    render(<CveLookupPage />);
    await screen.findByTestId('cve-range').catch(() => null);
    expect(screen.queryByTestId('remediation-panel')).toBeNull();
  });

  it('pages through the findings with previous and next controls', async () => {
    lookup.mockResolvedValue(result());
    render(<CveLookupPage />);
    await screen.findByTestId('cve-status');
    expect(screen.getByTestId('cve-range').textContent).toContain('1 to 1 of 120');
    expect((screen.getByRole('button', { name: 'Previous page' }) as HTMLButtonElement).disabled).toBe(true);
    lookup.mockResolvedValue(result({ offset: 50, items: [finding()] }));
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
    await waitFor(() =>
      expect(lookup).toHaveBeenLastCalledWith('CVE-2023-4911', {
        verdict: undefined,
        outcome: undefined,
        host_group: undefined,
        offset: 50,
        limit: 50,
      }),
    );
    await waitFor(() =>
      expect(
        (screen.getByRole('button', { name: 'Previous page' }) as HTMLButtonElement).disabled,
      ).toBe(false),
    );
  });

  it('drills into the hosts that are not assessed', async () => {
    lookup.mockResolvedValue(result());
    render(<CveLookupPage />);
    await screen.findByTestId('cve-status');
    lookup.mockResolvedValue(
      result({
        item_kind: 'host',
        total: 1,
        items: [hostItem('db-9')],
        filter: { verdict: null, outcome: null, host_group: 'unassessed' },
      }),
    );
    fireEvent.click(screen.getByTestId('cve-count-unassessed'));
    const table = await screen.findByTestId('cve-host-items');
    expect(table.textContent).toContain('db-9');
    expect(table.textContent).toContain('this CVE is unknown for this host');
    expect(lookup).toHaveBeenLastCalledWith(
      'CVE-2023-4911',
      expect.objectContaining({ host_group: 'unassessed', offset: 0 }),
    );
  });

  it('offers every verdict, including not applicable and fixed, as a drill-down', async () => {
    lookup.mockResolvedValue(result());
    render(<CveLookupPage />);
    await screen.findByTestId('cve-status');
    for (const verdict of ['not_applicable', 'fixed', 'unknown']) {
      expect(screen.getByTestId(`cve-count-${verdict}`)).toBeTruthy();
    }
    lookup.mockResolvedValue(result({ total: 0, items: [] }));
    fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'outcome:update_available' } });
    await waitFor(() =>
      expect(lookup).toHaveBeenLastCalledWith(
        'CVE-2023-4911',
        expect.objectContaining({ outcome: 'update_available' }),
      ),
    );
  });

  it('drills into assessed hosts whose assessment is not current', async () => {
    lookup.mockResolvedValue(
      result({
        status: 'incomplete_assessment',
        counts: { ...result().counts, not_current_hosts_without_finding: 1 },
        coverage: { ...result().coverage, hosts_not_current: 1, complete: false },
      }),
    );
    render(<CveLookupPage />);
    await screen.findByTestId('cve-status');
    expect(screen.getByTestId('cve-coverage').textContent).toContain('1 not current');
    lookup.mockResolvedValue(
      result({
        item_kind: 'host',
        total: 1,
        items: [
          {
            ...hostItem('db-queued'),
            assessed: true,
            outcome: 'assessment_not_current',
            not_current_reasons: ['a recompute for this host is queued'],
            note: 'assessed, but the assessment is not current (a recompute for this host is queued), so this CVE is not cleared for this host',
          },
        ],
        filter: { verdict: null, outcome: null, host_group: 'not_current' },
      }),
    );
    fireEvent.click(screen.getByTestId('cve-count-not-current'));
    const table = await screen.findByTestId('cve-host-items');
    expect(table.textContent).toContain('db-queued');
    expect(table.textContent).toContain('a recompute for this host is queued');
    expect(lookup).toHaveBeenLastCalledWith(
      'CVE-2023-4911',
      expect.objectContaining({ host_group: 'not_current', offset: 0 }),
    );
  });

  it('says an incomplete assessment is not clear', async () => {
    lookup.mockResolvedValue(result({ status: 'incomplete_assessment', total: 0, items: [] }));
    render(<CveLookupPage />);
    const status = await screen.findByTestId('cve-status');
    expect(status.textContent).toContain('Incomplete');
    expect(status.textContent).toContain('unknown, not clear');
  });

  it('drops the previous result when the request fails, and when the route changes', async () => {
    lookup.mockResolvedValue(result());
    const { rerender } = render(<CveLookupPage />);
    await screen.findByTestId('cve-status');
    expect(screen.getAllByText(/libc6/).length).toBeGreaterThan(0);
    // The next request for another CVE fails: nothing of the first one stays.
    route.cveId = 'CVE-2024-0001';
    lookup.mockRejectedValue(new Error('backend unavailable'));
    await act(async () => {
      rerender(<CveLookupPage />);
    });
    expect((await screen.findByRole('alert')).textContent).toContain('backend unavailable');
    expect(screen.queryByTestId('cve-status')).toBeNull();
    expect(screen.queryByTestId('findings-table')).toBeNull();
  });

  it('never shows an older slow response over the newer one', async () => {
    let releaseFirst: (value: CveLookup) => void = () => undefined;
    lookup.mockImplementationOnce(
      () => new Promise<CveLookup>((resolve) => (releaseFirst = resolve)),
    );
    const { rerender } = render(<CveLookupPage />);
    route.cveId = 'CVE-2024-0001';
    lookup.mockResolvedValue(result({ cve_id: 'CVE-2024-0001', title: 'second' }));
    await act(async () => {
      rerender(<CveLookupPage />);
    });
    await waitFor(() => expect(screen.getAllByText('second').length).toBeGreaterThan(0));
    await act(async () => {
      releaseFirst(result({ title: 'first' }));
    });
    expect(screen.queryByText('first')).toBeNull();
    expect(screen.getAllByText('second').length).toBeGreaterThan(0);
  });
});

describe('CVE lookup page filtered links', () => {
  it('opens on the hosts a status-change link names', async () => {
    route.view = 'verdict:confirmed_affected';
    lookup.mockResolvedValue(result());
    render(<CveLookupPage />);
    await waitFor(() =>
      expect(lookup).toHaveBeenCalledWith('CVE-2023-4911', {
        verdict: 'confirmed_affected',
        outcome: undefined,
        remediation: undefined,
        fix: undefined,
        host_group: undefined,
        offset: 0,
        limit: 50,
      }),
    );
    // The first request is already the filtered one; no unfiltered load precedes it.
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  it('opens exactly the hosts in a remediation state when a pending link names it', async () => {
    route.view = 'remediation:verification_pending';
    lookup.mockResolvedValue(result());
    render(<CveLookupPage />);
    await waitFor(() =>
      expect(lookup).toHaveBeenCalledWith('CVE-2023-4911', {
        verdict: undefined,
        outcome: undefined,
        remediation: 'verification_pending',
        fix: undefined,
        host_group: undefined,
        offset: 0,
        limit: 50,
      }),
    );
    expect(lookup).toHaveBeenCalledTimes(1);
    const show = screen.getByLabelText('Show') as HTMLSelectElement;
    expect(show.value).toBe('remediation:verification_pending');
  });

  it('opens exactly the hosts a vendor fix exists for when the link names it', async () => {
    route.view = 'fix:published';
    lookup.mockResolvedValue(result());
    render(<CveLookupPage />);
    await waitFor(() =>
      expect(lookup).toHaveBeenCalledWith('CVE-2023-4911', {
        verdict: undefined,
        outcome: undefined,
        remediation: undefined,
        fix: 'published',
        host_group: undefined,
        offset: 0,
        limit: 50,
      }),
    );
    expect(lookup).toHaveBeenCalledTimes(1);
    expect((screen.getByLabelText('Show') as HTMLSelectElement).value).toBe('fix:published');
  });

  it('reads each view a status change links to, and ignores one it does not offer', () => {
    expect(viewFromQuery('fix:published')).toEqual({ kind: 'fix', value: 'published' });
    expect(viewFromQuery('fix:other')).toEqual({ kind: 'all' });
    expect(viewFromQuery('verdict:fixed')).toEqual({ kind: 'verdict', value: 'fixed' });
    expect(viewFromQuery('outcome:update_available')).toEqual({
      kind: 'outcome',
      value: 'update_available',
    });
    expect(viewFromQuery('group:with_finding')).toEqual({
      kind: 'group',
      value: 'with_finding',
    });
    expect(viewFromQuery('remediation:still_affected')).toEqual({
      kind: 'remediation',
      value: 'still_affected',
    });
    expect(viewFromQuery('remediation:verified_fixed')).toEqual({
      kind: 'remediation',
      value: 'verified_fixed',
    });
    for (const bad of ['remediation:bogus', 'remediation:', '', 'verdict:bogus', 'outcome:nope', 'group:x', 'other:fixed', 'fixed']) {
      expect(viewFromQuery(bad)).toEqual({ kind: 'all' });
    }
  });
});
