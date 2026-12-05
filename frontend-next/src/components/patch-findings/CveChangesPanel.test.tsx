// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import type { CveChanges } from '@/services/patchFindingService';

const getChanges = vi.hoisted(() => vi.fn());

vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));
vi.mock('@/services/patchFindingService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchFindingService')>(
    '@/services/patchFindingService',
  );
  return { ...actual, getCveChanges: getChanges };
});

import CveChangesPanel from './CveChangesPanel';

function changes(over: Partial<CveChanges> = {}): CveChanges {
  return {
    window_days: 30,
    total: 1,
    generated_at: '2026-12-02T10:00:00Z',
    items: [
      {
        cve_id: 'CVE-2023-4911',
        latest_change_at: '2026-12-02T09:00:00Z',
        first_change_at: '2026-12-01T09:00:00Z',
        href: '/patch-priorities/cve/CVE-2023-4911',
        transitions: [
          {
            kind: 'exposure_confirmed',
            label: 'Exposure confirmed',
            hosts: 3,
            current_hosts: 3,
            first_at: '2026-12-01T09:00:00Z',
            latest_at: '2026-12-01T09:30:00Z',
            episodes: 1,
            href: '/patch-priorities/cve/CVE-2023-4911?view=verdict:confirmed_affected',
          },
          {
            kind: 'verification_pending',
            label: 'Verification pending',
            hosts: 2,
            current_hosts: 0,
            first_at: '2026-12-01T12:00:00Z',
            latest_at: '2026-12-01T12:00:00Z',
            episodes: 1,
            href: '/patch-priorities/cve/CVE-2023-4911?view=remediation:verification_pending',
          },
          {
            kind: 'verified_fixed',
            label: 'Verified fixed',
            hosts: 1,
            current_hosts: 1,
            first_at: '2026-12-02T09:00:00Z',
            latest_at: '2026-12-02T09:00:00Z',
            episodes: 1,
            href: '/patch-priorities/cve/CVE-2023-4911?view=remediation:verified_fixed',
          },
          {
            kind: 'still_affected',
            label: 'Still affected after update',
            hosts: 1,
            current_hosts: 1,
            first_at: '2026-12-02T09:10:00Z',
            latest_at: '2026-12-02T09:10:00Z',
            episodes: 1,
            href: '/patch-priorities/cve/CVE-2023-4911?view=remediation:still_affected',
          },
        ],
        current: {
          hosts: 3,
          affected_hosts: 2,
          hosts_with_update_offer: 0,
          by_verdict: { confirmed_affected: 2, fixed: 1 },
          by_remediation: { verified_fixed: 1, still_affected: 1 },
          by_next_action: {},
        },
      },
    ],
    ...over,
  };
}

beforeEach(() => {
  getChanges.mockReset();
});
afterEach(cleanup);

describe('CveChangesPanel', () => {
  it('groups by CVE with host counts, original times and the state now', () => {
    render(<CveChangesPanel changes={changes()} />);
    const group = screen.getByTestId('cve-change-CVE-2023-4911');
    expect(within(group).getByText('CVE-2023-4911').closest('a')?.getAttribute('href')).toBe(
      '/patch-priorities/cve/CVE-2023-4911',
    );
    expect(within(group).getByText('Exposure confirmed')).toBeTruthy();
    expect(within(group).getByText('3 hosts')).toBeTruthy();
    // Mixed host outcomes keep their own meaning and count.
    expect(within(group).getByText('Verified fixed')).toBeTruthy();
    expect(within(group).getByText('Still affected after update')).toBeTruthy();
    expect(within(group).getAllByText('1 host').length).toBe(2);
    // The original transition keeps its time; the latest state is separate.
    expect(group.textContent).toContain('since');
    expect(group.textContent).toContain('Now: 2 confirmed affected, 1 fixed of 3 hosts');
    expect(group.textContent).toContain('remediation: 1 verified fixed, 1 still affected');
  });

  it('shows how many hosts ever had a change beside how many still do', () => {
    render(<CveChangesPanel changes={changes()} />);
    const group = screen.getByTestId('cve-change-CVE-2023-4911');
    // Two hosts were awaiting verification; none are now.
    expect(within(group).getByText('2 hosts (0 now)')).toBeTruthy();
    // Where the two counts agree, nothing is added.
    expect(within(group).getByText('3 hosts')).toBeTruthy();
  });

  it('keeps the original time of a change that happened again', () => {
    const data = changes();
    data.items[0].transitions[0] = {
      ...data.items[0].transitions[0],
      episodes: 2,
      occurrences: 3,
      repeated_hosts: 1,
      latest_at: '2026-12-02T08:00:00Z',
    };
    render(<CveChangesPanel changes={data} />);
    const group = screen.getByTestId('cve-change-CVE-2023-4911');
    expect(group.textContent).toContain('repeated 2 times, latest');
    // The other hosts that saw it once are not described as repeating.
    expect(within(group).getByTitle('Repeated on 1 host')).toBeTruthy();
    // The change the first time it happened is still the one reported.
    expect(group.textContent).toContain('since');
  });

  it('lists when each occurrence happened, including separate runs in one episode', () => {
    const data = changes();
    data.items[0].transitions[0] = {
      ...data.items[0].transitions[0],
      episodes: 2,
      occurrences: 3,
      repeated_hosts: 1,
      occurrence_times: [
        '2026-12-01T08:00:00Z',
        '2026-12-01T09:00:00Z',
        '2026-12-02T08:00:00Z',
      ],
    };
    render(<CveChangesPanel changes={data} />);
    const kind = data.items[0].transitions[0].kind;
    const list = screen.getByTestId(`occurrences-${kind}`);
    expect(list.textContent).toContain('Occurred');
    // One entry per occurrence, oldest first.
    expect((list.textContent ?? '').split(',').length).toBe(3);
  });

  it('lists no occurrences for a change that happened once', () => {
    render(<CveChangesPanel changes={changes()} />);
    expect(screen.queryByTestId(/^occurrences-/)).toBeNull();
  });

  it('links each change to the host findings it is about', () => {
    render(<CveChangesPanel changes={changes()} />);
    const hrefs = within(screen.getByTestId('cve-change-CVE-2023-4911'))
      .getAllByText(/^\d+ hosts?( \(\d+ now\))?$/)
      .map((el) => el.closest('a')?.getAttribute('href'));
    // Pending and still-affected open exactly the hosts in that remediation state.
    expect(hrefs).toEqual([
      '/patch-priorities/cve/CVE-2023-4911?view=verdict:confirmed_affected',
      '/patch-priorities/cve/CVE-2023-4911?view=remediation:verification_pending',
      '/patch-priorities/cve/CVE-2023-4911?view=remediation:verified_fixed',
      '/patch-priorities/cve/CVE-2023-4911?view=remediation:still_affected',
    ]);
  });

  it('says when nothing changed for the hosts the viewer can see', () => {
    render(<CveChangesPanel changes={changes({ items: [], total: 0 })} />);
    expect(screen.getByTestId('cve-changes-empty').textContent).toContain(
      'No CVE status changes in the last 30 days',
    );
  });

  it('points to the rest when more CVEs changed than are listed', () => {
    render(<CveChangesPanel changes={changes({ total: 12 })} />);
    expect(screen.getByText('11 more CVEs with changes')).toBeTruthy();
  });

  it('loads the latest changes itself and asks for a bounded list', async () => {
    getChanges.mockResolvedValue(changes());
    render(<CveChangesPanel limit={5} />);
    expect(screen.getByRole('status').textContent).toContain('Loading CVE changes');
    expect(await screen.findByTestId('cve-change-CVE-2023-4911')).toBeTruthy();
    expect(getChanges).toHaveBeenCalledWith({ limit: 5 });
  });

  it('reports a failed load and never presents it as no changes', async () => {
    getChanges.mockRejectedValue(new Error('backend unavailable'));
    render(<CveChangesPanel />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('backend unavailable');
    await waitFor(() => expect(screen.queryByTestId('cve-changes-empty')).toBeNull());
  });
});
