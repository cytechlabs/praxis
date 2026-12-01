// @vitest-environment jsdom
//
// PRA-350: verify a real surface consumes the shared event-presentation helper —
// a host-unreachable notification renders with the danger color, a package scan
// completion does NOT, and notifications are no longer labeled "Alert".
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, cleanup } from '@testing-library/react';

const apiFetch = vi.fn();

vi.mock('@/utils/api', () => ({
  apiFetch: (...args: unknown[]) => apiFetch(...args),
}));

vi.mock('@/context/AuthContext', () => ({
  useAuth: () => ({ user: { id: 1, username: 'admin' } }),
}));

// framer-motion animates via effects that are noisy in jsdom; render children
// straight through so the panel content is present synchronously.
vi.mock('framer-motion', () => ({
  AnimatePresence: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  motion: new Proxy(
    {},
    {
      get:
        () =>
        ({ children, ...props }: { children?: React.ReactNode } & Record<string, unknown>) =>
          <div {...(props as Record<string, unknown>)}>{children}</div>,
    },
  ),
}));

import ActivitySidebar from './ActivitySidebar';

const ITEMS = [
  {
    id: 'notification-1',
    source: 'notification',
    event_type: 'system_unreachable',
    description: 'Host unreachable: praxis-tserver01',
    user_id: null,
    username: null,
    system_id: 5,
    system_hostname: 'praxis-tserver01',
    timestamp: '2026-08-04T21:24:56Z',
    details: { severity: 'error' },
  },
  {
    id: 'notification-2',
    source: 'notification',
    event_type: 'package_scan_complete',
    description: 'Package scan complete: praxis-tserver01',
    user_id: null,
    username: null,
    system_id: 5,
    system_hostname: 'praxis-tserver01',
    timestamp: '2026-08-04T21:20:00Z',
    details: { severity: 'info' },
  },
  {
    id: 'notification-3',
    source: 'notification',
    event_type: 'system_recovered',
    description: 'Host recovered: praxis-tserver01',
    user_id: null,
    username: null,
    system_id: 5,
    system_hostname: 'praxis-tserver01',
    timestamp: '2026-08-04T21:25:00Z',
    details: { severity: 'info' },
  },
];

function iconClassFor(description: string): string {
  const link = screen.getByText(description).closest('a');
  const svg = link?.querySelector('svg');
  return svg?.getAttribute('class') ?? '';
}

const ASSESSMENT = {
  hosts_total: 4,
  hosts_assessed: 3,
  hosts_affected: 2,
  hosts_unknown: 1,
  findings: { applicable: 7, fixed: 12, not_applicable: 0, unknown: 1 },
  awaiting_vendor_fix: 2,
  coverage_ratio: 0.75,
  last_assessment_at: '2026-11-30T21:30:00',
  feeds: [
    {
      source_kind: 'debian_security',
      label: 'Debian Security Tracker',
      enabled: true,
      freshness_state: 'stale',
      last_success_at: '2026-11-20T00:00:00',
      next_expected_at: null,
      offline: false,
    },
  ],
};

function routeApi(assessment: () => Promise<unknown>) {
  apiFetch.mockImplementation(async (url: string) => {
    if (String(url).includes('/patch/advisories/assessment')) return assessment();
    return { ok: true, json: async () => ({ items: ITEMS }) };
  });
}

beforeEach(() => {
  apiFetch.mockReset();
  routeApi(async () => ({ ok: true, json: async () => ASSESSMENT }));
  window.localStorage.setItem('praxis-activity-sidebar-open', '1');
});
afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

describe('ActivitySidebar event semantics (PRA-350)', () => {
  it('renders host-unreachable in danger, scan-complete and recovered not in danger', async () => {
    render(<ActivitySidebar />);

    await waitFor(() =>
      expect(screen.getByText('Host unreachable: praxis-tserver01')).toBeTruthy(),
    );

    expect(iconClassFor('Host unreachable: praxis-tserver01')).toContain('text-danger');

    const complete = iconClassFor('Package scan complete: praxis-tserver01');
    expect(complete).not.toContain('text-danger');
    expect(complete).toContain('text-success');

    const recovered = iconClassFor('Host recovered: praxis-tserver01');
    expect(recovered).not.toContain('text-danger');
    expect(recovered).toContain('text-success');
  });

  it('no longer labels notifications "Alert"', async () => {
    render(<ActivitySidebar />);
    await waitFor(() =>
      expect(screen.getByText('Package scan complete: praxis-tserver01')).toBeTruthy(),
    );
    expect(screen.queryByText('Alert')).toBeNull();
    // the neutral category label is used instead
    expect(screen.getAllByText('Notification').length).toBeGreaterThan(0);
  });
});


describe('ActivitySidebar advisory assessment', () => {
  it('shows the scoped coverage and last completed assessment from the server', async () => {
    render(<ActivitySidebar />);
    // The mocked motion proxy remounts its subtree on every render, so the
    // panel is looked up again each time instead of holding a stale node.
    const panel = () => screen.getByTestId('activity-advisory-assessment');
    await waitFor(() =>
      expect(panel().querySelector('[data-testid="advisory-assessment-summary"]')).toBeTruthy(),
    );
    // The request goes to the scoped assessment endpoint; the sidebar does no
    // client-side filtering of its own.
    const urls = apiFetch.mock.calls.map((c) => String(c[0]));
    expect(urls.some((u) => u.endsWith('/patch/advisories/assessment'))).toBe(true);
    expect(panel().textContent).toContain('3 / 4');
    expect(panel().textContent).toContain('Coverage 75%');
    expect(panel().textContent).toContain('Awaiting vendor fix');
    expect(panel().textContent).toContain('Last assessment');
    const feed = screen.getByTestId('assessment-feed-debian_security');
    expect(feed.textContent).toContain('Stale');
  });

  it('says so when nothing has been assessed in the caller scope', async () => {
    routeApi(async () => ({
      ok: true,
      json: async () => ({
        ...ASSESSMENT,
        hosts_total: 0,
        hosts_assessed: 0,
        hosts_affected: 0,
        hosts_unknown: 0,
        awaiting_vendor_fix: 0,
        coverage_ratio: null,
        last_assessment_at: null,
        feeds: [],
      }),
    }));
    render(<ActivitySidebar />);
    expect(await screen.findByText('No assessment yet')).toBeTruthy();
    expect(screen.getByText('Coverage n/a')).toBeTruthy();
  });

  it('keeps the activity list working when the assessment cannot be loaded', async () => {
    routeApi(async () => ({
      ok: false,
      status: 500,
      statusText: 'err',
      json: async () => ({ detail: 'assessment unavailable' }),
      text: async () => '',
    }));
    render(<ActivitySidebar />);
    await waitFor(() =>
      expect(screen.getByText('Host unreachable: praxis-tserver01')).toBeTruthy(),
    );
    expect(await screen.findByRole('alert')).toBeTruthy();
  });
});
