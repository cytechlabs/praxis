// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import AdvisoryFeedSources, { OFFLINE_BANNER_TEXT } from './AdvisoryFeedSources';
import type { FeedRun, FeedSource } from '@/services/patchAdvisoryService';

const fetchMock = vi.fn();

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function makeSource(over: Partial<FeedSource> = {}): FeedSource {
  return {
    source_kind: 'debian_security',
    label: 'Debian security',
    publisher: 'Debian Security Team',
    format: 'JSON',
    enabled: true,
    interval_hours: 24,
    scope: { releases: ['bookworm'], options: {} },
    offline: false,
    freshness: {
      state: 'fresh',
      stale_after_hours: 72,
      deadline_at: '2026-11-04T00:00:00Z',
      overdue: false,
      stale_since: null,
      recovered_at: null,
      changed_at: null,
    },
    schedule: {
      expected_every_hours: 24,
      next_expected_at: '2026-11-02T00:00:00Z',
      last_attempt_at: '2026-11-01T00:00:00Z',
    },
    last_success_at: '2026-11-01T00:00:00Z',
    last_source_timestamp: '2026-10-31T23:00:00Z',
    last_revision: 'rev-abc123',
    last_status: 'success',
    last_error: null,
    counts: { advisories: 321, withdrawn: 4 },
    coverage: null,
    backlog: 0,
    running_run_id: null,
    last_run_id: 5,
    ...over,
  };
}

const RUN: FeedRun = {
  id: 5,
  source_id: 1,
  source_kind: 'debian_security',
  trigger: 'manual',
  status: 'success',
  started_at: '2026-11-01T00:00:00Z',
  finished_at: '2026-11-01T00:01:00Z',
  source_timestamp: null,
  revision: null,
  imported_count: 12,
  refreshed_count: 3,
  unchanged_count: 100,
  withdrawn_count: 1,
  error_count: 0,
  bytes_fetched: 1000,
  error: null,
  details: null,
};

interface Setup {
  sources?: FeedSource[];
  offline?: boolean;
  runs?: FeedRun[];
  sync?: () => Response;
  put?: (body: unknown) => Response;
}

function setup(opts: Setup = {}) {
  const state = {
    sources: opts.sources ?? [makeSource()],
    offline: opts.offline ?? false,
  };
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET';
    if (method === 'POST' && url.endsWith('/sync')) {
      return opts.sync ? opts.sync() : json(202, {
        accepted: true,
        already_running: false,
        source_kind: 'debian_security',
        run_id: 9,
      });
    }
    if (method === 'PUT') {
      const body = JSON.parse(String(init?.body));
      return opts.put ? opts.put(body) : json(200, { ...state.sources[0], ...body });
    }
    if (url.includes('/feeds/runs')) return json(200, opts.runs ?? [RUN]);
    return json(200, { offline: state.offline, sources: state.sources });
  });
  return state;
}

const card = (kind: string) => within(screen.getByTestId(`feed-${kind}`));
const calls = (method: string) =>
  fetchMock.mock.calls.filter(([, init]) => (init?.method ?? 'GET') === method);

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('AdvisoryFeedSources roles', () => {
  it('lets an administrator change settings and sync', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    expect((c.getByRole('switch') as HTMLInputElement).disabled).toBe(false);
    expect((c.getByLabelText('Refresh interval') as HTMLSelectElement).disabled).toBe(false);
    expect(c.getByRole('button', { name: 'Save changes' })).toBeTruthy();
    expect((c.getByRole('button', { name: /Sync now/ }) as HTMLButtonElement).disabled).toBe(false);
    expect(c.queryByText(/Only administrators can change/)).toBeNull();
  });

  it('lets a maintainer sync but not change settings', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin={false} canSync />);
    const c = await waitFor(() => card('debian_security'));
    expect((c.getByRole('switch') as HTMLInputElement).disabled).toBe(true);
    expect((c.getByLabelText('Refresh interval') as HTMLSelectElement).disabled).toBe(true);
    expect(c.queryByRole('button', { name: 'Save changes' })).toBeNull();
    expect(c.getByText(/Only administrators can change feed settings/)).toBeTruthy();
    expect((c.getByRole('button', { name: /Sync now/ }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('offers neither settings nor sync to a read-only user', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin={false} canSync={false} />);
    const c = await waitFor(() => card('debian_security'));
    expect((c.getByRole('switch') as HTMLInputElement).disabled).toBe(true);
    expect(c.queryByRole('button', { name: /Sync now/ })).toBeNull();
  });
});

describe('AdvisoryFeedSources display', () => {
  it('shows counts, revision, and recent runs', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    expect(c.getByText(/321 \(4 withdrawn\)/)).toBeTruthy();
    expect(c.getByText('rev-abc123')).toBeTruthy();
    expect(c.getByText('Fresh')).toBeTruthy();
    await waitFor(() => expect(screen.getByText('Recent runs')).toBeTruthy());
    expect(await screen.findByText('Manual')).toBeTruthy();
  });

  it('shows the offline banner and blocks sync with a reason', async () => {
    setup({ offline: true });
    render(<AdvisoryFeedSources isAdmin canSync />);
    expect(await screen.findByText(OFFLINE_BANNER_TEXT)).toBeTruthy();
    expect(OFFLINE_BANNER_TEXT).toBe(
      'Advisory feed offline mode is on: scheduled and manual refreshes are skipped. Import advisories manually; that still works offline.',
    );
    const c = card('debian_security');
    expect((c.getByRole('button', { name: /Sync now/ }) as HTMLButtonElement).disabled).toBe(true);
    expect(c.getByText(/Advisory feed offline mode is on, so refreshes are skipped/)).toBeTruthy();
  });

  it('does not show the offline banner when offline mode is off', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    await waitFor(() => card('debian_security'));
    expect(screen.queryByText(OFFLINE_BANNER_TEXT)).toBeNull();
  });

  it('blocks sync on a disabled feed and says why', async () => {
    setup({
      sources: [
        makeSource({
          enabled: false,
          freshness: { ...makeSource().freshness, state: 'disabled' },
        }),
      ],
    });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    expect((c.getByRole('button', { name: /Sync now/ }) as HTMLButtonElement).disabled).toBe(true);
    expect(c.getByText('Enable this feed to refresh it.')).toBeTruthy();
    expect(c.getByText('Disabled')).toBeTruthy();
  });

  it('shows a stale badge with its deadline and stale-since time', async () => {
    setup({
      sources: [
        makeSource({
          freshness: {
            state: 'stale',
            stale_after_hours: 72,
            deadline_at: '2026-11-04T00:00:00Z',
            overdue: true,
            stale_since: '2026-11-04T00:00:00Z',
            recovered_at: null,
            changed_at: null,
          },
        }),
      ],
    });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    expect(c.getByText('Stale')).toBeTruthy();
    expect(c.getByText('Stale deadline')).toBeTruthy();
    expect(c.getByText('overdue')).toBeTruthy();
    expect(c.getByText(/Stale after 72 hours/)).toBeTruthy();
    expect(c.getByText(/Stale since/)).toBeTruthy();
  });

  it('shows the last error and bounds a very long one', async () => {
    const long = `upstream failure ${'x'.repeat(2000)}`;
    setup({ sources: [makeSource({ last_error: long, last_status: 'failed' })] });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    const box = c.getByTestId('feed-debian_security-last-error');
    expect(box.textContent).toContain('upstream failure');
    expect(box.textContent!.length).toBeLessThan(400);
    expect(box.textContent).toContain('...');
    expect(c.getByText('Failed')).toBeTruthy();
  });

  it('summarizes coverage entries', async () => {
    setup({
      sources: [makeSource({ coverage: { releases_seen: ['bookworm', 'trixie'], packages: 1500 } })],
    });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    expect(c.getByText(/bookworm, trixie/)).toBeTruthy();
    expect(c.getByText(/1500/)).toBeTruthy();
  });
});

describe('AdvisoryFeedSources sync', () => {
  it('shows "Refresh requested" and reloads the list', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    const before = fetchMock.mock.calls.length;
    fireEvent.click(c.getByRole('button', { name: /Sync now/ }));
    expect(await c.findByText('Refresh requested')).toBeTruthy();
    expect(calls('POST')[0][0]).toBe(
      '/api/backend/patch/advisories/feeds/debian_security/sync',
    );
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(before + 1));
  });

  it('shows "Already running" when a refresh is in flight', async () => {
    setup({
      sync: () =>
        json(202, {
          accepted: true,
          already_running: true,
          source_kind: 'debian_security',
          run_id: 4,
        }),
    });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    fireEvent.click(c.getByRole('button', { name: /Sync now/ }));
    expect(await c.findByText('Already running')).toBeTruthy();
    expect(c.queryByText('Refresh requested')).toBeNull();
  });

  it('shows the server message when sync is refused with 409', async () => {
    setup({ sync: () => json(409, { detail: 'Feed is disabled or offline mode is on' }) });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    fireEvent.click(c.getByRole('button', { name: /Sync now/ }));
    const alert = await c.findByRole('alert');
    expect(alert.textContent).toBe('Feed is disabled or offline mode is on');
    expect(c.queryByText('Refresh requested')).toBeNull();
  });
});

describe('AdvisoryFeedSources settings', () => {
  it('sends the enabled toggle as a PUT', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    fireEvent.click(c.getByRole('switch'));
    await waitFor(() => expect(calls('PUT')).toHaveLength(1));
    const [url, init] = calls('PUT')[0];
    expect(url).toBe('/api/backend/patch/advisories/feeds/debian_security');
    expect(JSON.parse(init.body)).toEqual({ enabled: false });
  });

  it('saves interval and parsed release scope together', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    fireEvent.change(c.getByLabelText('Refresh interval'), { target: { value: '12' } });
    fireEvent.change(c.getByLabelText('Release scope'), {
      target: { value: 'bookworm, trixie  bookworm' },
    });
    fireEvent.click(c.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(calls('PUT')).toHaveLength(1));
    expect(JSON.parse(calls('PUT')[0][1].body)).toEqual({
      interval_hours: 12,
      scope: { releases: ['bookworm', 'trixie'] },
    });
  });

  it('never sends options on an ordinary edit, so advanced scope options survive', async () => {
    setup({
      sources: [
        makeSource({
          scope: {
            releases: ['bookworm'],
            options: {
              resolved_since_year: 2024,
              base_url: 'https://mirror.example/tracker',
            },
          },
        }),
      ],
    });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    fireEvent.change(c.getByLabelText('Release scope'), { target: { value: 'bookworm, trixie' } });
    fireEvent.click(c.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(calls('PUT')).toHaveLength(1));
    const body = JSON.parse(calls('PUT')[0][1].body);
    expect(body.scope).toEqual({ releases: ['bookworm', 'trixie'] });
    expect(JSON.stringify(body)).not.toContain('base_url');
    expect(JSON.stringify(body)).not.toContain('resolved_since_year');
  });

  it('follows a requested refresh until the new run is recorded, with no manual reload', async () => {
    const state = setup({
      sources: [makeSource({ last_run_id: 3, last_success_at: null, running_run_id: null })],
    });
    render(<AdvisoryFeedSources isAdmin canSync pollMs={20} />);
    const c = await waitFor(() => card('debian_security'));
    fireEvent.click(c.getByRole('button', { name: /Sync now/ }));
    await waitFor(() => expect(card('debian_security').getByText('Refresh requested')).toBeTruthy());
    const listCalls = () =>
      fetchMock.mock.calls.filter(([url, init]) =>
        String(url).endsWith('/feeds') && (init?.method ?? 'GET') === 'GET',
      ).length;
    // The run had not started when the request returned: the list is unchanged,
    // and the page keeps asking instead of going quiet.
    const before = listCalls();
    await waitFor(() => expect(listCalls()).toBeGreaterThan(before + 1));
    // The background run now finishes and is recorded.
    state.sources[0] = makeSource({
      last_run_id: 4,
      running_run_id: null,
      last_success_at: '2026-11-30T23:41:20Z',
      last_status: 'success',
    });
    await waitFor(() => expect(card('debian_security').getByText(/2026-11-30/)).toBeTruthy());
    const settled = listCalls();
    await new Promise((r) => setTimeout(r, 150));
    expect(listCalls()).toBe(settled); // polling stopped once the run was recorded
  });

  it('flags an invalid release name and blocks saving', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    fireEvent.change(c.getByLabelText('Release scope'), { target: { value: 'bad!name' } });
    expect(c.getByText(/Not a valid release name: bad!name/)).toBeTruthy();
    expect((c.getByRole('button', { name: 'Save changes' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('shows the server reason when a save is rejected with 422', async () => {
    setup({ put: () => json(422, { detail: 'Release "sid" is not supported' }) });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const c = await waitFor(() => card('debian_security'));
    fireEvent.change(c.getByLabelText('Release scope'), { target: { value: 'sid' } });
    fireEvent.click(c.getByRole('button', { name: 'Save changes' }));
    expect((await c.findByRole('alert')).textContent).toBe('Release "sid" is not supported');
  });
});

describe('AdvisoryFeedSources polling', () => {
  it('polls while a refresh is running and stops on unmount', async () => {
    setup({ sources: [makeSource({ running_run_id: 3 })] });
    const view = render(<AdvisoryFeedSources isAdmin canSync pollMs={20} />);
    await waitFor(() => card('debian_security'));
    expect(screen.getByText('Refresh running')).toBeTruthy();
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(6));
    view.unmount();
    await new Promise((r) => setTimeout(r, 40));
    const settled = fetchMock.mock.calls.length;
    await new Promise((r) => setTimeout(r, 120));
    expect(fetchMock.mock.calls.length).toBe(settled);
  });

  it('does not poll when nothing is running', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync pollMs={20} />);
    await waitFor(() => card('debian_security'));
    await new Promise((r) => setTimeout(r, 40));
    const settled = fetchMock.mock.calls.length;
    await new Promise((r) => setTimeout(r, 120));
    expect(fetchMock.mock.calls.length).toBe(settled);
  });
});
