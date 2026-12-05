// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  act,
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
    const feed = await waitFor(() => card('debian_security'));
    expect((feed.getByRole('switch') as HTMLInputElement).disabled).toBe(false);
    expect((feed.getByLabelText('Refresh interval') as HTMLSelectElement).disabled).toBe(false);
    expect(feed.getByRole('button', { name: 'Save changes' })).toBeTruthy();
    expect((feed.getByRole('button', { name: /Sync now/ }) as HTMLButtonElement).disabled).toBe(false);
    expect(feed.queryByText(/Only administrators can change/)).toBeNull();
  });

  it('lets a maintainer sync but not change settings', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin={false} canSync />);
    const feed = await waitFor(() => card('debian_security'));
    expect((feed.getByRole('switch') as HTMLInputElement).disabled).toBe(true);
    expect((feed.getByLabelText('Refresh interval') as HTMLSelectElement).disabled).toBe(true);
    expect(feed.queryByRole('button', { name: 'Save changes' })).toBeNull();
    expect(feed.getByText(/Only administrators can change feed settings/)).toBeTruthy();
    expect((feed.getByRole('button', { name: /Sync now/ }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('offers neither settings nor sync to a read-only user', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin={false} canSync={false} />);
    const feed = await waitFor(() => card('debian_security'));
    expect((feed.getByRole('switch') as HTMLInputElement).disabled).toBe(true);
    expect(feed.queryByRole('button', { name: /Sync now/ })).toBeNull();
  });
});

describe('AdvisoryFeedSources enrichment sources', () => {
  const kev = () =>
    makeSource({
      source_kind: 'cisa_kev',
      label: 'x',
      publisher: 'www.cisa.gov',
      format: 'KEV catalog JSON',
      scope: { releases: [], options: {} },
      counts: { advisories: 1810, withdrawn: 6 },
      last_revision: '2026.11.30',
      coverage: { unmatched: 1790, joined_to_advisories: 20 },
    });

  it('has no release scope and names its records for what they are', async () => {
    setup({ sources: [kev()] });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('cisa_kev'));
    expect(feed.getByText('CISA Known Exploited Vulnerabilities')).toBeTruthy();
    expect(feed.queryByLabelText('Release scope')).toBeNull();
    expect(feed.getByText(/1810 \(6 delisted\)/)).toBeTruthy();
    expect(feed.getByText('Listings')).toBeTruthy();
    expect(feed.getByText('2026.11.30')).toBeTruthy();
    expect(feed.getByText(/Unmatched:/)).toBeTruthy();
  });

  it('saves only the interval for a source without a release scope', async () => {
    const seen: unknown[] = [];
    setup({
      sources: [kev()],
      put: (body) => {
        seen.push(body);
        return json(200, { ...kev(), ...(body as object) });
      },
    });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('cisa_kev'));
    fireEvent.change(feed.getByLabelText('Refresh interval'), { target: { value: '6' } });
    fireEvent.click(feed.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(seen).toEqual([{ interval_hours: 6 }]));
  });

  it('imports a file without the network and reports what changed', async () => {
    setup({ sources: [kev()] });
    fetchMock.mockResolvedValueOnce(json(200, { offline: false, sources: [kev()] }));
    render(<AdvisoryFeedSources isAdmin={false} canSync />);
    const feed = await waitFor(() => card('cisa_kev'));
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (init?.method === 'POST' && url.endsWith('/cisa_kev/import')) {
        return json(200, {
          source_kind: 'cisa_kev',
          status: 'success',
          run_id: 4,
          imported: 4,
          refreshed: 1,
          unchanged: 0,
          withdrawn: 2,
          errors: 0,
        });
      }
      if (url.includes('/feeds/runs')) return json(200, []);
      return json(200, { offline: false, sources: [kev()] });
    });
    const file = new File(['{"vulnerabilities":[]}'], 'kev.json', {
      type: 'application/json',
    });
    fireEvent.change(feed.getByLabelText('Import from file'), { target: { files: [file] } });
    await waitFor(() =>
      expect(feed.getByRole('status').textContent).toContain(
        'Imported: 4 new, 1 updated, 0 unchanged, 2 delisted.',
      ),
    );
    const post = calls('POST').find(([url]) => String(url).endsWith('/cisa_kev/import'));
    expect(post?.[1]?.body).toBe('{"vulnerabilities":[]}');
  });

  it('shows why an import was refused and offers no import to a read-only user', async () => {
    setup({ sources: [kev()] });
    const { unmount } = render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('cisa_kev'));
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) =>
      init?.method === 'POST'
        ? json(422, { detail: 'catalog is older than the catalog already applied' })
        : url.includes('/feeds/runs')
          ? json(200, [])
          : json(200, { offline: false, sources: [kev()] }),
    );
    fireEvent.change(feed.getByLabelText('Import from file'), {
      target: { files: [new File(['{}'], 'kev.json')] },
    });
    await waitFor(() => expect(feed.getByRole('alert').textContent).toContain('older'));
    unmount();
    cleanup();
    setup({ sources: [kev()] });
    render(<AdvisoryFeedSources isAdmin={false} canSync={false} />);
    const readOnly = await waitFor(() => card('cisa_kev'));
    expect(readOnly.queryByLabelText('Import from file')).toBeNull();
  });

  it('keeps the release scope for an advisory feed', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    expect(feed.getByLabelText('Release scope')).toBeTruthy();
    expect(feed.queryByLabelText('Import from file')).toBeNull();
  });
});

describe('AdvisoryFeedSources display', () => {
  it('shows counts, revision, and recent runs', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    expect(feed.getByText(/321 \(4 withdrawn\)/)).toBeTruthy();
    expect(feed.getByText('rev-abc123')).toBeTruthy();
    expect(feed.getByText('Fresh')).toBeTruthy();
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
    const feed = card('debian_security');
    expect((feed.getByRole('button', { name: /Sync now/ }) as HTMLButtonElement).disabled).toBe(true);
    expect(feed.getByText(/Advisory feed offline mode is on, so refreshes are skipped/)).toBeTruthy();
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
    const feed = await waitFor(() => card('debian_security'));
    expect((feed.getByRole('button', { name: /Sync now/ }) as HTMLButtonElement).disabled).toBe(true);
    expect(feed.getByText('Enable this feed to refresh it.')).toBeTruthy();
    expect(feed.getByText('Disabled')).toBeTruthy();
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
    const feed = await waitFor(() => card('debian_security'));
    expect(feed.getByText('Stale')).toBeTruthy();
    expect(feed.getByText('Stale deadline')).toBeTruthy();
    expect(feed.getByText('overdue')).toBeTruthy();
    expect(feed.getByText(/Stale after 72 hours/)).toBeTruthy();
    expect(feed.getByText(/Stale since/)).toBeTruthy();
  });

  it('shows the last error and bounds a very long one', async () => {
    const long = `upstream failure ${'x'.repeat(2000)}`;
    setup({ sources: [makeSource({ last_error: long, last_status: 'failed' })] });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    const box = feed.getByTestId('feed-debian_security-last-error');
    expect(box.textContent).toContain('upstream failure');
    expect((box.textContent ?? '').length).toBeLessThan(400);
    expect(box.textContent).toContain('...');
    expect(feed.getByText('Failed')).toBeTruthy();
  });

  it('summarizes coverage entries', async () => {
    setup({
      sources: [makeSource({ coverage: { releases_seen: ['bookworm', 'trixie'], packages: 1500 } })],
    });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    expect(feed.getByText(/bookworm, trixie/)).toBeTruthy();
    expect(feed.getByText(/1500/)).toBeTruthy();
  });
});

describe('AdvisoryFeedSources sync', () => {
  it('shows "Refresh requested" and reloads the list', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    const before = fetchMock.mock.calls.length;
    fireEvent.click(feed.getByRole('button', { name: /Sync now/ }));
    expect(await feed.findByText('Refresh requested')).toBeTruthy();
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
    const feed = await waitFor(() => card('debian_security'));
    fireEvent.click(feed.getByRole('button', { name: /Sync now/ }));
    expect(await feed.findByText('Already running')).toBeTruthy();
    expect(feed.queryByText('Refresh requested')).toBeNull();
  });

  it('shows the server message when sync is refused with 409', async () => {
    setup({ sync: () => json(409, { detail: 'Feed is disabled or offline mode is on' }) });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    fireEvent.click(feed.getByRole('button', { name: /Sync now/ }));
    const alert = await feed.findByRole('alert');
    expect(alert.textContent).toBe('Feed is disabled or offline mode is on');
    expect(feed.queryByText('Refresh requested')).toBeNull();
  });
});

describe('AdvisoryFeedSources settings', () => {
  it('sends the enabled toggle as a PUT', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    fireEvent.click(feed.getByRole('switch'));
    await waitFor(() => expect(calls('PUT')).toHaveLength(1));
    const [url, init] = calls('PUT')[0];
    expect(url).toBe('/api/backend/patch/advisories/feeds/debian_security');
    expect(JSON.parse(init.body)).toEqual({ enabled: false });
  });

  it('saves interval and parsed release scope together', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    fireEvent.change(feed.getByLabelText('Refresh interval'), { target: { value: '12' } });
    fireEvent.change(feed.getByLabelText('Release scope'), {
      target: { value: 'bookworm, trixie  bookworm' },
    });
    fireEvent.click(feed.getByRole('button', { name: 'Save changes' }));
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
    const feed = await waitFor(() => card('debian_security'));
    fireEvent.change(feed.getByLabelText('Release scope'), { target: { value: 'bookworm, trixie' } });
    fireEvent.click(feed.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(calls('PUT')).toHaveLength(1));
    const body = JSON.parse(calls('PUT')[0][1].body);
    expect(body.scope).toEqual({ releases: ['bookworm', 'trixie'] });
    expect(JSON.stringify(body)).not.toContain('base_url');
    expect(JSON.stringify(body)).not.toContain('resolved_since_year');
  });

  it('keeps an unsaved edit when the list is refreshed with the same saved settings', async () => {
    const state = setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    const releases = () => feed.getByLabelText('Release scope') as HTMLInputElement;
    fireEvent.change(releases(), { target: { value: 'bookworm, trixie' } });
    // the feed is refreshed elsewhere; its saved scope is unchanged
    state.sources = [makeSource({ last_success_at: '2026-11-20T10:00:00Z', last_run_id: 6 })];
    fireEvent.click(feed.getByRole('button', { name: /Sync now/ }));
    await waitFor(() => expect(card('debian_security').getByText(/2026-11-20/)).toBeTruthy());
    expect(releases().value).toBe('bookworm, trixie'); // not overwritten
    expect((feed.getByRole('button', { name: 'Save changes' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('follows the saved settings after a save and when they change elsewhere', async () => {
    const state = setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    const releases = () => feed.getByLabelText('Release scope') as HTMLInputElement;
    const saveButton = () => feed.getByRole('button', { name: 'Save changes' }) as HTMLButtonElement;
    fireEvent.change(releases(), { target: { value: 'bookworm,   trixie' } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(calls('PUT')).toHaveLength(1));
    // saved: the form shows the saved, normalized scope and is clean again
    await waitFor(() => expect(releases().value).toBe('bookworm, trixie'));
    expect(saveButton().disabled).toBe(true);
    // changed by someone else: the form follows on the next refresh
    state.sources = [makeSource({ scope: { releases: ['forky'], options: {} }, interval_hours: 48 })];
    fireEvent.click(feed.getByRole('button', { name: /Sync now/ }));
    await waitFor(() => expect(releases().value).toBe('forky'));
    expect((feed.getByLabelText('Refresh interval') as HTMLSelectElement).value).toBe('48');
    expect(saveButton().disabled).toBe(true);
  });

  it('flags an invalid release name and blocks saving', async () => {
    setup();
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    fireEvent.change(feed.getByLabelText('Release scope'), { target: { value: 'bad!name' } });
    expect(feed.getByText(/Not a valid release name: bad!name/)).toBeTruthy();
    expect((feed.getByRole('button', { name: 'Save changes' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('shows the server reason when a save is rejected with 422', async () => {
    setup({ put: () => json(422, { detail: 'Release "sid" is not supported' }) });
    render(<AdvisoryFeedSources isAdmin canSync />);
    const feed = await waitFor(() => card('debian_security'));
    fireEvent.change(feed.getByLabelText('Release scope'), { target: { value: 'sid' } });
    fireEvent.click(feed.getByRole('button', { name: 'Save changes' }));
    expect((await feed.findByRole('alert')).textContent).toBe('Release "sid" is not supported');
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


/**
 * The polling contract, on a fake clock so that no assertion depends on how
 * fast a runner is. Requests are answered by a controllable stand-in: each list
 * request is counted when it starts and can be held until released.
 */
describe('AdvisoryFeedSources follows a requested refresh', () => {
  const POLL = 1000;
  let server: { sources: FeedSource[] };
  let listRequests: number;
  let gate: Promise<void> | null;

  // A fresh copy per answer, as parsing a real response gives.
  const ok = (body: unknown) => ({
    ok: true,
    status: 200,
    json: vi.fn().mockResolvedValue(JSON.parse(JSON.stringify(body))),
  });

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'setTimeout', 'clearTimeout', 'Date'] });
    server = {
      sources: [makeSource({ last_run_id: 3, last_success_at: null, running_run_id: null })],
    };
    listRequests = 0;
    gate = null;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      if (method === 'POST') {
        return ok({ accepted: true, already_running: false, source_kind: 'debian_security', run_id: 9 });
      }
      if (url.includes('/feeds/runs')) return ok([]);
      listRequests += 1;
      const held = gate;
      if (held) await held; // a held answer is whatever the server holds on release
      return ok({ offline: false, sources: server.sources });
    });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  const settle = () => act(async () => { await vi.advanceTimersByTimeAsync(0); });
  const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });

  const requestRefresh = async () => {
    render(<AdvisoryFeedSources isAdmin canSync pollMs={POLL} />);
    await settle();
    await act(async () => {
      fireEvent.click(card('debian_security').getByRole('button', { name: /Sync now/ }));
    });
    await settle();
    expect(card('debian_security').getByText('Refresh requested')).toBeTruthy();
  };
  const recorded = () =>
    makeSource({
      last_run_id: 4,
      running_run_id: null,
      last_success_at: '2026-11-30T23:41:20Z',
      last_status: 'success',
    });

  it('keeps asking while the run has not been recorded, then stops exactly when it is', async () => {
    await requestRefresh();
    // The run had not started when the request returned: nothing changed, and the
    // page keeps asking, once per interval, instead of going quiet.
    const before = listRequests;
    await advance(3 * POLL);
    expect(listRequests).toBe(before + 3);

    // The background run finishes and is recorded; the next poll shows it.
    server.sources = [recorded()];
    await advance(POLL);
    expect(listRequests).toBe(before + 4);
    expect(card('debian_security').getByText(/2026-11-30/)).toBeTruthy();

    // From that poll on there is no further request, however long it is left.
    const settled = listRequests;
    await advance(60 * POLL);
    expect(listRequests).toBe(settled);
    expect(vi.getTimerCount()).toBe(0); // the interval itself is gone
  });

  it('makes no request from a tick that fires before the recorded answer has been rendered', async () => {
    await requestRefresh();
    await advance(POLL); // an ordinary poll, still waiting
    const before = listRequests;

    // The next poll's answer is held, then released together with a tick that
    // fires in the same batch, before React has re-rendered or run its effects.
    let release!: () => void;
    gate = new Promise<void>((resolve) => { release = resolve; });
    await advance(POLL);
    expect(listRequests).toBe(before + 1);
    server.sources = [recorded()];
    gate = null;
    await act(async () => {
      release();
      await vi.advanceTimersByTimeAsync(0); // the answer arrives; nothing is rendered yet
      await vi.advanceTimersByTimeAsync(POLL); // the next tick fires inside that window
    });
    expect(card('debian_security').getByText(/2026-11-30/)).toBeTruthy();
    expect(listRequests).toBe(before + 1); // the tick saw the recorded run and did nothing
    await advance(10 * POLL);
    expect(listRequests).toBe(before + 1);
  });

  it('does not stack requests while an answer is outstanding', async () => {
    await requestRefresh();
    const before = listRequests;
    let release!: () => void;
    gate = new Promise<void>((resolve) => { release = resolve; });
    await advance(5 * POLL); // five ticks, the first request still unanswered
    expect(listRequests).toBe(before + 1);
    gate = null;
    await act(async () => {
      release();
      await vi.advanceTimersByTimeAsync(0);
    });
    await advance(POLL); // answered: polling carries on
    expect(listRequests).toBe(before + 2);
  });

  it('gives up following after the bounded wait when no run ever appears', async () => {
    await requestRefresh();
    await advance(130_000); // past the two-minute bound
    const settled = listRequests;
    await advance(60 * POLL);
    expect(listRequests).toBe(settled);
  });

  it('keeps polling while a run is visibly running and stops when it ends', async () => {
    server.sources = [makeSource({ running_run_id: 3 })];
    render(<AdvisoryFeedSources isAdmin canSync pollMs={POLL} />);
    await settle();
    const before = listRequests;
    await advance(2 * POLL);
    expect(listRequests).toBe(before + 2);
    server.sources = [makeSource({ running_run_id: null, last_run_id: 6 })];
    await advance(POLL);
    const settled = listRequests;
    await advance(30 * POLL);
    expect(listRequests).toBe(settled);
  });
});
