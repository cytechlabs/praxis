// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import AdvisoryFeedSources from './AdvisoryFeedSources';
import type { FeedRun, FeedSource } from '@/services/patchAdvisoryService';

vi.mock('@/context/TimestampPreferencesContext', () => ({
  FormattedTimestamp: ({ value }: { value: string }) => <time>{value}</time>,
}));
const api = vi.hoisted(() => ({
  listAdvisoryFeeds: vi.fn(),
  listAdvisoryFeedRuns: vi.fn(),
  syncAdvisoryFeed: vi.fn(),
  updateAdvisoryFeed: vi.fn(),
  importFeedDocument: vi.fn(),
}));
vi.mock('@/services/patchAdvisoryService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchAdvisoryService')>(
    '@/services/patchAdvisoryService',
  );
  return { ...actual, ...api };
});

const never: FeedSource = {
  source_kind: 'ubuntu_usn',
  label: 'Ubuntu',
  publisher: 'Canonical',
  format: 'JSON',
  enabled: true,
  interval_hours: 24,
  scope: { releases: [], options: {} },
  offline: true,
  freshness: {
    state: 'stale',
    stale_after_hours: 72,
    deadline_at: null,
    overdue: false,
    stale_since: '2026-11-04T00:00:00Z',
    recovered_at: null,
    changed_at: null,
  },
  schedule: { expected_every_hours: 24, next_expected_at: null, last_attempt_at: null },
  last_success_at: null,
  last_source_timestamp: null,
  last_revision: null,
  last_status: null,
  last_error: null,
  counts: { advisories: 0, withdrawn: 0 },
  coverage: { releases: ['jammy', 'noble'], detail: { a: 1 }, empty: null, total: 2 },
  backlog: 3,
  running_run_id: null,
  last_run_id: null,
};

const failedRun: FeedRun = {
  id: 2,
  source_id: 1,
  source_kind: 'ubuntu_usn',
  trigger: 'scheduled',
  status: 'failed',
  started_at: '2026-11-01T00:00:00Z',
  finished_at: null,
  source_timestamp: null,
  revision: null,
  imported_count: 1,
  refreshed_count: 2,
  unchanged_count: 3,
  withdrawn_count: 4,
  error_count: 5,
  bytes_fetched: 0,
  error: 'upstream returned 500',
  details: null,
};

const card = () => within(screen.getByTestId('feed-ubuntu_usn'));
const cardText = () => screen.getByTestId('feed-ubuntu_usn').textContent ?? '';

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset());
  api.listAdvisoryFeeds.mockResolvedValue({ offline: false, sources: [never] });
  api.listAdvisoryFeedRuns.mockResolvedValue([failedRun]);
});
afterEach(cleanup);

describe('advisory feed cards', () => {
  it('shows a feed that never refreshed, its coverage, backlog and offline state', async () => {
    render(<AdvisoryFeedSources isAdmin canSync />);
    await waitFor(() => expect(card()).toBeTruthy());
    expect(cardText()).toContain('Last successful refreshNever');
    expect(cardText()).toContain('Source timestamp-');
    expect(cardText()).toContain('Revision-');
    expect(cardText()).toContain('Backlog3 awaiting processing');
    expect(cardText()).toContain('jammy, noble');
    expect(cardText()).toContain('{"a":1}');
    expect(cardText()).toContain('Stale since 2026-11-04T00:00:00Z');
    expect(cardText()).toContain('Hosts are assessed against older advisory data');
    expect(cardText()).toContain('Advisory feed offline mode is on for this feed.');
    expect(card().queryByTestId('feed-ubuntu_usn-last-error')).toBeNull();
    expect(card().queryByTestId('feed-ubuntu_usn-import')).toBeNull();
    expect(card().queryByLabelText('Saved releases')).toBeNull();
  });

  it('lists a failed run with its counts and error', async () => {
    render(<AdvisoryFeedSources isAdmin canSync />);
    expect(await screen.findByText('upstream returned 500')).toBeTruthy();
    const row = screen.getByText('upstream returned 500').closest('tbody');
    expect(row?.textContent).toContain('12345');
  });

  it('says that nothing has run', async () => {
    api.listAdvisoryFeedRuns.mockResolvedValue([]);
    render(<AdvisoryFeedSources isAdmin canSync />);
    expect(await screen.findByText('No feed refreshes have run yet.')).toBeTruthy();
  });

  it('shows a refused settings change to an administrator', async () => {
    api.updateAdvisoryFeed.mockRejectedValue(new Error('release is not served'));
    render(<AdvisoryFeedSources isAdmin canSync />);
    await waitFor(() => expect(card()).toBeTruthy());
    fireEvent.change(card().getByLabelText('Release scope'), { target: { value: 'jammy' } });
    fireEvent.click(card().getByRole('button', { name: 'Save changes' }));
    expect((await card().findByRole('alert')).textContent).toBe('release is not served');
    expect(api.updateAdvisoryFeed).toHaveBeenCalledWith('ubuntu_usn', {
      interval_hours: 24,
      scope: { releases: ['jammy'] },
    });
  });

  it.each([
    [{ already_running: true, accepted: false }, 'Already running'],
    [{ already_running: false, accepted: false }, 'Refresh was not accepted'],
  ])('reports a sync answered with %o', async (answer, note) => {
    api.listAdvisoryFeeds.mockResolvedValue({ offline: false, sources: [{ ...never, offline: false }] });
    api.syncAdvisoryFeed.mockResolvedValue(answer);
    render(<AdvisoryFeedSources isAdmin={false} canSync />);
    await waitFor(() => expect(card()).toBeTruthy());
    fireEvent.click(card().getByRole('button', { name: /Sync now/ }));
    expect((await card().findByRole('status')).textContent).toBe(note);
  });
});
