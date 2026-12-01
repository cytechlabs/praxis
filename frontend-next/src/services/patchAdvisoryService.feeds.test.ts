import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  describeRowState,
  getAdvisoryFeed,
  getAssessmentSummary,
  listAdvisoryFeedRuns,
  listAdvisoryFeeds,
  listPatchAdvisories,
  PatchAdvisoryApiError,
  syncAdvisoryFeed,
  updateAdvisoryFeed,
} from './patchAdvisoryService';

const fetchMock = vi.fn();

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('advisory feed requests', () => {
  it('lists feeds with a GET', async () => {
    fetchMock.mockResolvedValue(json(200, { offline: false, sources: [] }));
    const out = await listAdvisoryFeeds();
    expect(out).toEqual({ offline: false, sources: [] });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/patch/advisories/feeds');
    expect(fetchMock.mock.calls[0][1]).toBeUndefined();
  });

  it('gets one feed by kind', async () => {
    fetchMock.mockResolvedValue(json(200, { source_kind: 'debian_security' }));
    await getAdvisoryFeed('debian_security');
    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/backend/patch/advisories/feeds/debian_security',
    );
  });

  it('updates a feed with a PUT and the JSON body', async () => {
    fetchMock.mockResolvedValue(json(200, { source_kind: 'ubuntu_usn' }));
    await updateAdvisoryFeed('ubuntu_usn', {
      enabled: true,
      interval_hours: 12,
      scope: { releases: ['22.04', '24.04'] },
    });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/backend/patch/advisories/feeds/ubuntu_usn');
    expect(init.method).toBe('PUT');
    expect(init.headers).toMatchObject({ 'Content-Type': 'application/json' });
    expect(JSON.parse(init.body)).toEqual({
      enabled: true,
      interval_hours: 12,
      scope: { releases: ['22.04', '24.04'] },
    });
  });

  it('requests a sync with a body-less POST', async () => {
    fetchMock.mockResolvedValue(
      json(202, {
        accepted: true,
        already_running: false,
        source_kind: 'redhat_updateinfo',
        run_id: 7,
      }),
    );
    const out = await syncAdvisoryFeed('redhat_updateinfo');
    expect(out.run_id).toBe(7);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/backend/patch/advisories/feeds/redhat_updateinfo/sync');
    expect(init.method).toBe('POST');
    expect(init.body).toBeUndefined();
  });

  it('builds the runs query from the supplied options only', async () => {
    fetchMock.mockImplementation(async () => json(200, []));
    await listAdvisoryFeedRuns({ source_kind: 'debian_security', limit: 5 });
    await listAdvisoryFeedRuns();
    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/backend/patch/advisories/feeds/runs?source_kind=debian_security&limit=5',
    );
    expect(fetchMock.mock.calls[1][0]).toBe(
      '/api/backend/patch/advisories/feeds/runs',
    );
  });

  it('fetches the assessment summary', async () => {
    fetchMock.mockResolvedValue(json(200, { hosts_total: 3 }));
    const out = await getAssessmentSummary();
    expect(out.hosts_total).toBe(3);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/patch/advisories/assessment');
  });

  it('passes the status filter on advisory lists', async () => {
    fetchMock.mockImplementation(async () => json(200, []));
    await listPatchAdvisories({ status: 'withdrawn', limit: 10 });
    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/backend/patch/advisories?status=withdrawn&limit=10',
    );
  });
});

describe('advisory feed errors', () => {
  it('surfaces the server detail on a 409 sync refusal', async () => {
    fetchMock.mockResolvedValue(json(409, { detail: 'Feed is disabled' }));
    await expect(syncAdvisoryFeed('ubuntu_usn')).rejects.toMatchObject({
      status: 409,
      message: 'Feed is disabled',
    });
  });

  it('surfaces the server detail on a 403 update', async () => {
    fetchMock.mockResolvedValue(json(403, { detail: 'Admin role required' }));
    const err = await updateAdvisoryFeed('ubuntu_usn', { enabled: false }).catch(
      (e) => e,
    );
    expect(err).toBeInstanceOf(PatchAdvisoryApiError);
    expect(err.status).toBe(403);
    expect(err.message).toBe('Admin role required');
  });

  it('surfaces a string 422 detail', async () => {
    fetchMock.mockResolvedValue(json(422, { detail: 'Unknown release "foo"' }));
    await expect(
      updateAdvisoryFeed('debian_security', { scope: { releases: ['foo'] } }),
    ).rejects.toMatchObject({ status: 422, message: 'Unknown release "foo"' });
  });

  it('flattens a validation-list 422 detail into readable text', async () => {
    fetchMock.mockResolvedValue(
      json(422, {
        detail: [
          {
            loc: ['body', 'interval_hours'],
            msg: 'ensure this value is less than or equal to 168',
            type: 'value_error',
          },
        ],
      }),
    );
    await expect(
      updateAdvisoryFeed('debian_security', { interval_hours: 999 }),
    ).rejects.toMatchObject({
      status: 422,
      message: 'interval_hours: ensure this value is less than or equal to 168',
    });
  });

  it('falls back to a labelled message when the body has no detail', async () => {
    fetchMock.mockResolvedValue(new Response('', { status: 500 }));
    await expect(listAdvisoryFeeds()).rejects.toMatchObject({
      status: 500,
      message: expect.stringContaining('list advisory feeds failed'),
    });
  });
});

describe('describeRowState', () => {
  it('reads an applicable row without a fix as awaiting the vendor', () => {
    expect(describeRowState('applicable', null)).toEqual({
      label: 'Affected, awaiting vendor fix',
      tone: 'danger',
    });
  });

  it('keeps applicable with a required version, fixed, and unknown distinct', () => {
    const labels = [
      describeRowState('applicable', '1.2-3').label,
      describeRowState('fixed', '1.2-3').label,
      describeRowState('unknown', null).label,
      describeRowState('not_applicable', null).label,
    ];
    expect(new Set(labels).size).toBe(4);
    expect(describeRowState('unknown', null).label).not.toMatch(/awaiting/i);
  });
});
