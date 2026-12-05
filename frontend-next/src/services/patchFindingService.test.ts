import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  formatElapsed,
  getCveChanges,
  getHostFindings,
  listFindings,
  lookupCve,
  normalizeCveId,
  PatchFindingApiError,
  recheckHostInventory,
  reviewPotentialMatch,
} from './patchFindingService';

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

describe('normalizeCveId', () => {
  it('accepts a full identifier in any case and trims it', () => {
    expect(normalizeCveId(' cve-2023-4911 ')).toBe('CVE-2023-4911');
    expect(normalizeCveId('CVE-2024-123456')).toBe('CVE-2024-123456');
  });

  it('rejects anything that is not exactly one CVE identifier', () => {
    for (const bad of ['', 'CVE-2024', 'CVE-24-1234', 'glibc', 'CVE-2024-123 ; x', 'CVE-2024-123']) {
      expect(normalizeCveId(bad)).toBeNull();
    }
  });
});

describe('formatElapsed', () => {
  it('uses the largest sensible unit and never invents a value', () => {
    expect(formatElapsed(null)).toBe('unknown');
    expect(formatElapsed(-5)).toBe('unknown');
    expect(formatElapsed(30)).toBe('under a minute');
    expect(formatElapsed(60 * 5)).toBe('5 minutes');
    expect(formatElapsed(3600)).toBe('1 hour');
    expect(formatElapsed(86400 * 20)).toBe('20 days');
  });
});

describe('findings client', () => {
  it('sends only the filters that are set', async () => {
    fetchMock.mockResolvedValue(json(200, { items: [] }));
    await listFindings({ verdict: 'potentially_vulnerable', kev: false, offset: 0, limit: 50 });
    const url = String(fetchMock.mock.calls[0][0]);
    expect(url.startsWith('/api/backend/patch/findings?')).toBe(true);
    const params = new URLSearchParams(url.split('?')[1]);
    expect(Object.fromEntries(params)).toEqual({
      verdict: 'potentially_vulnerable',
      kev: 'false',
      offset: '0',
      limit: '50',
    });
  });

  it('encodes the CVE in the bookmarkable path and passes the drill-down', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(json(200, { cve_id: 'CVE-2023-4911' })));
    await lookupCve('CVE-2023-4911', { verdict: 'fixed' });
    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/backend/patch/findings/cve/CVE-2023-4911?verdict=fixed',
    );
    await lookupCve('CVE-2023-4911', { host_group: 'unassessed', offset: 50, limit: 50 });
    expect(fetchMock.mock.calls[1][0]).toBe(
      '/api/backend/patch/findings/cve/CVE-2023-4911?host_group=unassessed&offset=50&limit=50',
    );
    await lookupCve('CVE-2023-4911', { outcome: 'update_available' });
    expect(fetchMock.mock.calls[2][0]).toBe(
      '/api/backend/patch/findings/cve/CVE-2023-4911?outcome=update_available',
    );
    await lookupCve('CVE-2023-4911', { remediation: 'verification_pending' });
    expect(fetchMock.mock.calls[3][0]).toBe(
      '/api/backend/patch/findings/cve/CVE-2023-4911?remediation=verification_pending',
    );
    await lookupCve('CVE-2023-4911', { fix: 'published' });
    expect(fetchMock.mock.calls[4][0]).toBe(
      '/api/backend/patch/findings/cve/CVE-2023-4911?fix=published',
    );
  });

  it('reads CVE status changes from the scoped route and surfaces a failure', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve(json(200, { items: [], total: 0, window_days: 30 })),
    );
    await getCveChanges({ limit: 8 });
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/patch/findings/changes?limit=8');
    await getCveChanges();
    expect(fetchMock.mock.calls[1][0]).toBe('/api/backend/patch/findings/changes');
    fetchMock.mockResolvedValue(json(500, { detail: 'broken' }));
    await expect(getCveChanges()).rejects.toThrow(/broken/);
  });

  it('reads the host view from the host route', async () => {
    fetchMock.mockResolvedValue(json(200, { host: null, items: [], counts: {} }));
    await getHostFindings(7);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/systems/7/patch-findings');
  });

  it('posts the recheck and the review to the host routes', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(json(200, {})));
    await recheckHostInventory(7);
    await reviewPotentialMatch(7, {
      finding_key: 'CVE-2099-0100',
      package_name: 'widget',
      package_arch: 'amd64',
      decision: 'needs_investigation',
      reason: 'Waiting for the vendor to answer.',
      evidence_basis: 'abc',
      previous_event_id: 3,
    });
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/systems/7/patch-findings/recheck');
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'POST' });
    expect(fetchMock.mock.calls[1][0]).toBe('/api/backend/systems/7/patch-findings/reviews');
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toMatchObject({
      decision: 'needs_investigation',
      package_arch: 'amd64',
      evidence_basis: 'abc',
      previous_event_id: 3,
    });
  });

  it('surfaces the server reason as the error message', async () => {
    fetchMock.mockResolvedValue(json(409, { detail: 'only a potential match can be reviewed' }));
    const failure = await reviewPotentialMatch(7, {
      finding_key: 'CVE-1-1',
      package_name: 'p',
      package_arch: '',
      decision: 'likely_affected',
      reason: 'a reasonable reason',
      evidence_basis: 'abc',
      previous_event_id: null,
    }).catch((e) => e);
    expect(failure).toBeInstanceOf(PatchFindingApiError);
    expect(failure.status).toBe(409);
    expect(failure.message).toBe('only a potential match can be reviewed');
  });
});
