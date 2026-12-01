import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  blockedReason,
  createTrustedOrigin,
  deleteTrustedOrigin,
  listCandidates,
  listObservedOrigins,
  ThirdPartyUpdateApiError,
  updateTrustedOrigin,
} from './thirdPartyUpdateService';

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

describe('candidate requests', () => {
  it('sends scope, paging and the include-all flag as query parameters', async () => {
    fetchMock.mockResolvedValue(json(200, { items: [], total: 0, limit: 50, offset: 0 }));
    await listCandidates({
      scope: { type: 'group', id: 7 },
      governedOnly: true,
      limit: 50,
      offset: 100,
    });
    const url = new URL(fetchMock.mock.calls[0][0], 'http://x');
    expect(url.pathname).toBe('/api/backend/third-party-updates/candidates');
    expect(url.searchParams.get('scope_type')).toBe('group');
    expect(url.searchParams.get('scope_id')).toBe('7');
    expect(url.searchParams.get('governed_only')).toBe('true');
    expect(url.searchParams.get('limit')).toBe('50');
    expect(url.searchParams.get('offset')).toBe('100');
  });

  it('asks for no query string when nothing is narrowed', async () => {
    fetchMock.mockResolvedValue(json(200, []));
    await listObservedOrigins();
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/third-party-updates/origins/observed');
  });

  it('surfaces the backend reason as a typed error', async () => {
    fetchMock.mockResolvedValue(json(403, { detail: 'Requires one of: admin' }));
    const err = await createTrustedOrigin({
      label: 'x',
      package_manager: 'apt',
      origin: 'https://apt.example.com',
    }).catch((e) => e);
    expect(err).toBeInstanceOf(ThirdPartyUpdateApiError);
    expect(err.status).toBe(403);
    expect(err.message).toContain('admin');
  });
});

describe('trusted repository requests', () => {
  it('creates with a JSON POST', async () => {
    fetchMock.mockResolvedValue(json(201, { id: 3 }));
    await createTrustedOrigin({ label: 'a', package_manager: 'rpm', origin: 'vendor-repo' });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/backend/third-party-updates/origins/trusted');
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body)).toEqual({ label: 'a', package_manager: 'rpm', origin: 'vendor-repo' });
  });

  it('patches and deletes by id', async () => {
    fetchMock.mockResolvedValue(json(200, { id: 3 }));
    await updateTrustedOrigin(3, { enabled: false });
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/third-party-updates/origins/trusted/3');
    expect(fetchMock.mock.calls[0][1].method).toBe('PATCH');
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
    await deleteTrustedOrigin(3);
    expect(fetchMock.mock.calls[1][1].method).toBe('DELETE');
  });
});

describe('blockedReason', () => {
  it('is empty for an eligible candidate and joins every blocker otherwise', () => {
    expect(blockedReason({ eligible: true, blockers: [] })).toBe('');
    expect(
      blockedReason({
        eligible: false,
        blockers: [
          { code: 'held', message: 'the package is held' },
          { code: 'stale_metadata', message: 'the listing is older than 72 hours' },
        ],
      }),
    ).toBe('the package is held; the listing is older than 72 hours');
  });
});
