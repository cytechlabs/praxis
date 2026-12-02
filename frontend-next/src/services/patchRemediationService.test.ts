import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  createPlans,
  createRule,
  enableRule,
  getWaiting,
  listProposals,
  PatchRemediationApiError,
} from './patchRemediationService';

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

describe('patch remediation client', () => {
  it('asks for proposals by CVE through the proxy prefix', async () => {
    fetchMock.mockResolvedValue(json(200, { items: [], total: 0 }));
    await listProposals({ cve_id: 'CVE-2023-4911' });
    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/backend/patch/remediation/proposals?cve_id=CVE-2023-4911',
    );
  });

  it('sends only host and package identity when staging plans', async () => {
    fetchMock.mockResolvedValue(json(201, { plans: [], items: [], skipped: [] }));
    await createPlans({ selections: [{ system_id: 7, package_name: 'libc6' }] });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/backend/patch/remediation/plans');
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body)).toEqual({
      selections: [{ system_id: 7, package_name: 'libc6' }],
    });
  });

  it('surfaces a refused selection with the backend detail', async () => {
    fetchMock.mockResolvedValue(
      json(409, { detail: { message: 'some selected package changes cannot be staged' } }),
    );
    const failure = await createPlans({
      selections: [{ system_id: 7, package_name: 'libc6' }],
    }).catch((e) => e);
    expect(failure).toBeInstanceOf(PatchRemediationApiError);
    expect(failure.status).toBe(409);
    expect(failure.detail).toEqual({
      detail: { message: 'some selected package changes cannot be staged' },
    });
  });

  it('enables a rule only with the confirmation of the preview the operator saw', async () => {
    fetchMock.mockResolvedValue(json(200, { id: 3, enabled: true }));
    await enableRule(3, 'token.sig');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/backend/patch/remediation/rules/3/enable');
    expect(JSON.parse(init.body)).toEqual({ confirmation: 'token.sig' });
  });

  it('creates a rule from its definition alone', async () => {
    fetchMock.mockResolvedValue(json(201, { id: 1, enabled: false }));
    await createRule({
      name: 'kev',
      mode: 'dispatch',
      scope_kind: 'all',
      criteria: { kev_only: true },
    });
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({
      name: 'kev',
      mode: 'dispatch',
      scope_kind: 'all',
      criteria: { kev_only: true },
    });
  });

  it('encodes the finding in the waiting query', async () => {
    fetchMock.mockResolvedValue(json(200, {}));
    await getWaiting({ system_id: 7, finding_key: 'CVE-2023-4911', package: 'libc6', arch: 'amd64' });
    expect(fetchMock.mock.calls[0][0]).toBe(
      '/api/backend/patch/remediation/waiting?system_id=7&finding_key=CVE-2023-4911&package=libc6&arch=amd64',
    );
  });
});
