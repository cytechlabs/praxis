import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  describeKev,
  importFeedDocument,
  isEnrichmentSource,
  listHostCveMatches,
  listPatchAdvisories,
  type KevEntry,
  type KevStatus,
  type Prioritization,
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

const entry = (over: Partial<KevEntry> = {}): KevEntry => ({
  cve_id: 'CVE-2023-4911',
  vendor_project: 'GNU',
  product: 'glibc',
  vulnerability_name: 'GNU glibc Buffer Overflow Vulnerability',
  date_added: '2023-11-21T00:00:00',
  due_date: '2023-12-12T00:00:00',
  known_ransomware_use: 'Unknown',
  required_action: 'Apply updates per vendor instructions.',
  short_description: null,
  notes: null,
  cwes: ['CWE-122'],
  catalog_revision: '2026.11.30',
  origin: 'feed',
  first_seen_at: null,
  last_seen_at: null,
  removed_at: null,
  removed_reason: null,
  ...over,
});

function standing(
  status: KevStatus,
  over: Partial<Prioritization['kev']> = {},
): Prioritization {
  return {
    kev: {
      status,
      entries: status === 'listed' ? [entry()] : [],
      removed_entries: status === 'removed' ? [entry({ removed_at: 'x' })] : [],
      catalog: {
        known: status !== 'unknown',
        enabled: true,
        freshness: 'fresh',
        revision: '2026.11.30',
        released_at: null,
        last_success_at: null,
        offline: false,
      },
      ...over,
    },
  };
}

describe('KEV standing', () => {
  it('reads a current listing as a priority signal with its identifiers', () => {
    const view = describeKev(standing('listed'));
    expect(view?.label).toBe('Known exploited');
    expect(view?.tone).toBe('danger');
    expect(view?.detail).toContain('CVE-2023-4911');
    expect(view?.detail).not.toContain('ransomware');
  });

  it('mentions ransomware use only when the catalog says it is known', () => {
    const listed = standing('listed');
    listed.kev.entries = [entry({ known_ransomware_use: 'Known' })];
    expect(describeKev(listed)?.detail).toContain('ransomware');
  });

  it('never reads a stale catalog as a clean one', () => {
    const view = describeKev(
      standing('not_listed', {
        catalog: { ...standing('not_listed').kev.catalog, freshness: 'stale' },
      }),
    );
    expect(view?.label).toBe('Not on KEV');
    expect(view?.detail).toContain('stale');
  });

  it('separates delisted, not listed and unknown', () => {
    expect(describeKev(standing('removed'))?.label).toBe('Delisted from KEV');
    expect(describeKev(standing('not_listed'))?.label).toBe('Not on KEV');
    expect(describeKev(standing('unknown'))?.label).toBe('KEV unknown');
  });

  it('has nothing to say about an advisory with no CVE identifier or no data', () => {
    expect(describeKev(standing('no_cve_id'))).toBeNull();
    expect(describeKev(null)).toBeNull();
    expect(describeKev(undefined)).toBeNull();
  });
});

describe('enrichment requests', () => {
  it('identifies the enrichment sources', () => {
    expect(isEnrichmentSource('cisa_kev')).toBe(true);
    expect(isEnrichmentSource('cve_list_v5')).toBe(true);
    expect(isEnrichmentSource('debian_security')).toBe(false);
  });

  it('imports a document with a POST of the file text', async () => {
    fetchMock.mockResolvedValue(
      json(200, {
        source_kind: 'cisa_kev',
        status: 'success',
        run_id: 3,
        imported: 4,
        refreshed: 0,
        unchanged: 0,
        withdrawn: 0,
        errors: 0,
      }),
    );
    const out = await importFeedDocument('cisa_kev', '{"vulnerabilities":[]}');
    expect(out.imported).toBe(4);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/backend/patch/advisories/feeds/cisa_kev/import');
    expect(init.method).toBe('POST');
    expect(init.body).toBe('{"vulnerabilities":[]}');
  });

  it('surfaces the server reason when an import is refused', async () => {
    fetchMock.mockResolvedValue(
      json(422, { detail: 'catalog is older than the catalog already applied' }),
    );
    await expect(importFeedDocument('cisa_kev', '{}')).rejects.toThrow(/older/);
  });

  it('passes the KEV filter through only when it is set', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(json(200, [])));
    await listPatchAdvisories({ kev: true });
    await listPatchAdvisories({ kev: false });
    await listPatchAdvisories({});
    expect(fetchMock.mock.calls.map((c) => c[0])).toEqual([
      '/api/backend/patch/advisories?kev=true',
      '/api/backend/patch/advisories?kev=false',
      '/api/backend/patch/advisories',
    ]);
  });

  it('lists a host CVE matches with optional filters', async () => {
    fetchMock.mockImplementation(() => Promise.resolve(json(200, [])));
    await listHostCveMatches(7);
    await listHostCveMatches(7, { state: 'in_range', limit: 5 });
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/systems/7/cve-matches');
    expect(fetchMock.mock.calls[1][0]).toBe(
      '/api/backend/systems/7/cve-matches?state=in_range&limit=5',
    );
  });
});
