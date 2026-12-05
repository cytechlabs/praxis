// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import RepositoryUpdates, { PAGE_SIZE } from './RepositoryUpdates';
import type {
  ApplicationMapping,
  ObservedOrigin,
  TrustedOrigin,
  UpdateCandidate,
} from '@/services/thirdPartyUpdateService';

const fetchMock = vi.fn();

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function candidate(over: Partial<UpdateCandidate> = {}): UpdateCandidate {
  return {
    system_id: 1,
    hostname: 'web-1',
    name: 'vendor-app',
    architecture: 'amd64',
    package_manager: 'apt',
    installed_version: '1.0.0',
    installed_origin: { repository: null, evidence: null, state: 'unknown' },
    offered_version: '1.0.4',
    update_type: 'normal',
    origin: {
      repository: 'https://repo.example.com/apt',
      channel: 'stable/main',
      priority: 500,
      sources: [{ repo: 'https://repo.example.com/apt', channel: 'stable/main' }],
      sources_complete: true,
      trust: 'trusted',
      trust_id: 1,
      trust_label: 'Vendor',
      trust_reason: null,
      accepts_installed_origin_change: false,
    },
    observed_at: '2026-11-30T10:00:00Z',
    listing_state: 'fresh',
    metadata: { state: 'fresh', detail: null },
    held: false,
    pinned: false,
    application: null,
    fix_claim: { claimed: false, basis: 'update_availability_only' },
    governed: true,
    path: 'repository',
    eligible: true,
    blockers: [],
    strict_blockers: [],
    ...over,
  };
}

const observed: ObservedOrigin = {
  package_manager: 'apt',
  repository: 'https://repo.example.com/apt',
  channel: 'stable',
  system_count: 2,
  package_count: 1,
  trust: 'untrusted',
  trust_id: null,
  trust_reason: 'the repository is not a trusted origin',
  suggested_by_mapping: 'vendor-app',
};

const trusted: TrustedOrigin = {
  id: 9,
  label: 'Vendor',
  package_manager: 'apt',
  origin: 'https://repo.example.com/apt',
  channels: [],
  enabled: true,
  allow_installed_origin_change: false,
  notes: null,
  created_at: '2026-11-01T00:00:00Z',
  updated_at: '2026-11-01T00:00:00Z',
};

const mapping: ApplicationMapping = {
  id: 'vendor-app',
  product: 'Vendor App',
  vendor: 'Vendor',
  editions: [{ id: 'std', name: 'Standard', packages: [{ manager: 'apt', name: 'vendor-app' }] }],
  installation_types: { supported: ['package'], unsupported: ['container'] },
  trusted_origins: [],
  version: { scheme: 'dotted-numeric', supported_range: { min: '1.0.0', max_exclusive: '3.0.0' } },
  fix_sources: [],
  upgrade_constraints: { downgrade: 'forbidden', major_upgrade: 'guided_only', required_stops: [], reference: null },
  running_version_evidence: [],
  capabilities: {
    detection: { status: 'supported', reason: null },
    guided_upgrade: { status: 'partial', reason: 'Majors are operator led.' },
    package_update: { status: 'supported', reason: null },
    verification: { status: 'unsupported', reason: 'No evidence collected.' },
  },
};

function route(
  over: { candidates?: UpdateCandidate[]; trusted?: TrustedOrigin[]; total?: number } = {},
) {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    const requested = String(url);
    if (init?.method === 'POST' || init?.method === 'PATCH' || init?.method === 'DELETE') {
      return json(200, trusted);
    }
    if (requested.includes('/candidates')) {
      const query = new URL(requested, 'http://x').searchParams;
      const offset = Number(query.get('offset') ?? 0);
      const limit = Number(query.get('limit') ?? 100);
      if (over.total !== undefined) {
        // A fleet-sized result: page through it the way the API does.
        const count = Math.max(0, Math.min(limit, over.total - offset));
        const items = Array.from({ length: count }, (_, i) =>
          candidate({ name: `pkg-${offset + i + 1}`, system_id: offset + i + 1 }),
        );
        return json(200, { items, total: over.total, limit, offset });
      }
      const items = over.candidates ?? [candidate()];
      return json(200, { items, total: items.length, limit, offset });
    }
    if (requested.includes('/origins/observed')) return json(200, [observed]);
    if (requested.includes('/origins/trusted')) return json(200, over.trusted ?? []);
    if (requested.includes('/mappings')) return json(200, [mapping]);
    return json(404, {});
  });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('RepositoryUpdates', () => {
  it('shows installed and offered revisions, repository, channel, observation and holds', async () => {
    route({ candidates: [candidate({ held: true, pinned: true })] });
    render(<RepositoryUpdates isAdmin={false} />);
    const row = await screen.findByTestId('candidate-row');
    expect(within(row).getByText('1.0.0')).toBeTruthy();
    expect(within(row).getByText('1.0.4')).toBeTruthy();
    expect(within(row).getByText('https://repo.example.com/apt')).toBeTruthy();
    expect(within(row).getByText('Channel stable/main')).toBeTruthy();
    expect(within(row).getByText('Held')).toBeTruthy();
    expect(within(row).getByText('Pinned')).toBeTruthy();
    expect(within(row).getByText('Metadata current')).toBeTruthy();
    expect(within(row).getByText('Update only, no fix claimed')).toBeTruthy();
  });

  it('shows an ordinary update as unaffected, with what the policy would say', async () => {
    route({
      candidates: [
        candidate({
          governed: false,
          path: 'ordinary',
          eligible: true,
          blockers: [],
          strict_blockers: [{ code: 'untrusted_origin', message: 'the repository is not a trusted origin' }],
        }),
      ],
    });
    render(<RepositoryUpdates isAdmin={false} />);
    const row = await screen.findByTestId('candidate-row');
    expect(within(row).getByText('Ordinary update')).toBeTruthy();
    expect(within(row).queryByText('Blocked')).toBeNull();
    expect(within(row).queryByText('Can be selected')).toBeNull();
    expect(within(row).getByTestId('review-note').textContent).toContain(
      'the repository is not a trusted origin',
    );
  });

  it('says when other sources offer the same version', async () => {
    route({
      candidates: [
        candidate({
          origin: {
            ...candidate().origin,
            sources: [
              { repo: 'https://repo.example.com/apt', channel: 'stable/main' },
              { repo: 'http://archive.example.com/debian', channel: 'jammy/main' },
            ],
          },
        }),
      ],
    });
    render(<RepositoryUpdates isAdmin={false} />);
    const row = await screen.findByTestId('candidate-row');
    expect(within(row).getByTestId('several-sources').textContent).toBe(
      'Also offered by 1 other source',
    );
  });

  it('explains a blocked candidate and stale metadata', async () => {
    route({
      candidates: [
        candidate({
          eligible: false,
          blockers: [{ code: 'stale_metadata', message: 'the listing is older than 72 hours' }],
          metadata: { state: 'stale', detail: 'the listing is older than 72 hours' },
          origin: {
            repository: null,
            channel: null,
            priority: null,
            sources: [],
            sources_complete: null,
            trust: 'unknown',
            trust_id: null,
            trust_label: null,
            trust_reason: 'unknown',
            accepts_installed_origin_change: false,
          },
        }),
      ],
    });
    render(<RepositoryUpdates isAdmin />);
    const row = await screen.findByTestId('candidate-row');
    expect(within(row).getByText('Blocked')).toBeTruthy();
    expect(within(row).getAllByText('the listing is older than 72 hours').length).toBeGreaterThan(0);
    expect(within(row).getByText('Not reported')).toBeTruthy();
    expect(within(row).getByText('Metadata stale')).toBeTruthy();
    expect(within(row).getByText('Repository unknown')).toBeTruthy();
  });

  it('reports each mapping capability separately with its reason', async () => {
    route();
    render(<RepositoryUpdates isAdmin={false} />);
    const card = await screen.findByTestId('mapping-vendor-app');
    for (const label of ['Detection', 'Guided upgrade', 'Package update', 'Verification']) {
      expect(within(card).getByText(label)).toBeTruthy();
    }
    expect(within(card).getByText('Majors are operator led.')).toBeTruthy();
    expect(within(card).getByText('No evidence collected.')).toBeTruthy();
  });

  it('lets only an administrator trust an observed repository', async () => {
    route();
    const { unmount } = render(<RepositoryUpdates isAdmin={false} />);
    const button = await screen.findByRole('button', { name: 'Trust repository' });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    unmount();

    route();
    render(<RepositoryUpdates isAdmin />);
    fireEvent.click(await screen.findByRole('button', { name: 'Trust repository' }));
    await waitFor(() => {
      const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
      if (!post) throw new Error('no POST request yet');
      expect(JSON.parse(post[1].body)).toEqual({
        label: 'https://repo.example.com/apt',
        package_manager: 'apt',
        origin: 'https://repo.example.com/apt',
      });
    });
  });

  it('disables and removes a trusted repository through the API', async () => {
    route({ trusted: [trusted] });
    render(<RepositoryUpdates isAdmin />);
    fireEvent.click(await screen.findByRole('button', { name: 'Disable' }));
    await waitFor(() => {
      const patch = fetchMock.mock.calls.find(([, init]) => init?.method === 'PATCH');
      if (!patch) throw new Error('no PATCH request yet');
      expect(patch[0]).toBe('/api/backend/third-party-updates/origins/trusted/9');
      expect(JSON.parse(patch[1].body)).toEqual({ enabled: false });
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(true);
    });
  });

  it('shows where the installed revision came from, apart from the offered repository', async () => {
    route({
      candidates: [
        candidate({
          installed_origin: {
            repository: 'distro-base',
            evidence: 'dnf_from_repo',
            state: 'different',
          },
        }),
        candidate({ name: 'second', system_id: 2 }),
      ],
    });
    render(<RepositoryUpdates isAdmin={false} />);
    const rows = await screen.findAllByTestId('candidate-row');
    expect(within(rows[0]).getByText('From distro-base')).toBeTruthy();
    expect(within(rows[0]).getByText('Installed from a different repository')).toBeTruthy();
    // No record is shown as unknown, never as the offered repository.
    expect(within(rows[1]).getByText('Installed origin not recorded')).toBeTruthy();
    expect(within(rows[1]).queryByText(/^From /)).toBeNull();
  });

  it('pages through more results than one page holds', async () => {
    route({ total: PAGE_SIZE * 2 + 20 });
    render(<RepositoryUpdates isAdmin={false} />);
    expect(await screen.findByText('pkg-1')).toBeTruthy();
    expect(screen.getAllByTestId('candidate-row')).toHaveLength(PAGE_SIZE);
    expect(screen.getByText('Page 1 of 3')).toBeTruthy();
    const previous = screen.getByRole('button', { name: /Previous/ }) as HTMLButtonElement;
    expect(previous.disabled).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: /Next/ }));
    expect(await screen.findByText(`pkg-${PAGE_SIZE + 1}`)).toBeTruthy();
    expect(screen.getByText('Page 2 of 3')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /Next/ }));
    expect(await screen.findByText(`pkg-${PAGE_SIZE * 2 + 1}`)).toBeTruthy();
    expect(screen.getAllByTestId('candidate-row')).toHaveLength(20);
    expect((screen.getByRole('button', { name: /Next/ }) as HTMLButtonElement).disabled).toBe(true);

    const offsets = fetchMock.mock.calls
      .map(([url]) => String(url))
      .filter((url) => url.includes('/candidates'))
      .map((url) => new URL(url, 'http://x').searchParams.get('offset'));
    expect(offsets).toEqual(['0', String(PAGE_SIZE), String(PAGE_SIZE * 2)]);

    fireEvent.click(screen.getByRole('button', { name: /Previous/ }));
    expect(await screen.findByText(`pkg-${PAGE_SIZE + 1}`)).toBeTruthy();
    expect(screen.getByText('Page 2 of 3')).toBeTruthy();
  });

  it('returns to the first page when the filter changes', async () => {
    route({ total: PAGE_SIZE + 5 });
    render(<RepositoryUpdates isAdmin={false} />);
    await screen.findByText('pkg-1');
    fireEvent.click(screen.getByRole('button', { name: /Next/ }));
    await screen.findByText(`pkg-${PAGE_SIZE + 1}`);
    fireEvent.click(screen.getByLabelText(/Only trusted repositories and mapped applications/));
    const lastCandidates = () => {
      const calls = fetchMock.mock.calls
        .map(([url]) => String(url))
        .filter((url) => url.includes('/candidates'));
      return new URL(calls[calls.length - 1], 'http://x').searchParams;
    };
    await waitFor(() => expect(lastCandidates().get('governed_only')).toBe('true'));
    expect(lastCandidates().get('offset')).toBe('0');
    await waitFor(() => expect(screen.getByText('Page 1 of 2')).toBeTruthy());
  });

  it('lets only an administrator accept an installed origin change', async () => {
    route({ trusted: [trusted] });
    render(<RepositoryUpdates isAdmin />);
    expect(await screen.findByText('Installed origin must match')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Accept origin change' }));
    await waitFor(() => {
      const patch = fetchMock.mock.calls.find(([, init]) => init?.method === 'PATCH');
      if (!patch) throw new Error('no PATCH request yet');
      expect(JSON.parse(patch[1].body)).toEqual({ allow_installed_origin_change: true });
    });
  });

  it('shows the load failure with a retry', async () => {
    fetchMock.mockResolvedValue(json(500, { detail: 'boom' }));
    render(<RepositoryUpdates isAdmin={false} />);
    expect(await screen.findByText('Could not load repository updates')).toBeTruthy();
  });
});
