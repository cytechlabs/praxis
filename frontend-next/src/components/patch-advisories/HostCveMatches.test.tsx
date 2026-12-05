// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import HostCveMatches from './HostCveMatches';
import type { HostCveMatch } from '@/services/patchAdvisoryService';

const fetchMock = vi.fn();
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function match(over: Partial<HostCveMatch> = {}): HostCveMatch {
  return {
    id: 1,
    system_id: 7,
    cve_id: 'CVE-2023-4911',
    package_name: 'libc6',
    package_arch: 'amd64',
    installed_version: '2.36-9+deb12u1',
    state: 'in_range',
    reason: 'inside an affected range',
    record_revision: '2026-11-07T11:32:46.439Z',
    evaluated_at: '2026-12-01T00:00:00Z',
    pending_reassessment: null,
    record: { cve_id: 'CVE-2023-4911', state: 'published', title: 'glibc' },
    prioritization: null,
    evidence: {
      source: 'cve_list_v5',
      record: {
        cve_id: 'CVE-2023-4911',
        revision: '2026-11-07T11:32:46.439Z',
        date_updated: null,
        observed_at: null,
        assigner: 'redhat',
        origin: 'feed',
      },
      entries: [
        {
          state: 'in_range',
          reason: 'inside an affected range',
          identity: {
            level: 'package_name',
            credible: true,
            matched_on: 'source_name',
            matched_value: 'glibc',
          },
          comparison: {},
        },
      ],
      missing_evidence: ['the installed epoch is not recorded'],
      caveats: ['an upstream range does not account for backported fixes'],
      distribution: null,
    },
    ...over,
  };
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('HostCveMatches', () => {
  it('says plainly when nothing matches', async () => {
    fetchMock.mockResolvedValue(json(200, []));
    render(<HostCveMatches systemId={7} />);
    expect(
      await screen.findByText('No installed package matches a stored CVE record.'),
    ).toBeTruthy();
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/systems/7/cve-matches');
  });

  it('shows the state, the identity and what is missing or uncertain', async () => {
    fetchMock.mockResolvedValue(json(200, [match()]));
    render(<HostCveMatches systemId={7} />);
    const row = await screen.findByTestId('cve-match-CVE-2023-4911-libc6');
    expect(within(row).getByText('In affected range')).toBeTruthy();
    expect(within(row).getByText('2.36-9+deb12u1')).toBeTruthy();
    expect(screen.getByText(/matched the installed source package/)).toBeTruthy();
    expect(screen.getByText('the installed epoch is not recorded')).toBeTruthy();
    expect(screen.getByText(/does not account for backported fixes/)).toBeTruthy();
  });

  it('marks an unknown match and a match that awaits reassessment', async () => {
    fetchMock.mockResolvedValue(
      json(200, [
        match({
          state: 'unknown',
          reason: 'no credible installed-package identity match',
          pending_reassessment: 'the record was corrected after this evaluation',
        }),
      ]),
    );
    render(<HostCveMatches systemId={7} />);
    const row = await screen.findByTestId('cve-match-CVE-2023-4911-libc6');
    expect(within(row).getByText('Unknown')).toBeTruthy();
    expect(within(row).getByText('Pending reassessment')).toBeTruthy();
    expect(within(row).getByText(/corrected after this evaluation/)).toBeTruthy();
  });

  it('names the distribution verdict that supersedes the upstream result', async () => {
    const base = match().evidence;
    if (!base) throw new Error('the fixture match has no evidence');
    fetchMock.mockResolvedValue(
      json(200, [
        match({
          state: 'superseded',
          reason: 'a distribution verdict for this installed build takes precedence',
          evidence: {
            ...base,
            distribution: {
              authoritative: true,
              upstream_state: 'in_range',
              upstream_reason: 'inside an affected range',
              verdicts: [
                {
                  source_kind: 'debian_security',
                  source_advisory_id: 'CVE-2023-4911',
                  state: 'fixed',
                  required_version: '2.36-9+deb12u3',
                  installed_version: '2.36-9+deb12u4',
                },
              ],
            },
          },
        }),
      ]),
    );
    render(<HostCveMatches systemId={7} />);
    const row = await screen.findByTestId('cve-match-CVE-2023-4911-libc6');
    expect(within(row).getByText('Superseded by distribution verdict')).toBeTruthy();
    expect(screen.getByText(/Debian DSA CVE-2023-4911: fixed, fixed in 2.36-9\+deb12u3/)).toBeTruthy();
    expect(screen.getByText(/upstream result \(In affected range\)/)).toBeTruthy();
  });

  it('shows a load failure without hiding the rest of the page', async () => {
    fetchMock.mockResolvedValue(json(500, { detail: 'boom' }));
    render(<HostCveMatches systemId={7} />);
    await waitFor(() =>
      expect(screen.getByRole('alert').textContent).toContain('Could not load'),
    );
  });
});
