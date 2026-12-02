// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import AdvisoryAssessmentSummary from './AdvisoryAssessmentSummary';
import type { AssessmentSummary } from '@/services/patchAdvisoryService';

const fetchMock = vi.fn();
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function summary(over: Partial<AssessmentSummary> = {}): AssessmentSummary {
  return {
    hosts_total: 20,
    hosts_assessed: 15,
    hosts_affected: 4,
    hosts_unknown: 3,
    findings: { applicable: 9, fixed: 40, not_applicable: 12, unknown: 5 },
    awaiting_vendor_fix: 6,
    coverage_ratio: 0.75,
    last_assessment_at: '2026-11-01T10:00:00Z',
    feeds: [
      {
        source_kind: 'debian_security',
        label: 'Debian security',
        enabled: true,
        freshness_state: 'fresh',
        last_success_at: '2026-11-01T09:00:00Z',
        next_expected_at: null,
        offline: false,
      },
      {
        source_kind: 'ubuntu_usn',
        label: 'Ubuntu USN',
        enabled: true,
        freshness_state: 'stale',
        last_success_at: '2026-10-01T09:00:00Z',
        next_expected_at: null,
        offline: false,
      },
    ],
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

describe('AdvisoryAssessmentSummary', () => {
  it('renders affected, assessed, coverage, awaiting, and unknown numbers', () => {
    render(<AdvisoryAssessmentSummary summary={summary()} />);
    const root = screen.getByTestId('advisory-assessment-summary');
    expect(within(root).getByText('Hosts affected').nextSibling?.textContent).toBe('4');
    expect(within(root).getByText('Hosts assessed').nextSibling?.textContent).toBe(
      '15 / 20',
    );
    expect(within(root).getByText('Coverage 75%')).toBeTruthy();
    expect(within(root).getByText('Awaiting vendor fix').nextSibling?.textContent).toBe('6');
    expect(within(root).getByText('Unknown').nextSibling?.textContent).toBe('3');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('says there is no assessment yet and shows unavailable coverage', () => {
    render(
      <AdvisoryAssessmentSummary
        summary={summary({
          last_assessment_at: null,
          coverage_ratio: null,
          hosts_assessed: 0,
          hosts_affected: 0,
        })}
      />,
    );
    expect(screen.getByText('No assessment yet')).toBeTruthy();
    expect(screen.getByText('Coverage n/a')).toBeTruthy();
  });

  it('shows a stale feed line distinct from a fresh one', () => {
    render(<AdvisoryAssessmentSummary summary={summary()} />);
    const stale = screen.getByTestId('assessment-feed-ubuntu_usn');
    expect(within(stale).getByText('Stale')).toBeTruthy();
    const fresh = screen.getByTestId('assessment-feed-debian_security');
    expect(within(fresh).getByText('Fresh')).toBeTruthy();
    expect(within(fresh).queryByText('Stale')).toBeNull();
  });

  it('reports applicable findings whose CVE the KEV catalog lists', () => {
    const catalog = {
      known: true,
      enabled: true,
      freshness: 'fresh' as const,
      revision: '2026.11.30',
      released_at: null,
      last_success_at: null,
      offline: false,
    };
    render(
      <AdvisoryAssessmentSummary
        summary={summary({ kev: { findings: 3, hosts: 2, catalog } })}
      />,
    );
    const kev = screen.getByTestId('assessment-kev');
    expect(kev.textContent).toContain('3 applicable findings on 2 hosts');
    expect(kev.textContent).not.toContain('stale');
  });

  it('says exploitation status is unknown before a catalog is loaded, and flags a stale one', () => {
    const catalog = {
      known: false,
      enabled: false,
      freshness: 'disabled' as const,
      revision: null,
      released_at: null,
      last_success_at: null,
      offline: false,
    };
    const { rerender } = render(
      <AdvisoryAssessmentSummary
        summary={summary({ kev: { findings: 0, hosts: 0, catalog } })}
      />,
    );
    expect(screen.getByTestId('assessment-kev').textContent).toContain(
      'exploitation status is unknown',
    );
    rerender(
      <AdvisoryAssessmentSummary
        summary={summary({
          kev: {
            findings: 1,
            hosts: 1,
            catalog: { ...catalog, known: true, freshness: 'stale' },
          },
        })}
      />,
    );
    const kev = screen.getByTestId('assessment-kev');
    expect(kev.textContent).toContain('1 applicable finding on 1 host');
    expect(kev.textContent).toContain('catalog is stale');
  });

  it('fetches when no summary is supplied', async () => {
    fetchMock.mockImplementation(async () =>
      json(200, summary({ hosts_affected: 11 })),
    );
    render(<AdvisoryAssessmentSummary />);
    expect(screen.getByText('Loading assessment')).toBeTruthy();
    await waitFor(() => expect(screen.getByText('11')).toBeTruthy());
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/patch/advisories/assessment');
  });

  it('shows the error message when the fetch fails', async () => {
    fetchMock.mockImplementation(async () =>
      json(500, { detail: 'assessment unavailable' }),
    );
    render(<AdvisoryAssessmentSummary />);
    await waitFor(() =>
      expect(screen.getByRole('alert').textContent).toContain('assessment unavailable'),
    );
  });
});
