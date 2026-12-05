// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import FindingDetail from './FindingDetail';
import FindingsTable from './FindingsTable';
import CoveragePanel from './CoveragePanel';
import CveLookupBox from './CveLookupBox';
import { coverage, finding, potential } from './fixtures';

const push = vi.fn();
vi.mock('next/router', () => ({ useRouter: () => ({ push }) }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const fetchMock = vi.fn();
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

beforeEach(() => {
  fetchMock.mockReset();
  push.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('FindingDetail', () => {
  it('explains the ranking input by input and flags a missing one', () => {
    render(<FindingDetail finding={finding()} canReview={false} />);
    expect(screen.getByText(/Score 88/)).toBeTruthy();
    const severity = screen.getByTestId('score-severity');
    expect(within(severity).getByText('27/35')).toBeTruthy();
    const criticality = screen.getByTestId('score-criticality');
    expect(within(criticality).getByText('Missing')).toBeTruthy();
    expect(within(criticality).getByText(/Scored as production/)).toBeTruthy();
  });

  it('shows installed, candidate and fixed revisions, the advisory link and the backport', () => {
    render(<FindingDetail finding={finding()} canReview={false} />);
    expect(screen.getAllByText('2.36-9+deb12u1').length).toBeGreaterThan(0);
    expect(screen.getByText('2.36-9+deb12u4')).toBeTruthy();
    expect(screen.getByText('2.36-9+deb12u3')).toBeTruthy();
    expect(screen.getByText('Backport released')).toBeTruthy();
    expect(screen.getByRole('link', { name: 'DSA-5514-1' }).getAttribute('href')).toBe(
      '/patch-advisories/3',
    );
    expect(screen.getByRole('link', { name: 'CVE record' }).getAttribute('href')).toContain(
      'CVE-2023-4911',
    );
  });

  it('shows both Praxis observations with elapsed time, and a missing one as missing', () => {
    render(<FindingDetail finding={potential()} canReview={false} />);
    expect(screen.getByText('First detected on this host and CVE')).toBeTruthy();
    expect(screen.getByText('This package and architecture first detected')).toBeTruthy();
    expect(screen.getAllByText(/3 days ago/).length).toBe(2);
    expect(screen.getAllByText(/Not observed: no fresh listing/).length).toBeGreaterThan(0);
    expect(screen.getByText(/not the vendor's publication date/)).toBeTruthy();
  });

  it('separates remediation progress from the verdict and shows activation apart', () => {
    render(
      <FindingDetail
        finding={finding({
          verdict: 'fixed',
          remediation: { status: 'verified_fixed', reason: null, plan_id: 1 },
          activation: {
            installed: true,
            active: false,
            restart_outstanding: true,
            note: 'The fixed package is installed but is not active until the host restarts or reboots.',
          },
        })}
        canReview={false}
      />,
    );
    expect(screen.getByText('Verified fixed')).toBeTruthy();
    const activation = screen.getByTestId('activation');
    expect(activation.textContent).toContain('Installed: yes');
    expect(activation.textContent).toContain('Active: no');
    expect(activation.textContent).toContain('not active until');
    expect(screen.getByText(/never authorizes remediation/)).toBeTruthy();
  });

  it('labels host and CVE, package and episode timestamps apart', () => {
    const base = finding();
    render(
      <FindingDetail
        finding={finding({
          timeline: {
            ...base.timeline,
            episode: 2,
            episode_detail: {
              ...base.timeline.episode_detail,
              number: 2,
              started: { at: '2026-11-30T00:00:00', elapsed_seconds: 86400 },
            },
          },
        })}
        canReview={false}
      />,
    );
    expect(screen.getByText('First detected on this host and CVE')).toBeTruthy();
    expect(screen.getByText('This package and architecture first detected')).toBeTruthy();
    expect(screen.getByText('Fix first observed available (host and CVE)')).toBeTruthy();
    expect(screen.getByText('Fix first observed for this package')).toBeTruthy();
    expect(screen.getByText('Current episode (2) began')).toBeTruthy();
    expect(screen.getByText('Fix first observed in this episode')).toBeTruthy();
  });

  it('does not claim installed or active when the proof is missing', () => {
    render(
      <FindingDetail
        finding={finding({
          remediation: { status: 'verification_pending', reason: null, plan_id: 1 },
          activation: {
            installed: null,
            active: null,
            restart_outstanding: false,
            note: 'A completed update run does not show the fixed package is installed; collect this package again.',
          },
        })}
        canReview={false}
      />,
    );
    const activation = screen.getByTestId('activation');
    expect(activation.textContent).toContain('Installed: not proven by current evidence');
    expect(activation.textContent).not.toContain('Active:');
    expect(activation.textContent).toContain('does not show the fixed package is installed');
  });

  it('shows the match basis and uncertainty for a potential finding', () => {
    render(<FindingDetail finding={potential()} canReview={false} />);
    expect(screen.getByText(/widget \(package_name\)/)).toBeTruthy();
    expect(screen.getByText(/"from":"1.0.0"/)).toBeTruthy();
    expect(screen.getAllByText(/does not account for distribution backports/).length).toBeGreaterThan(0);
  });

  it('offers a review only to an operator who may write, and only for a potential match', () => {
    const { rerender } = render(<FindingDetail finding={potential()} canReview={false} />);
    expect(screen.queryByRole('button', { name: 'Record review' })).toBeNull();
    expect(screen.getByText(/needs the maintainer or admin role/)).toBeTruthy();
    rerender(<FindingDetail finding={finding()} canReview />);
    expect(screen.queryByRole('button', { name: 'Record review' })).toBeNull();
    rerender(<FindingDetail finding={potential()} canReview />);
    expect(screen.getByRole('button', { name: 'Record review' })).toBeTruthy();
  });

  it('requires a real reason and submits it scoped to the package', async () => {
    const onReviewed = vi.fn();
    fetchMock.mockResolvedValue(json(200, { review: { status: 'current' } }));
    render(<FindingDetail finding={potential()} canReview onReviewed={onReviewed} />);
    const button = screen.getByRole('button', { name: 'Record review' }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: 'The build vendors a patched copy of the library.' },
    });
    expect(button.disabled).toBe(false);
    fireEvent.change(screen.getByLabelText('Assessment'), {
      target: { value: 'likely_not_affected' },
    });
    fireEvent.click(button);
    await waitFor(() => expect(onReviewed).toHaveBeenCalled());
    expect(fetchMock.mock.calls[0][0]).toBe('/api/backend/systems/9/patch-findings/reviews');
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({
      finding_key: 'CVE-2099-0100',
      package_name: 'widget',
      package_arch: 'amd64',
      decision: 'likely_not_affected',
      reason: 'The build vendors a patched copy of the library.',
      evidence_basis: 'b'.repeat(64),
      previous_event_id: null,
    });
  });

  it('sends back the review the operator saw so a review recorded meanwhile is detected', async () => {
    fetchMock.mockResolvedValue(json(200, finding()));
    render(
      <FindingDetail
        finding={potential({
          review: { status: 'current', decision: 'likely_affected', reason: 'x'.repeat(12), event_id: 41 },
        })}
        canReview
      />,
    );
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: 'A sufficiently long reason.' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Record review' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(JSON.parse(fetchMock.mock.calls[0][1].body).previous_event_id).toBe(41);
  });

  it('shows a stale review request as refused and reloads what the operator should see', async () => {
    fetchMock.mockResolvedValue(json(409, { detail: 'the evidence changed after it was shown to you' }));
    const onReviewed = vi.fn();
    render(<FindingDetail finding={potential()} canReview onReviewed={onReviewed} />);
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: 'A sufficiently long reason.' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Record review' }));
    expect((await screen.findByRole('alert')).textContent).toContain('evidence changed');
    expect(onReviewed).toHaveBeenCalledTimes(1);
  });

  it('lists the review history with each decision and whether it applies to current evidence', () => {
    render(
      <FindingDetail
        finding={potential({
          review: {
            status: 'current',
            decision: 'needs_investigation',
            reason: 'Waiting on the vendor.',
            reviewed_by: 'bob',
            event_id: 2,
            history: [
              {
                id: 2,
                decision: 'needs_investigation',
                reason: 'Waiting on the vendor.',
                reviewed_by: 'bob',
                reviewed_at: '2026-12-01T00:00:00',
                evidence_basis: 'b',
                applies_now: true,
              },
              {
                id: 1,
                decision: 'likely_not_affected',
                reason: 'Patched vendored copy.',
                reviewed_by: 'alice',
                reviewed_at: '2026-11-30T00:00:00',
                evidence_basis: 'a',
                applies_now: false,
              },
            ],
          },
        })}
        canReview
      />,
    );
    const history = screen.getByTestId('review-history');
    expect(history.textContent).toContain('Patched vendored copy.');
    expect(history.textContent).toContain('earlier evidence');
    expect(history.textContent).toContain('applies to current evidence');
  });

  it('shows the repository evidence timestamp and source, and the confidence reasons', () => {
    render(<FindingDetail finding={finding()} canReview={false} />);
    const repo = screen.getByTestId('repository-evidence');
    expect(repo.textContent).toContain('candidate');
    expect(repo.textContent).toContain('observed');
    expect(repo.textContent).toContain('from listing');
    expect(screen.getByTestId('confidence-reasons').textContent).toContain(
      'missing input: criticality',
    );
  });

  it('marks a stale evaluation as not current with both sets of evidence', () => {
    render(
      <FindingDetail
        finding={finding({
          verdict: 'unknown',
          evaluated_verdict: 'fixed',
          evaluation: {
            ...finding().evaluation,
            current: false,
            reasons: ['the installed version changed from 2.36-9+deb12u4 to 2.36-9+deb12u1'],
            evaluated: { ...finding().evaluation.evaluated, verdict: 'fixed', installed_version: '2.36-9+deb12u4' },
          },
        })}
        canReview={false}
      />,
    );
    const stale = screen.getByTestId('evaluation-stale');
    expect(stale.textContent).toContain('no longer matches current evidence');
    expect(stale.textContent).toContain('Last evaluated as fixed');
    expect(stale.textContent).toContain('installed version changed');
    expect(stale.textContent).toContain('2.36-9+deb12u4');
  });

  it('reports a refused review without pretending it was recorded', async () => {
    fetchMock.mockResolvedValue(json(409, { detail: 'only a potential match can be reviewed' }));
    const onReviewed = vi.fn();
    render(<FindingDetail finding={potential()} canReview onReviewed={onReviewed} />);
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: 'A sufficiently long reason.' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Record review' }));
    expect((await screen.findByRole('alert')).textContent).toContain(
      'only a potential match can be reviewed',
    );
    // The finding moved on, so the view reloads to show what is true now; the
    // refusal itself stays visible.
    expect(onReviewed).toHaveBeenCalledTimes(1);
  });

  it('shows a reopened review as history that no longer applies', () => {
    render(
      <FindingDetail
        finding={potential({
          review: {
            status: 'reopened',
            decision: 'likely_not_affected',
            reason: 'vendored patched copy',
            reviewed_by: 'alice',
            reviewed_at: '2026-11-30T00:00:00',
            reopened_because: ['the installed package'],
            note: 'The evidence changed after this review. It is shown for history and no longer applies.',
          },
        })}
        canReview
      />,
    );
    const status = screen.getByTestId('review-status');
    expect(status.textContent).toContain('Reopened');
    expect(status.textContent).toContain('no longer applies');
    expect(status.textContent).toContain('the installed package');
  });
});

describe('FindingsTable', () => {
  it('keeps the verdict and the next action in separate columns with the reason', () => {
    render(<FindingsTable findings={[finding()]} canReview={false} />);
    const row = screen.getByTestId('finding-7|CVE-2023-4911|libc6|amd64');
    expect(within(row).getByText('Confirmed affected')).toBeTruthy();
    expect(within(row).getByText('Update available')).toBeTruthy();
    expect(within(row).getByText(/meets the vendor fix/)).toBeTruthy();
    expect(within(row).getByText('Known exploited')).toBeTruthy();
    expect(within(row).getByText(/Urgent 88/)).toBeTruthy();
    expect(within(row).getByText('incomplete inputs')).toBeTruthy();
  });

  it('says a row is not current when its evaluation no longer matches the evidence', () => {
    const stale = finding({
      verdict: 'unknown',
      evaluated_verdict: 'fixed',
      evaluation: { ...finding().evaluation, current: false, reasons: ['x'] },
    });
    render(<FindingsTable findings={[stale]} canReview={false} />);
    expect(screen.getByTestId(`not-current-${stale.id}`).textContent).toContain(
      'Last evaluated as fixed',
    );
  });

  it('numbers ranked rows from the page offset and leaves an unranked one unnumbered', () => {
    render(<FindingsTable findings={[finding(), potential()]} firstRank={51} canReview={false} />);
    const rows = screen.getAllByRole('row');
    expect(within(rows[1]).getByText('51')).toBeTruthy();
    expect(screen.getByText('not ranked')).toBeTruthy();
  });

  it('opens the full evidence on demand and links the CVE to its lookup', () => {
    render(<FindingsTable findings={[finding()]} canReview={false} />);
    expect(screen.queryByTestId('finding-detail-7|CVE-2023-4911|libc6|amd64')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Show evidence for CVE-2023-4911/ }));
    expect(screen.getByTestId('finding-detail-7|CVE-2023-4911|libc6|amd64')).toBeTruthy();
    expect(screen.getAllByRole('link', { name: 'CVE-2023-4911' })[0].getAttribute('href')).toBe(
      '/patch-priorities/cve/CVE-2023-4911',
    );
  });

  it('says so when nothing matches rather than showing an empty table', () => {
    render(<FindingsTable findings={[]} canReview={false} />);
    expect(screen.getByText('No findings match.')).toBeTruthy();
  });
});

describe('CoveragePanel', () => {
  it('states incomplete coverage, unassessed hosts, stale inventory and a never-refreshed feed', () => {
    render(<CoveragePanel coverage={coverage()} />);
    expect(screen.getByText('Incomplete')).toBeTruthy();
    expect(within(screen.getByTestId('cov-assessed')).getByText('7 of 10')).toBeTruthy();
    expect(within(screen.getByTestId('cov-unassessed')).getByText('3')).toBeTruthy();
    expect(within(screen.getByTestId('cov-stale')).getByText('2')).toBeTruthy();
    expect(within(screen.getByTestId('cov-missing')).getByText('2')).toBeTruthy();
    expect(within(screen.getByTestId('cov-feed')).getByText('never')).toBeTruthy();
    expect(screen.getByText(/debian bookworm/)).toBeTruthy();
    expect(screen.getByText(/unknown, not clear/)).toBeTruthy();
  });

  it('reports complete coverage only when the backend says so', () => {
    render(<CoveragePanel coverage={coverage({ complete: true })} />);
    expect(screen.getByText('Complete')).toBeTruthy();
  });
});

describe('CveLookupBox', () => {
  it('opens the bookmarkable page for a valid identifier, normalized', () => {
    render(<CveLookupBox />);
    fireEvent.change(screen.getByLabelText('CVE identifier'), {
      target: { value: ' cve-2023-4911 ' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
    expect(push).toHaveBeenCalledWith('/patch-priorities/cve/CVE-2023-4911');
  });

  it('refuses anything that is not an exact CVE identifier without navigating', () => {
    render(<CveLookupBox />);
    fireEvent.change(screen.getByLabelText('CVE identifier'), { target: { value: 'glibc' } });
    fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
    expect(screen.getByRole('alert').textContent).toContain('full CVE identifier');
    expect(push).not.toHaveBeenCalled();
  });
});
