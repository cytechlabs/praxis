// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { toast } from 'sonner';
import FindingDetail from './FindingDetail';
import { finding, potential } from './fixtures';
import { PatchFindingApiError, reviewPotentialMatch } from '@/services/patchFindingService';

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock('@/components/patch-remediation/WhyWaiting', () => ({
  default: ({ packageName, arch }: { packageName: string; arch: string }) => (
    <div data-testid="why-waiting-stub">{`${packageName}/${arch}`}</div>
  ),
}));
vi.mock('@/context/TimestampPreferencesContext', () => ({
  FormattedTimestamp: ({ value }: { value: string }) => <time>{value}</time>,
}));
vi.mock('@/services/patchFindingService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchFindingService')>(
    '@/services/patchFindingService',
  );
  return { ...actual, reviewPotentialMatch: vi.fn() };
});

const review = vi.mocked(reviewPotentialMatch);
const section = (name: string) => screen.getByRole('region', { name });
const text = (name: string) => section(name).textContent ?? '';

beforeEach(() => {
  review.mockReset();
  vi.mocked(toast.success).mockReset();
});
afterEach(cleanup);

describe('FindingDetail sections', () => {
  it('shows ranking inputs, evidence, links, timeline and remediation of a confirmed finding', () => {
    render(<FindingDetail finding={finding()} canReview={false} />);
    expect(screen.getByTestId('confidence-reasons').textContent).toContain('missing input');
    expect(within(screen.getByTestId('score-criticality')).getByText('Missing')).toBeTruthy();
    expect(within(screen.getByTestId('score-severity')).queryByText('Missing')).toBeNull();
    expect(text('Evidence')).toContain('libc6 (amd64)');
    expect(text('Evidence')).toContain('Backport released');
    expect(text('Evidence')).toContain('(catalog fresh)');
    expect(screen.getByTestId('repository-evidence').textContent).toContain('from listing');
    expect(screen.getByRole('link', { name: 'CVE record' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'DSA-5514-1' }).getAttribute('href')).toBe(
      '/patch-advisories/3',
    );
    expect(text('Timeline')).toContain(': 2.36-9+deb12u4');
    expect(text('Timeline')).not.toContain('Current episode');
    expect(screen.getByTestId('activation').textContent).toContain('Installed: no');
    expect(screen.getByTestId('why-waiting-stub').textContent).toBe('libc6/amd64');
    expect(screen.queryByRole('region', { name: 'Review' })).toBeNull();
    expect(screen.queryByTestId('evaluation-stale')).toBeNull();
  });

  it('keeps a stale evaluation, missing evidence and a returned episode visible', () => {
    const base = finding();
    const stale = finding({
      evaluation: {
        ...base.evaluation,
        current: false,
        reasons: ['the inventory changed'],
        current_evidence: { ...base.evaluation.current_evidence, installed_version: null, fixed_version: null },
      },
      missing_evidence: ['no fresh listing'],
      vendor: base.vendor && { ...base.vendor, superseded: true },
      backport_released: false,
      evidence: {
        ...base.evidence,
        installed: { ...base.evidence.installed, observed_at: null },
        repository: { state: null, reason: 'listing expired', observed_at: null, candidate_version: null, source: null },
      },
      links: { cve: null },
      advisories: [],
      last_change_at: null,
      timeline: {
        ...base.timeline,
        episode: 2,
        fix_first_available: { at: null, elapsed_seconds: null, missing: 'never offered', package: 'libc-bin' },
      },
      remediation: { status: 'none', reason: 'nothing planned', plan_id: null },
    });
    render(<FindingDetail finding={stale} canReview={false} />);
    const banner = screen.getByTestId('evaluation-stale').textContent ?? '';
    expect(banner).toContain('the inventory changed');
    expect(banner).toContain('Current installed versionunknown');
    expect(banner).toContain('Current fixed versionnone');
    expect(screen.getByTestId('repository-evidence').textContent).toBe('unknown: listing expired');
    expect(text('Evidence')).toContain('Pending reassessment');
    expect(text('Evidence')).toContain('Last changedunknown');
    expect(screen.queryByRole('link', { name: 'CVE record' })).toBeNull();
    expect(text('Missing evidence')).toContain('no fresh listing');
    expect(text('Timeline')).toContain('Current episode (2) began');
    expect(text('Timeline')).toContain('Not observed: never offered');
    expect(text('Timeline')).toContain('(libc-bin)');
    expect(text('Remediation')).toContain('nothing planned');
  });

  it.each([
    [true, null, 'Active: not reported.'],
    [true, true, 'Active: yes.'],
    [true, false, 'Active: no.'],
    [null, null, 'Installed: not proven by current evidence.'],
  ])('reports activation installed=%s active=%s', (installed, active, expected) => {
    const withActivation = finding({ activation: { installed, active, restart_outstanding: null, note: 'noted' } });
    render(<FindingDetail finding={withActivation} canReview={false} />);
    expect(screen.getByTestId('activation').textContent).toContain(expected);
    expect(screen.getByTestId('activation').textContent).toContain('noted');
  });

  it('does not rank a closed finding', () => {
    render(<FindingDetail finding={finding({ priority: null, verdict: 'not_applicable' })} canReview={false} />);
    expect(text('Why it is ranked here')).toContain('Closed findings are not ranked. This one is not applicable.');
    expect(screen.queryByTestId('why-waiting-stub')).toBeNull();
  });

  it('explains a potential match and refuses review without the role', () => {
    render(<FindingDetail finding={potential()} canReview={false} />);
    expect(text('Why this is only potential')).toContain('widget (package_name)');
    expect(text('Why this is only potential')).toContain('"from":"1.0.0"');
    expect(text('Review')).toContain('needs the maintainer or admin role');
    expect(screen.queryByTestId('review-status')).toBeNull();
  });

  it('shows a reopened review with what changed and the earlier history', () => {
    const base = potential();
    const entry = {
      id: 1,
      decision: 'likely_affected' as const,
      reason: 'first look',
      reviewed_by: null,
      reviewed_at: '2026-11-01T00:00:00',
      evidence_basis: 'a',
      applies_now: false,
    };
    const reopened = potential({
      potential: base.potential && { ...base.potential, matched_value: null, identity_level: null, affected_ranges: [] },
      review: {
        status: 'reopened',
        decision: 'likely_affected',
        reason: 'first look',
        note: 'Look again.',
        reopened_because: ['package', 'record'],
        history: [entry, { ...entry, id: 2, reviewed_by: 'ops', applies_now: true }],
      },
    });
    render(<FindingDetail finding={reopened} canReview={false} />);
    expect(text('Why this is only potential')).toContain('no range reported');
    const status = screen.getByTestId('review-status').textContent ?? '';
    expect(status).toContain('Reopened');
    expect(status).toContain('by unknown: first look Look again. Changed: package, record.');
    const history = screen.getByTestId('review-history').textContent ?? '';
    expect(history).toContain('Review history (2)');
    expect(history).toContain('(earlier evidence)');
    expect(history).toContain('(applies to current evidence)');
  });

  const writeReview = () => {
    fireEvent.change(screen.getByLabelText('Reason (10 to 1000 characters)'), {
      target: { value: '  Waiting for the vendor.  ' },
    });
    fireEvent.change(screen.getByLabelText('Assessment'), { target: { value: 'likely_affected' } });
    fireEvent.click(screen.getByRole('button', { name: 'Record review' }));
  };

  it('records a review against the shown evidence and asks for a reload', async () => {
    review.mockResolvedValue({} as Awaited<ReturnType<typeof reviewPotentialMatch>>);
    const onReviewed = vi.fn();
    render(<FindingDetail finding={potential()} canReview onReviewed={onReviewed} />);
    writeReview();
    await waitFor(() => expect(onReviewed).toHaveBeenCalledTimes(1));
    expect(review).toHaveBeenCalledWith(9, expect.objectContaining({
      decision: 'likely_affected',
      reason: 'Waiting for the vendor.',
      package_name: 'widget',
      previous_event_id: null,
    }));
    expect(toast.success).toHaveBeenCalled();
    expect((screen.getByLabelText('Reason (10 to 1000 characters)') as HTMLTextAreaElement).value).toBe('');
  });

  it.each([
    [409, 1],
    [403, 0],
  ])('keeps the text after a %s refusal and reloads %s time(s)', async (status, reloads) => {
    review.mockRejectedValue(new PatchFindingApiError(status, 'refused here'));
    const onReviewed = vi.fn();
    render(<FindingDetail finding={potential()} canReview onReviewed={onReviewed} />);
    writeReview();
    expect((await screen.findByRole('alert')).textContent).toBe('refused here');
    expect(onReviewed).toHaveBeenCalledTimes(reloads);
    expect((screen.getByLabelText('Reason (10 to 1000 characters)') as HTMLTextAreaElement).value).toContain('Waiting');
  });
});
