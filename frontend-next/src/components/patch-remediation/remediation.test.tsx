// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import RemediationPanel from './RemediationPanel';
import WhyWaiting from './WhyWaiting';
import FindingDetail from '@/components/patch-findings/FindingDetail';
import { finding } from '@/components/patch-findings/fixtures';
import type { Proposal, WaitingDetail } from '@/services/patchRemediationService';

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

function proposal(over: Partial<Proposal> = {}): Proposal {
  return {
    system_id: 7,
    hostname: 'web-1',
    environment: 'production',
    package_name: 'libc6',
    installed_version: '2.36-9+deb12u1',
    candidate_version: '2.36-9+deb12u3',
    state: 'proposable',
    blocking: [],
    cves: [
      {
        cve_id: 'CVE-2023-4911',
        finding_key: 'CVE-2023-4911',
        finding_ids: ['7|CVE-2023-4911|libc6|amd64'],
        advisory_ids: [1],
        severity: 'high',
        fixed_version: '2.36-9+deb12u3',
        known_exploited: true,
        priority: 90,
        expected: 'fixed',
        reason: null,
      },
      {
        cve_id: 'CVE-2099-0002',
        finding_key: 'CVE-2099-0002',
        finding_ids: ['7|CVE-2099-0002|libc6|amd64'],
        advisory_ids: [2],
        severity: 'medium',
        fixed_version: '2.36-9+deb12u9',
        known_exploited: false,
        priority: 40,
        expected: 'remains',
        reason: 'the candidate 2.36-9+deb12u3 is below the fixed version 2.36-9+deb12u9',
      },
    ],
    addressed_count: 1,
    remaining_count: 1,
    policy: { id: 1 },
    item: null,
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

describe('RemediationPanel', () => {
  it('states which CVEs a change fixes and which remain open', async () => {
    fetchMock.mockResolvedValue(json(200, { items: [proposal()], total: 1 }));
    render(<RemediationPanel cveId="CVE-2023-4911" canStage />);
    const row = await screen.findByTestId('proposal-row');
    const outcomes = within(within(row).getByLabelText('CVE outcomes'));
    expect(outcomes.getByText('Expected to be fixed')).toBeTruthy();
    expect(outcomes.getByText('Will remain open')).toBeTruthy();
    expect(outcomes.getByText(/below the fixed version/)).toBeTruthy();
    expect(outcomes.getByText('Known exploited')).toBeTruthy();
  });

  it('cannot select a blocked change and shows why it is blocked', async () => {
    fetchMock.mockResolvedValue(
      json(200, {
        items: [
          proposal({
            state: 'blocked',
            blocking: [{ code: 'package_held', message: 'the package is held on this host' }],
          }),
        ],
        total: 1,
      }),
    );
    render(<RemediationPanel cveId="CVE-2023-4911" canStage />);
    const box = (await screen.findByLabelText(/Select libc6 on web-1/)) as HTMLInputElement;
    expect(box.disabled).toBe(true);
    expect(screen.getByTestId('proposal-block').textContent).toContain('held');
  });

  it('stages the chosen change by identity alone', async () => {
    fetchMock
      .mockResolvedValueOnce(json(200, { items: [proposal()], total: 1 }))
      .mockResolvedValueOnce(
        json(201, { plans: [{ id: 12, name: 'Remediation', state: 'draft' }], items: [], skipped: [] }),
      )
      .mockResolvedValueOnce(json(200, { items: [proposal()], total: 1 }));
    render(<RemediationPanel cveId="CVE-2023-4911" canStage />);
    fireEvent.click(await screen.findByLabelText(/Select libc6 on web-1/));
    fireEvent.click(screen.getByRole('button', { name: /Stage update plan/ }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
    const [url, init] = fetchMock.mock.calls[1];
    expect(url).toBe('/api/backend/patch/remediation/plans');
    expect(JSON.parse(init.body)).toEqual({
      selections: [{ system_id: 7, package_name: 'libc6' }],
    });
    expect((await screen.findByRole('link', { name: 'Remediation' })).getAttribute('href')).toBe(
      '/patch-update-plans/12',
    );
  });

  it('offers no staging controls to a caller who cannot stage', async () => {
    fetchMock.mockResolvedValue(json(200, { items: [proposal()], total: 1 }));
    render(<RemediationPanel cveId="CVE-2023-4911" canStage={false} />);
    await screen.findByTestId('proposal-row');
    expect(screen.queryByRole('checkbox')).toBeNull();
    expect(screen.queryByRole('button', { name: /Stage update plan/ })).toBeNull();
  });
});

describe('WhyWaiting', () => {
  const detail: WaitingDetail = {
    finding_id: '7|CVE-2023-4911|libc6|amd64',
    system_id: 7,
    package: 'libc6',
    evaluated_at: '2026-12-02T08:00:00Z',
    state: 'awaiting_window',
    blocking_condition: 'waiting for the maintenance window to open at 2026-12-05T02:00:00Z (UTC)',
    resume: 'automatic',
    next_action: { code: 'wait', label: 'Wait for the window' },
    item: { id: 4, status: 'approved', origin: 'rule', rule_ids: [1] },
    plan: { id: 9, name: 'Remediation 9', state: 'approved', link: '/patch-update-plans/9' },
    approval: null,
    ring: { ring: 'canary', resolution: 'resolved', wave_index: 0 },
    canary: null,
    window: {
      state: 'closed',
      usable: true,
      message: 'The window is closed.',
      timezone: 'UTC',
      next_open_at: '2026-12-05T02:00:00Z',
    },
    scheduled_execution: null,
    policy: {},
  };

  it('loads the decision only when asked and explains the wait', async () => {
    fetchMock.mockResolvedValue(json(200, detail));
    render(<WhyWaiting systemId={7} findingKey="CVE-2023-4911" packageName="libc6" arch="amd64" />);
    expect(fetchMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Why is this waiting?' }));
    expect((await screen.findByTestId('waiting-condition')).textContent).toContain(
      'maintenance window to open',
    );
    expect(screen.getByText('Resumes automatically')).toBeTruthy();
    expect(screen.getByTestId('waiting-next').textContent).toBe('Wait for the window');
    expect(screen.getByTestId('waiting-window').textContent).toContain('(UTC)');
    expect(screen.getByRole('link', { name: 'Remediation 9' }).getAttribute('href')).toBe(
      '/patch-update-plans/9',
    );
    expect(String(fetchMock.mock.calls[0][0])).toContain('arch=amd64');
  });

  it.each([
    ['host_offline', 'the host is Offline', 'automatic', 'Wait for the host to reconnect'],
    [
      'rule_authority',
      'the operator who enabled the rule is no longer active',
      'operator',
      "Restore the enabling operator's access, or enable the rule again",
    ],
    [
      'awaiting_canary',
      'this host waits for earlier waves to finish',
      'automatic',
      'Wait for the canary and earlier waves',
    ],
    [
      'interrupted',
      'dispatch was interrupted; the host is settled from package evidence',
      'automatic',
      'Recheck the host inventory',
    ],
  ])('shows the real reason %s with its own resume and action', async (state, why, resume, action) => {
    fetchMock.mockResolvedValue(
      json(200, {
        ...detail,
        state,
        blocking_condition: why,
        resume,
        next_action: { code: 'x', label: action },
        plan: null,
        ring: null,
        window: null,
      }),
    );
    render(<WhyWaiting systemId={7} findingKey="CVE-2023-4911" packageName="libc6" />);
    fireEvent.click(screen.getByRole('button', { name: 'Why is this waiting?' }));
    expect((await screen.findByTestId('waiting-condition')).textContent).toBe(why);
    expect(screen.getByTestId('waiting-next').textContent).toBe(action);
    expect(screen.getByText(resume === 'automatic' ? 'Resumes automatically' : 'Needs an operator')).toBeTruthy();
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('reports a failure instead of an empty panel', async () => {
    fetchMock.mockResolvedValue(json(404, { detail: 'Not found' }));
    render(<WhyWaiting systemId={7} findingKey="CVE-2023-4911" packageName="libc6" />);
    fireEvent.click(screen.getByRole('button', { name: 'Why is this waiting?' }));
    expect((await screen.findByRole('alert')).textContent).toContain('Not found');
  });
});

describe('FindingDetail activation', () => {
  it('labels a kernel fix that is installed but not running as reboot pending', () => {
    const rebootPendingFinding = finding({
      remediation: {
        status: 'reboot_pending',
        plan_id: null,
        reason: 'the vulnerable kernel is still running',
      },
      activation: {
        installed: true,
        active: false,
        restart_outstanding: true,
        kernel: { state: 'reboot_pending', running: '6.1.0-13-amd64', reason: null },
        note: 'Fixed package installed - reboot pending. The vulnerable kernel is still running.',
      },
    });
    render(<FindingDetail finding={rebootPendingFinding} canReview={false} />);
    expect(screen.getByText('Reboot pending')).toBeTruthy();
    expect(screen.getByTestId('activation').textContent).toContain('Active: no');
    expect(screen.getByTestId('activation').textContent).toContain('reboot pending');
  });
});
