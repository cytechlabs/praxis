// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react';
import UpdatePreviewDialog from './UpdatePreviewDialog';
import { findUpdateOperation, previewUpdates, UpdateRequestError } from '@/services/packageService';
import { pendingSubmissions } from '@/utils/pendingSubmission';

vi.mock('@/services/packageService', async (original) => ({
  ...(await original<typeof import('@/services/packageService')>()),
  previewUpdates: vi.fn(),
  findUpdateOperation: vi.fn(),
}));
vi.mock('@/context/TimestampPreferencesContext', () => ({
  useFormatTimestamp: () => (value: string) => `at ${value}`,
}));

const mockPreview = previewUpdates as unknown as ReturnType<typeof vi.fn>;
const spec = { systemIds: [7], packageNames: ['openssl'] };

function previewFixture(over: Record<string, unknown> = {}, digest = 'digest-1') {
  return {
    request: { max_parallel: 1 },
    preview_digest: digest,
    hosts: [
      {
        system_id: 7,
        hostname: 'web-01.example.com',
        disposition: 'approval_required',
        code: null,
        message: null,
        approval_required: true,
        policy: {
          id: 1,
          name: 'Production',
          requires_approval: true,
          required_approvals: 2,
          failure_policy: 'continue',
          rollout_cadence: 'single',
          reboot_policy: 'if_required',
        },
        maintenance_window: { state: 'closed', name: 'Nightly', next_open_at: '2026-12-04T01:00:00' },
        reboot_window: { name: 'Weekend', state: 'closed', next_open_at: null },
        reboot: {
          policy: 'if_required',
          positive: 'a reboot is queued',
          negative: 'no reboot happens',
          unknown: 'the host waits for an operator',
          note: null,
        },
        packages: [
          {
            name: 'openssl',
            installed_version: '3.0.1',
            target_version: '3.0.2',
            update_type: 'security',
            state: 'selected',
            message: null,
          },
        ],
        ...over,
      },
    ],
  };
}

const mockFind = findUpdateOperation as unknown as ReturnType<typeof vi.fn>;

beforeEach(() => {
  mockPreview.mockReset();
  mockFind.mockReset();
  mockFind.mockResolvedValue(null);
  window.sessionStorage.clear();
});
afterEach(cleanup);

describe('UpdatePreviewDialog', () => {
  it('shows hosts, packages, approval, windows and every reboot evidence branch before confirming', async () => {
    mockPreview.mockResolvedValue(previewFixture());
    const onConfirm = vi.fn().mockResolvedValue(undefined);
    render(<UpdatePreviewDialog spec={spec} title="Update openssl" onClose={vi.fn()} onConfirm={onConfirm} />);

    await screen.findByText('web-01.example.com');
    expect(screen.getByText('openssl')).toBeTruthy();
    expect(screen.getByText('Required (2)')).toBeTruthy();
    expect(screen.getByText(/Nightly \(next opens at 2026-12-04T01:00:00\)/)).toBeTruthy();
    expect(screen.getByText('a reboot is queued')).toBeTruthy();
    expect(screen.getByText('no reboot happens')).toBeTruthy();
    expect(screen.getByText('the host waits for an operator')).toBeTruthy();
    expect(onConfirm).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Submit for approval' }));
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(1));
    const options = onConfirm.mock.calls[0][0];
    expect(options.previewDigest).toBe('digest-1');
    expect(options.requestKey).toMatch(/^[0-9a-f]{32}$/);
  });

  it('keeps the same request key when a failed submission is retried', async () => {
    mockPreview.mockResolvedValue(previewFixture({ disposition: 'immediate' }));
    const onConfirm = vi.fn().mockRejectedValueOnce(new Error('network lost')).mockResolvedValue(undefined);
    render(<UpdatePreviewDialog spec={spec} title="Update openssl" onClose={vi.fn()} onConfirm={onConfirm} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));
    await screen.findByText(/network lost\. No answer confirmed this update/);
    fireEvent.click(screen.getByRole('button', { name: 'Update now' }));
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(2));
    expect(onConfirm.mock.calls[1][0].requestKey).toBe(onConfirm.mock.calls[0][0].requestKey);
  });

  it('requires a new confirmation when the preview went stale', async () => {
    mockPreview.mockResolvedValue(previewFixture({ disposition: 'immediate' }));
    const fresh = previewFixture({ disposition: 'immediate' }, 'digest-2');
    const onConfirm = vi
      .fn()
      .mockRejectedValueOnce(
        new UpdateRequestError('stale', { code: 'preview_stale', preview: fresh as never }),
      )
      .mockResolvedValue(undefined);
    render(<UpdatePreviewDialog spec={spec} title="Update openssl" onClose={vi.fn()} onConfirm={onConfirm} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));
    await screen.findByText(/Review it again before confirming/);
    expect(onConfirm).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'Update now' }));
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(2));
    expect(onConfirm.mock.calls[1][0].previewDigest).toBe('digest-2');
  });

  it('cannot submit when no host can be updated', async () => {
    mockPreview.mockResolvedValue(
      previewFixture({ disposition: 'blocked', message: 'No patch policy applies to this host', policy: null }),
    );
    render(<UpdatePreviewDialog spec={spec} title="Update openssl" onClose={vi.fn()} onConfirm={vi.fn()} />);

    await screen.findByText('No patch policy applies to this host');
    const button = screen.getByRole('button', { name: 'Nothing to submit' }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
  });

  it('finds an accepted update after its answer is lost, without submitting again', async () => {
    mockPreview.mockResolvedValue(previewFixture({ disposition: 'immediate' }));
    mockFind.mockResolvedValue({ id: 12 });
    const onConfirm = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'));
    render(<UpdatePreviewDialog spec={spec} title="Update openssl" onClose={vi.fn()} onConfirm={onConfirm} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));

    const link = await screen.findByRole('link', { name: 'View operation 12' });
    expect(link.getAttribute('href')).toBe('/package-management/operations/12');
    expect(mockFind).toHaveBeenCalledWith(onConfirm.mock.calls[0][0].requestKey);
    expect((screen.getByRole('button', { name: 'Update now' }) as HTMLButtonElement).disabled).toBe(true);
    expect(onConfirm).toHaveBeenCalledTimes(1);
    expect(pendingSubmissions()).toEqual([]);
  });

  it('stores the confirmation key before sending, so a reload can find it', async () => {
    mockPreview.mockResolvedValue(previewFixture({ disposition: 'immediate' }));
    const onConfirm = vi.fn(() => new Promise<void>(() => undefined));
    render(<UpdatePreviewDialog spec={spec} title="Update openssl" onClose={vi.fn()} onConfirm={onConfirm} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));

    await waitFor(() => expect(onConfirm).toHaveBeenCalled());
    const [options] = onConfirm.mock.calls[0] as unknown as [{ requestKey: string }];
    expect(pendingSubmissions().map((entry) => entry.requestKey)).toEqual([options.requestKey]);
  });

  it('forgets a confirmation the server refused', async () => {
    mockPreview.mockResolvedValue(previewFixture({ disposition: 'immediate' }));
    const refusal = new UpdateRequestError('No patch policy applies', { code: 'no_effective_policy' });
    const onConfirm = vi.fn().mockRejectedValue(refusal);
    render(<UpdatePreviewDialog spec={spec} title="Update openssl" onClose={vi.fn()} onConfirm={onConfirm} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));

    await screen.findByText('No patch policy applies');
    expect(pendingSubmissions()).toEqual([]);
    expect(mockFind).not.toHaveBeenCalled();
  });

  it('previews and confirms a security-only request as security-only', async () => {
    mockPreview.mockResolvedValue(previewFixture({ disposition: 'immediate', security_only: true }));
    const onConfirm = vi.fn().mockResolvedValue(undefined);
    const security = { ...spec, securityOnly: true };
    render(<UpdatePreviewDialog spec={security} title="Security update" onClose={vi.fn()} onConfirm={onConfirm} />);

    await screen.findByText(/Limited to updates classified as security updates/);
    expect(mockPreview).toHaveBeenCalledWith(security);
    fireEvent.click(screen.getByRole('button', { name: 'Update now' }));
    await waitFor(() => expect(onConfirm).toHaveBeenCalled());
    expect(onConfirm.mock.calls[0][0].securityOnly).toBe(true);
  });
});
