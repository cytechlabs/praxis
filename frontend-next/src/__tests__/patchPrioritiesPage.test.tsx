// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import PatchPrioritiesPage from '@/pages/patch-priorities/index';
import { coverage, finding } from '@/components/patch-findings/fixtures';

vi.mock('next/head', () => ({ default: () => null }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));
vi.mock('next/router', () => ({ useRouter: () => ({ push: vi.fn() }) }));
vi.mock('@/components/MainLayout', () => ({
  default: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));
vi.mock('@/context/AuthContext', () => ({ useAuth: () => ({ canWrite: false }) }));
vi.mock('@/context/TimestampPreferencesContext', () => ({
  FormattedTimestamp: ({ value }: { value: string }) => <time>{value}</time>,
}));
vi.mock('@/components/patch-findings/OutcomeGroups', () => ({
  default: ({ onSelect }: { onSelect: (state: string) => void }) => (
    <button type="button" onClick={() => onSelect('update_available')}>
      pick outcome
    </button>
  ),
}));
const api = vi.hoisted(() => ({ listFindings: vi.fn(), getFindingCoverage: vi.fn(), getOutcomeGroups: vi.fn() }));
vi.mock('@/services/patchFindingService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchFindingService')>(
    '@/services/patchFindingService',
  );
  return { ...actual, ...api };
});

const verdicts = { confirmed_affected: 4, potentially_vulnerable: 2, fixed: 0, not_applicable: 0, unknown: 0 };
const page = (total: number) => ({
  total,
  offset: 0,
  limit: 50,
  counts: { findings: verdicts, hosts: verdicts, host_findings: verdicts },
  items: total ? [finding()] : [],
  generated_at: '2026-12-01T00:00:00',
  order: 'Ranked by score.',
});
const lastQuery = () => api.listFindings.mock.calls[api.listFindings.mock.calls.length - 1][0];

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset());
  api.listFindings.mockResolvedValue(page(120));
  api.getFindingCoverage.mockResolvedValue(coverage());
  api.getOutcomeGroups.mockResolvedValue({ groups: [] });
});
afterEach(cleanup);

describe('patch priorities page', () => {
  it('shows host counts apart, the ordering note and the first page', async () => {
    render(<PatchPrioritiesPage />);
    expect((await screen.findByTestId('count-confirmed')).textContent).toBe('4');
    expect(screen.getByTestId('count-potential').textContent).toBe('2');
    expect(screen.getByText('Ranked by score.')).toBeTruthy();
    expect(screen.getByTestId('finding-counts').parentElement?.textContent).toContain('1-50 of 120');
    expect((screen.getByRole('button', { name: 'Previous' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('sends each filter and returns to the first page when one changes', async () => {
    render(<PatchPrioritiesPage />);
    await screen.findByTestId('count-confirmed');
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ offset: 50 }));
    fireEvent.change(await screen.findByLabelText('Verdict'), { target: { value: 'fixed' } });
    await waitFor(() => expect(lastQuery()).toMatchObject({ verdict: 'fixed', offset: 0 }));
    fireEvent.change(screen.getByLabelText('Priority'), { target: { value: 'urgent' } });
    fireEvent.click(screen.getByLabelText('Known exploited only'));
    fireEvent.click(screen.getByRole('button', { name: 'pick outcome' }));
    await waitFor(() =>
      expect(lastQuery()).toMatchObject({ band: 'urgent', kev: true, next_action: 'update_available' }),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Show potentially vulnerable' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ verdict: 'potentially_vulnerable' }));
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ offset: 50 }));
    fireEvent.click(screen.getByRole('button', { name: 'Previous' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ offset: 0 }));
  });

  it('reads an empty result as zero of zero', async () => {
    api.listFindings.mockResolvedValue(page(0));
    render(<PatchPrioritiesPage />);
    await screen.findByTestId('count-confirmed');
    expect(screen.getByText('No findings match.')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Next' }).parentElement?.textContent).toContain('0-0 of 0');
  });

  it('clears what was shown when a reload fails', async () => {
    render(<PatchPrioritiesPage />);
    await screen.findByTestId('count-confirmed');
    api.listFindings.mockRejectedValue(new Error('backend unavailable'));
    fireEvent.click(screen.getByLabelText('Known exploited only'));
    expect((await screen.findByRole('alert')).textContent).toContain('backend unavailable');
    expect(screen.queryByTestId('finding-counts')).toBeNull();
    expect(screen.queryByTestId('findings-table')).toBeNull();
  });
});
