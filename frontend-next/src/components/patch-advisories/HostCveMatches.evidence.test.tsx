// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import HostCveMatches from './HostCveMatches';

const list = vi.hoisted(() => vi.fn());
vi.mock('@/services/patchAdvisoryService', async () => {
  const actual = await vi.importActual<typeof import('@/services/patchAdvisoryService')>(
    '@/services/patchAdvisoryService',
  );
  return { ...actual, listHostCveMatches: list };
});
vi.mock('@/context/TimestampPreferencesContext', () => ({
  FormattedTimestamp: ({ value }: { value: string }) => <time>{value}</time>,
}));

const bare = {
  id: 2,
  cve_id: 'CVE-2024-1',
  package_name: 'zlib',
  package_arch: null,
  installed_version: null,
  state: 'unknown',
  reason: null,
  pending_reassessment: 'waiting',
  prioritization: null,
  evidence: null,
};

afterEach(cleanup);

describe('HostCveMatches table', () => {
  it('shows column titles, unknown values, the pending note and absent evidence', async () => {
    list.mockResolvedValue([bare]);
    render(<HostCveMatches systemId={7} />);
    expect(await screen.findByText('No evidence was recorded.')).toBeTruthy();
    expect(screen.getAllByRole('columnheader').map((th) => th.textContent)).toEqual([
      'CVE', 'Package', 'Installed', 'Evidence', 'Reason',
    ]);
    const row = screen.getByTestId('cve-match-CVE-2024-1-zlib');
    expect(row.textContent).toContain('zlib-');
    expect(row.textContent).toContain('Pending reassessment');
    expect(row.textContent).toContain('waiting');
  });

  it('reports a failed read', async () => {
    list.mockRejectedValue(new Error('refused'));
    render(<HostCveMatches systemId={7} />);
    expect((await screen.findByRole('alert')).textContent).toBe('Could not load CVE record matches: refused');
    expect(screen.queryByRole('table')).toBeNull();
  });
});
