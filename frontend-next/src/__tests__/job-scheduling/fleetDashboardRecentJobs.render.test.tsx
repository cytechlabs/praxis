// @vitest-environment jsdom
import React from 'react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, cleanup } from '@testing-library/react';
import FleetDashboardPage from '@/pages/fleet-dashboard';
import { fetchFleetDashboard, type FleetDashboard } from '@/services/fleetHealthService';

vi.mock('next/head', () => ({ default: () => null }));
vi.mock('@/components/MainLayout', () => ({
  default: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));
vi.mock('@/components/help/HelpLink', () => ({ default: () => null }));
vi.mock('@/components/dashboard/HealthBanner', () => ({ default: () => null }));
vi.mock('sonner', () => ({ toast: { error: vi.fn(), success: vi.fn(), info: vi.fn() } }));
vi.mock('@/context/TimestampPreferencesContext', () => ({
  useFormatTimestamp: () => (value: string) => value,
}));
vi.mock('@/utils/api', () => ({
  apiFetch: vi.fn().mockResolvedValue({ ok: false, json: () => Promise.resolve({}) }),
}));
vi.mock('@/services/patchAdvisoryService', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/services/patchAdvisoryService')>()),
  getFleetAdvisoryCounts: vi.fn().mockRejectedValue(new Error('unused')),
}));
vi.mock('@/services/fleetHealthService', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/services/fleetHealthService')>()),
  fetchFleetDashboard: vi.fn(),
}));

const recent = (over: Record<string, unknown>) => ({
  history_id: 1,
  job_id: 1,
  job_name: 'job',
  status: 'completed',
  systems_completed: 1,
  systems_failed: 0,
  started_at: '2026-08-01T10:00:00',
  ended_at: '2026-08-01T10:01:00',
  ...over,
});

describe('fleet dashboard recent jobs', () => {
  afterEach(cleanup);

  it('shows a skipped run with its skipped count and leaves other runs unchanged', async () => {
    vi.mocked(fetchFleetDashboard).mockResolvedValue({
      status_counts: {},
      systems_by_group: [],
      systems_by_distro: [],
      patch_compliance: {
        total: 0, up_to_date: 0, with_updates: 0, with_security_updates: 0,
        pending_package_updates: 0, pending_security_updates: 0,
      },
      security_posture: { state: 'unknown' },
      active_jobs: [],
      recent_jobs: [
        recent({ history_id: 1, job_name: 'skipped-run', status: 'skipped', systems_completed: 0, systems_skipped: 2 }),
        recent({ history_id: 2, job_name: 'done-run', systems_skipped: 0 }),
        // Older response without the field.
        recent({ history_id: 3, job_name: 'legacy-run' }),
      ],
      attention: [],
      health: {},
      generated_at: '2026-08-01T10:02:00',
    } as unknown as FleetDashboard);

    render(<FleetDashboardPage />);

    const skippedRow = (await screen.findByText('skipped-run')).closest('a') as HTMLElement;
    expect(skippedRow.textContent).toContain('2 skipped');
    expect((screen.getByText('done-run').closest('a') as HTMLElement).textContent).not.toContain('skipped');
    expect((screen.getByText('legacy-run').closest('a') as HTMLElement).textContent).not.toContain('skipped');
  });
});
