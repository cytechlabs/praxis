// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

vi.mock('next/head', () => ({ default: () => null }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));
vi.mock('next/router', () => ({ useRouter: () => ({ push: vi.fn() }) }));
vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}));
vi.mock('@/components/MainLayout', () => ({
  default: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));
vi.mock('@/components/help/HelpLink', () => ({ default: () => null }));
vi.mock('@/components/packages/PackageScopeControl', () => ({ default: () => null }));
vi.mock('@/components/packages/CohortScanButton', () => ({ default: () => null }));
vi.mock('@/context/TimestampPreferencesContext', () => ({
  useFormatTimestamp: () => (value: string) => value,
}));
const scope = vi.hoisted(() => ({
  value: {
    scope: { type: 'system', id: 7 },
    setScope: () => {},
    systems: [],
    groups: [],
    smartGroups: [],
    ready: true,
  },
}));
vi.mock('@/hooks/usePackageScope', () => ({ usePackageScope: () => scope.value }));
vi.mock('@/services/systemService', () => ({
  fetchAllSystems: vi.fn().mockResolvedValue([{ id: 7, hostname: 'web-01.example.com' }]),
}));

import SecurityUpdates from '@/pages/package-management/security-updates';

const calls: { url: string; body: Record<string, unknown> }[] = [];
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

beforeEach(() => {
  calls.length = 0;
  window.sessionStorage.clear();
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (init?.method === 'POST') calls.push({ url, body: JSON.parse(String(init.body)) });
      if (url.endsWith('/updates/preview')) {
        return json({
          request: { max_parallel: 1 },
          preview_digest: 'digest-1',
          hosts: [
            {
              system_id: 7,
              hostname: 'web-01.example.com',
              disposition: 'immediate',
              code: null,
              message: null,
              policy: null,
              approval_required: false,
              maintenance_window: null,
              reboot_window: null,
              reboot: null,
              security_only: true,
              packages: [],
            },
          ],
        });
      }
      if (url.endsWith('/packages/7/update')) {
        return json({ status: 'queued', operation_id: 12, packages_updated: 0 }, 202);
      }
      if (url.includes('/security/7')) {
        return json([
          {
            id: 1,
            system_id: 7,
            package_name: 'openssl',
            installed_version: '3.0.1',
            available_version: '3.0.2',
            update_type: 'security',
            discovered_on: '2026-12-03T10:00:00',
          },
        ]);
      }
      return json({ packages: [] });
    }),
  );
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('Security Updates page', () => {
  it.each(['Apply security update for openssl', 'Apply All Security Updates'])(
    'previews and submits "%s" as a security-only request',
    async (action) => {
      render(<SecurityUpdates />);
      await screen.findByText('openssl');

      fireEvent.click(screen.getByRole('button', { name: action }));
      fireEvent.click(await screen.findByRole('button', { name: 'Update now' }));

      await waitFor(() => expect(calls).toHaveLength(2));
      expect(calls[0].body).toMatchObject({ security_only: true, package_names: ['openssl'] });
      expect(calls[1].body).toMatchObject({
        security_only: true,
        package_names: ['openssl'],
        preview_digest: 'digest-1',
      });
    },
  );
});
