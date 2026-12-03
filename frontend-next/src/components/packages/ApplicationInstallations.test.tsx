// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import RepositoryUpdates from './RepositoryUpdates';
import { ApplicationHostsTable } from './ApplicationInstallations';
import type {
  ApplicationAssessment,
  ApplicationHostsReport,
  ApplicationMapping,
  HostApplication,
  UpdateCandidate,
} from '@/services/thirdPartyUpdateService';

const fetchMock = vi.fn();
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function assessment(over: Partial<ApplicationAssessment> = {}): ApplicationAssessment {
  return {
    versions: { installed: '5.1.0-1', offered: '5.1.4-1', fixed: '5.1.6' },
    vendor: {
      state: 'repository_lag',
      reason: 'the vendor fixed this branch in 5.1.6 but the repository offers 5.1.4',
      installed_upstream: '5.1.0',
      offered_upstream: '5.1.4',
      required_fixed_version: '5.1.6',
      records_considered: 2,
      claimed: false,
      findings: [
        {
          cve_id: 'CVE-2099-0001',
          title: null,
          affected_branch: '5.1',
          fixed_in: '5.1.6',
          fixed_branches: [
            { branch: '5.0', fixed: '5.0.9' },
            { branch: '5.1', fixed: '5.1.6' },
          ],
          published: null,
        },
      ],
      unresolved: [],
    },
    topology: { state: 'single_node_declared', detail: 'declared' },
    prerequisites: [
      { id: 'single_node', label: 'Single-node installation', status: 'met', detail: '' },
      { id: 'recovery', label: 'Recovery readiness', status: 'checked_before_install', detail: '' },
    ],
    route: 'package_update',
    guided_upgrade: null,
    coverage: { observed: ['package'], unknown: [] },
    blockers: [],
    ...over,
  };
}

function hostApp(over: Partial<HostApplication> = {}): HostApplication {
  return {
    mapping_id: 'app',
    product: 'App',
    role: 'server',
    package: 'app-server',
    edition: 'Standard',
    installed_version: '5.1.0-1',
    assessment: assessment(),
    verification: { state: 'pending', reason: 'the package is installed; not confirmed' },
    can_verify: true,
    ...over,
  };
}

function report(over: Partial<ApplicationHostsReport> = {}): ApplicationHostsReport {
  return {
    mapping_id: 'app',
    product: 'App',
    servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp()] }],
    excluded_hosts: [],
    coverage: {
      observed: ['package'],
      unknown: [
        { type: 'container', status: 'unknown', reason: 'Container image installations are not observed' },
        { type: 'helm', status: 'unknown', reason: 'Helm chart installations are not observed' },
      ],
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

describe('ApplicationHostsTable', () => {
  it('shows installed, offered and fixed versions with the lag named', () => {
    render(<ApplicationHostsTable report={report()} onChanged={() => {}} />);
    const versions = screen.getByTestId('host-versions').textContent;
    expect(versions).toContain('5.1.0-1');
    expect(versions).toContain('5.1.4-1');
    expect(versions).toContain('5.1.6');
    expect(screen.getByText('Repository lag')).toBeTruthy();
    expect(screen.getByText('Pinned package update')).toBeTruthy();
    expect(screen.getByTestId('findings').textContent).toContain('fixed in 5.1.6');
    expect(screen.getByTestId('findings').textContent).toContain('5.0: 5.0.9');
  });

  it('says when no fix is established instead of leaving the field empty', () => {
    const a = assessment({
      versions: { installed: '5.1.0-1', offered: null, fixed: null },
      vendor: { ...assessment().vendor, state: 'insufficient_evidence', reason: 'no records', findings: [] },
      route: 'none',
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: a })] }] })}
        onChanged={() => {}}
      />,
    );
    const versions = screen.getByTestId('host-versions').textContent;
    expect(versions).toContain('None');
    expect(versions).toContain('Not established');
    expect(screen.getByText('Insufficient evidence')).toBeTruthy();
    expect(screen.getByText('No update offered')).toBeTruthy();
  });

  it('shows a guided upgrade with its reasons and the vendor reference', () => {
    const a = assessment({
      route: 'guided_upgrade',
      guided_upgrade: {
        reasons: [{ code: 'topology_unknown', message: 'no declaration says this is single-node' }],
        next_required_stop: '5.2.3',
        required_stops: [],
        reference: 'https://docs.example.com/upgrade',
        steps: [],
      },
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: a })] }] })}
        onChanged={() => {}}
      />,
    );
    const box = screen.getByTestId('guided-upgrade');
    expect(box.textContent).toContain('no declaration says this is single-node');
    expect(box.textContent).toContain('Next required stop: 5.2.3');
    expect(within(box).getByRole('link').getAttribute('href')).toBe('https://docs.example.com/upgrade');
    expect(screen.getByText('Guided upgrade')).toBeTruthy();
  });

  it('lists excluded components and the installation types that are not observed', () => {
    render(
      <ApplicationHostsTable
        report={report({
          servers: [],
          excluded_hosts: [
            {
              system_id: 8,
              hostname: 'ci-1',
              items: [
                {
                  mapping_id: 'app',
                  product: 'App',
                  role: 'excluded_component',
                  package: 'app-runner',
                  component_role: 'CI runner',
                  installed_version: '1',
                  excluded_reason: 'Patched separately from the server.',
                },
              ],
            },
          ],
        })}
        onChanged={() => {}}
      />,
    );
    expect(screen.getByTestId('excluded-hosts').textContent).toContain('ci-1: app-runner (CI runner)');
    expect(screen.queryByTestId('application-host')).toBeNull();
    const coverage = screen.getByTestId('coverage');
    expect(within(coverage).getAllByText('Unknown')).toHaveLength(2);
    expect(coverage.textContent).toContain('Helm chart installations are not observed');
  });

  it('leaves verification pending until a check is run, then shows the recorded result', async () => {
    fetchMock.mockResolvedValue(
      json(200, { state: 'verified', verification: { state: 'verified' } }),
    );
    const onChanged = vi.fn();
    render(<ApplicationHostsTable report={report()} onChanged={onChanged} />);
    expect(screen.getByText('Verification pending')).toBeTruthy();
    fireEvent.click(screen.getByText('Check running version and health'));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain('/third-party-updates/systems/7/applications/app/verify');
    expect(init.method).toBe('POST');
  });

  it('offers the check only to a caller whose role the verify route accepts', () => {
    render(
      <ApplicationHostsTable
        report={report({
          servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ can_verify: false })] }],
        })}
        onChanged={() => {}}
      />,
    );
    expect(screen.queryByText('Check running version and health')).toBeNull();
    expect(screen.getByTestId('verify-not-permitted').textContent).toContain(
      'administrator or maintainer',
    );
    expect(screen.getByText('Verification pending')).toBeTruthy();
  });

  it('does not offer the check when the report does not say it is permitted', () => {
    const item = hostApp();
    delete item.can_verify;
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [item] }] })}
        onChanged={() => {}}
      />,
    );
    expect(screen.queryByText('Check running version and health')).toBeNull();
  });

  it('shows what the release notices confirm, or why they do not', () => {
    const base = assessment();
    const notices = {
      held: { count: 1, unverified_imports: 0, newest_published: '2024-10-09T00:00:00Z', last_observed: '2026-12-01T00:00:00Z' },
      released: {
        title: 'GitLab Critical Patch Release: 17.4.2',
        url: 'https://docs.gitlab.com/releases/patches/patch-release-gitlab-17-4-2-released/',
        published: '2024-10-09T00:00:00Z',
      },
      corroborated: ['CVE-2024-8970'],
      problems: [],
    };
    const { rerender } = render(
      <ApplicationHostsTable
        report={report({
          servers: [
            {
              system_id: 7,
              hostname: 'app-1',
              items: [hostApp({ assessment: { ...base, vendor: { ...base.vendor, notices } } })],
            },
          ],
        })}
        onChanged={() => {}}
      />,
    );
    const confirmed = screen.getByTestId('notice-confirmed');
    expect(confirmed.textContent).toContain('CVE-2024-8970');
    expect(within(confirmed).getByRole('link').getAttribute('href')).toBe(notices.released.url);
    const problem = {
      ...notices,
      released: null,
      corroborated: [],
      problems: [{ cve_id: 'CVE-2024-6530', reason: 'a release notice names CVE-2024-6530 and no record covers it' }],
    };
    rerender(
      <ApplicationHostsTable
        report={report({
          servers: [
            {
              system_id: 7,
              hostname: 'app-1',
              items: [hostApp({ assessment: { ...base, vendor: { ...base.vendor, notices: problem } } })],
            },
          ],
        })}
        onChanged={() => {}}
      />,
    );
    expect(screen.queryByTestId('notice-confirmed')).toBeNull();
    expect(screen.getByTestId('notice-problems').textContent).toContain('CVE-2024-6530');
  });

  it('says no fix is claimed without notices and loads them only for a permitted caller', async () => {
    const onChanged = vi.fn();
    fetchMock.mockResolvedValueOnce(
      json(200, { imported: 1, refreshed: 0, unchanged: 0, stale: 0, errors: [] }),
    );
    render(
      <ApplicationHostsTable
        report={report({ release_notices: { count: 0, unverified_imports: 2, newest_published: null, last_observed: null } })}
        onChanged={onChanged}
      />,
    );
    expect(screen.getByTestId('release-notices').textContent).toContain('No release notices have been retrieved');
    expect(screen.getByTestId('release-notices').textContent).toContain('2 uploaded notices are unverified and not used as evidence');
    fireEvent.click(screen.getByTestId('refresh-notices'));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
    expect(fetchMock.mock.calls[0][0]).toContain('/release-notices/gitlab/fetch');
    cleanup();
    render(
      <ApplicationHostsTable
        report={report({
          release_notices: { count: 3, newest_published: '2024-10-09T00:00:00Z', last_observed: null },
          servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ can_verify: false })] }],
        })}
        onChanged={() => {}}
      />,
    );
    expect(screen.getByTestId('release-notices').textContent).toContain('3 release notices retrieved from the vendor');
    expect(screen.queryByTestId('refresh-notices')).toBeNull();
  });

  it('says when the offered release is not verified as the official edition release', () => {
    const a = assessment({
      vendor: {
        ...assessment().vendor,
        state: 'insufficient_evidence',
        identity: {
          verified: false,
          edition: 'ce',
          reason: 'https://mirror.example.com/x is not the official repository of the ce edition',
        },
      },
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: a })] }] })}
        onChanged={() => {}}
      />,
    );
    expect(screen.getByTestId('identity-unverified').textContent).toContain(
      'not the official repository',
    );
  });

  it('says the installed package is unconfirmed when its origin is unknown or unofficial', () => {
    const a = assessment({
      vendor: {
        ...assessment().vendor,
        state: 'insufficient_evidence',
        identity: {
          verified: false,
          edition: 'ce',
          reason: 'installed package: the package manager did not record where the installed revision came from',
          installed: {
            status: 'unknown',
            repository: null,
            reason: 'the package manager did not record where the installed revision came from',
          },
          offered: { status: 'official', reason: 'offered by the official repository' },
        },
      },
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: a })] }] })}
        onChanged={() => {}}
      />,
    );
    const note = screen.getByTestId('identity-unverified').textContent ?? '';
    expect(note).toContain('installed package is unknown');
    expect(note).toContain('did not record where the installed revision came from');
  });

  it('lists every required stop in order, ending at the offered release', () => {
    const a = assessment({
      route: 'guided_upgrade',
      guided_upgrade: {
        reasons: [{ code: 'cross_series', message: 'another series' }],
        target: '17.11.7',
        next_required_stop: '17.5.5',
        stop_beyond_target: '18.2',
        required_stops: [],
        ordered_path: [
          { version: '17.5.5', kind: 'required_stop', conditional: false },
          { version: '17.8.7', kind: 'required_stop', conditional: false },
          { version: '17.11.7', kind: 'required_stop', conditional: false, target: true },
        ],
        reference: null,
        steps: [],
      },
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: a })] }] })}
        onChanged={() => {}}
      />,
    );
    const steps = screen.getByTestId('ordered-path').querySelectorAll('li');
    expect(Array.from(steps).map((li) => li.textContent)).toEqual([
      '17.5.5 (required stop)',
      '17.8.7 (required stop)',
      '17.11.7 (required stop)',
    ]);
  });

  it('names a required stop the repository does not offer yet instead of overshooting', () => {
    const a = assessment({
      route: 'guided_upgrade',
      guided_upgrade: {
        reasons: [{ code: 'topology_unknown', message: 'not declared' }],
        target: '5.1.4',
        next_required_stop: null,
        stop_beyond_target: '5.1.5',
        required_stops: [],
        reference: null,
        steps: [],
      },
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: a })] }] })}
        onChanged={() => {}}
      />,
    );
    const box = screen.getByTestId('guided-upgrade');
    expect(box.textContent).not.toContain('Next required stop');
    expect(screen.getByTestId('stop-beyond-target').textContent).toContain(
      'Required stop 5.1.5 is above the offered 5.1.4',
    );
  });

  it('shows the checks that did not pass and surfaces a refused verification', async () => {
    fetchMock.mockResolvedValue(json(403, { detail: 'Requires one of: admin, maintainer' }));
    const failing = hostApp({
      verification: {
        state: 'failed',
        checked_at: '2026-12-01T10:00:00Z',
        running_version: '5.1.0',
        checks: [
          { id: 'readiness', status: 'fail', detail: 'the readiness endpoint answered 503' },
          { id: 'services', status: 'pass', detail: 'every role is running' },
        ],
      },
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [failing] }] })}
        onChanged={() => {}}
      />,
    );
    expect(screen.getByText('Verification failed')).toBeTruthy();
    expect(screen.getByText('the readiness endpoint answered 503')).toBeTruthy();
    expect(screen.queryByText('every role is running')).toBeNull();
    fireEvent.click(screen.getByText('Check running version and health'));
    expect((await screen.findByRole('alert')).textContent).toContain('admin, maintainer');
  });
});

describe('RepositoryUpdates with an assessed application', () => {
  const mapping: ApplicationMapping = {
    id: 'app',
    product: 'App',
    vendor: 'Vendor',
    editions: [{ id: 'std', name: 'Standard', packages: [{ manager: 'apt', name: 'app-server' }] }],
    installation_types: { supported: ['package'], unsupported: ['container'] },
    assessed: true,
    trusted_origins: [],
    version: { scheme: 'dotted-numeric', supported_range: { min: '5.0.0', max_exclusive: '6.0.0' } },
    fix_sources: [],
    upgrade_constraints: { downgrade: 'forbidden', major_upgrade: 'guided_only', required_stops: [], reference: null },
    running_version_evidence: [],
    capabilities: {
      detection: { status: 'supported', reason: null },
      guided_upgrade: { status: 'partial', reason: 'operator led' },
      package_update: { status: 'partial', reason: 'single node patch only' },
      verification: { status: 'partial', reason: 'inferred' },
    },
  };

  function candidate(): UpdateCandidate {
    return {
      system_id: 7,
      hostname: 'app-1',
      name: 'app-server',
      architecture: 'amd64',
      package_manager: 'apt',
      installed_version: '5.1.0-1',
      installed_origin: { repository: null, evidence: null, state: 'unknown' },
      offered_version: '5.1.6-1',
      update_type: 'normal',
      origin: {
        repository: 'https://repo.example.com/apt',
        channel: 'stable/main',
        priority: 500,
        sources: [{ repo: 'https://repo.example.com/apt', channel: 'stable/main' }],
        sources_complete: true,
        trust: 'trusted',
        trust_id: 1,
        trust_label: 'Vendor',
        trust_reason: null,
        accepts_installed_origin_change: false,
      },
      observed_at: '2026-11-30T10:00:00Z',
      listing_state: 'fresh',
      metadata: { state: 'fresh', detail: null },
      held: false,
      pinned: false,
      application: {
        mapping_id: 'app',
        product: 'App',
        edition: 'Standard',
        capabilities: {
          detection: 'supported',
          guided_upgrade: 'partial',
          package_update: 'partial',
          verification: 'partial',
        },
        qualification: { qualified: true, code: '', reason: '', required_stop: null },
        assessment: assessment({
          versions: { installed: '5.1.0-1', offered: '5.1.6-1', fixed: '5.1.6' },
          vendor: { ...assessment().vendor, state: 'fix_offered', claimed: true, reason: 'reaches 5.1.6' },
        }),
      },
      fix_claim: { claimed: true, basis: 'vendor_cve_record', fixed_version: '5.1.6', cves: ['CVE-2099-0001'] },
      governed: true,
      path: 'repository',
      eligible: true,
      blockers: [],
      strict_blockers: [],
    };
  }

  it('claims a fix only from the vendor record and loads the per-host view', async () => {
    fetchMock.mockImplementation(async (url: string) => {
      const u = String(url);
      if (u.includes('/candidates')) {
        return json(200, { items: [candidate()], total: 1, limit: 50, offset: 0 });
      }
      if (u.includes('/applications/app/hosts')) return json(200, report());
      if (u.includes('/origins/observed')) return json(200, []);
      if (u.includes('/origins/trusted')) return json(200, []);
      if (u.includes('/mappings')) return json(200, [mapping]);
      return json(404, {});
    });
    render(<RepositoryUpdates isAdmin={false} />);
    const row = await screen.findByTestId('candidate-row');
    expect(within(row).getByTestId('fix-claim').textContent).toContain(
      'Fix claimed from vendor records: fixed in 5.1.6 (CVE-2099-0001)',
    );
    expect(within(row).getByText('Offered version fixes it')).toBeTruthy();
    expect(await screen.findByTestId('application-app')).toBeTruthy();
  });
});
