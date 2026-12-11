// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import RepositoryUpdates from './RepositoryUpdates';
import { ApplicationHostsTable } from './ApplicationInstallations';
import { trackedOperationTiming } from '@/services/trackedOperation';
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
    render(<ApplicationHostsTable report={report()} onChanged={vi.fn()} />);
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
    const assessed = assessment({
      versions: { installed: '5.1.0-1', offered: null, fixed: null },
      vendor: { ...assessment().vendor, state: 'insufficient_evidence', reason: 'no records', findings: [] },
      route: 'none',
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: assessed })] }] })}
        onChanged={vi.fn()}
      />,
    );
    const versions = screen.getByTestId('host-versions').textContent;
    expect(versions).toContain('None');
    expect(versions).toContain('Not established');
    expect(screen.getByText('Insufficient evidence')).toBeTruthy();
    expect(screen.getByText('No update offered')).toBeTruthy();
  });

  it('shows a guided upgrade with its reasons and the vendor reference', () => {
    const assessed = assessment({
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
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: assessed })] }] })}
        onChanged={vi.fn()}
      />,
    );
    const box = screen.getByTestId('guided-upgrade');
    expect(box.textContent).toContain('no declaration says this is single-node');
    expect(box.textContent).toContain('Next required stop: 5.2.3');
    expect(within(box).getByRole('link').getAttribute('href')).toBe('https://docs.example.com/upgrade');
    expect(screen.getByText('Guided upgrade')).toBeTruthy();
  });

  describe('without any release notices', () => {
    const held = { count: 0, unverified_imports: 0, newest_published: null, last_observed: null };
    const empty = { held, released: null, corroborated: [], problems: [], disputed: [] };
    const withNotices = (notices: unknown, over: Partial<ApplicationAssessment> = {}) => {
      const base = assessment(over);
      return report({
        servers: [
          {
            system_id: 7,
            hostname: 'app-1',
            items: [hostApp({ assessment: { ...base, vendor: { ...base.vendor, notices } as never } })],
          },
        ],
      });
    };

    it('renders a package update with a complete but empty review and claims nothing', () => {
      render(<ApplicationHostsTable report={withNotices(empty)} onChanged={vi.fn()} />);
      expect(screen.getByTestId('assessment')).toBeTruthy();
      expect(screen.getByText('Pinned package update')).toBeTruthy();
      expect(screen.queryByTestId('notice-confirmed')).toBeNull();
      expect(screen.queryByTestId('notice-problems')).toBeNull();
    });

    it('renders when the server sent only the held count', () => {
      render(<ApplicationHostsTable report={withNotices({ held })} onChanged={vi.fn()} />);
      expect(screen.getByTestId('fix-reason').textContent).toContain('the vendor fixed this branch');
      expect(screen.queryByTestId('notice-confirmed')).toBeNull();
      expect(screen.queryByTestId('notice-problems')).toBeNull();
    });

    it('renders a guided upgrade with its reasons when no notices are held', () => {
      const guided = {
        route: 'guided_upgrade' as const,
        guided_upgrade: {
          reasons: [{ code: 'topology_unknown', message: 'no declaration says this is single-node' }],
          next_required_stop: '5.2.3',
          required_stops: [],
          reference: 'https://docs.example.com/upgrade',
          steps: [],
        },
      };
      render(<ApplicationHostsTable report={withNotices({ held }, guided)} onChanged={vi.fn()} />);
      expect(screen.getByText('Guided upgrade')).toBeTruthy();
      expect(screen.getByTestId('guided-upgrade').textContent).toContain('Next required stop: 5.2.3');
      expect(screen.queryByTestId('notice-problems')).toBeNull();
    });

    it('still reports a populated comparison that does not confirm the records', () => {
      const populated = {
        held: { ...held, count: 2 },
        released: null,
        corroborated: [],
        problems: [
          { cve_id: 'CVE-2024-6530', reason: 'a release notice names CVE-2024-6530 and no record covers it' },
          { cve_id: null, reason: 'second' },
        ],
        disputed: [],
      };
      render(<ApplicationHostsTable report={withNotices(populated)} onChanged={vi.fn()} />);
      const problems = screen.getByTestId('notice-problems').textContent;
      expect(problems).toContain('CVE-2024-6530');
      expect(problems).toContain('(and 1 more)');
    });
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
        onChanged={vi.fn()}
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
        onChanged={vi.fn()}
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
        onChanged={vi.fn()}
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
        onChanged={vi.fn()}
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
        onChanged={vi.fn()}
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
        onChanged={vi.fn()}
      />,
    );
    expect(screen.getByTestId('release-notices').textContent).toContain('3 release notices retrieved from the vendor');
    expect(screen.queryByTestId('refresh-notices')).toBeNull();
  });

  it('says when the offered release is not verified as the official edition release', () => {
    const assessed = assessment({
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
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: assessed })] }] })}
        onChanged={vi.fn()}
      />,
    );
    expect(screen.getByTestId('identity-unverified').textContent).toContain(
      'not the official repository',
    );
  });

  it('says the installed package is unconfirmed when its origin is unknown or unofficial', () => {
    const assessed = assessment({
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
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: assessed })] }] })}
        onChanged={vi.fn()}
      />,
    );
    const note = screen.getByTestId('identity-unverified').textContent ?? '';
    expect(note).toContain('installed package is unknown');
    expect(note).toContain('did not record where the installed revision came from');
  });

  it('reports what the installed package is apart from how it arrived', () => {
    const assessed = assessment({
      vendor: {
        ...assessment().vendor,
        identity: {
          verified: true,
          edition: 'oss',
          reason: 'both official',
          installed: {
            status: 'official',
            evidence: 'official_artifact',
            basis: 'artifact_identity',
            reason: 'the installed files match',
          },
          offered: { status: 'official', reason: 'offered by the official repository' },
          acquisition: { state: 'not_recorded', reason: 'nothing recorded how it was installed' },
          artifact: {
            state: 'pass',
            package: 'app',
            version: '5.1.3',
            architecture: 'amd64',
            sha256: 'abcdef0123456789abcdef',
            signed_by: '0000000000000000000000001111222233334444',
            files_compared: 42,
          },
        },
      },
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: assessed })] }] })}
        onChanged={vi.fn()}
      />,
    );
    const shown = screen.getByTestId('installed-identity').textContent ?? '';
    expect(shown).toContain('official: the installed files match the vendor artifact');
    expect(shown).toContain('Acquisition history: nothing recorded how it was installed');
    const evidence = screen.getByTestId('artifact-evidence').textContent ?? '';
    expect(evidence).toContain('app 5.1.3 amd64, 42 files');
    expect(evidence).toContain('sha256 abcdef012345');
    expect(evidence).toContain('key 1111222233334444');
  });

  it('lists how a modified installation departs from the artifact', () => {
    const assessed = assessment({
      vendor: {
        ...assessment().vendor,
        state: 'insufficient_evidence',
        identity: {
          verified: false,
          edition: 'oss',
          reason: 'installed package is not confirmed',
          installed: { status: 'unknown', reason: 'the installed files differ' },
          offered: { status: 'official', reason: 'offered by the official repository' },
          acquisition: {
            state: 'repository_id_recorded',
            repository: 'app',
            reason: 'DNF records the repository id app, not where it pointed',
          },
          artifact: {
            state: 'fail',
            sha256: 'abcdef0123456789abcdef',
            difference_count: 3,
            differences: ['/usr/share/app/a.js: content differs'],
            configuration_differences: ['/etc/default/app: content differs'],
          },
        },
      },
    });
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: assessed })] }] })}
        onChanged={vi.fn()}
      />,
    );
    const shown = screen.getByTestId('installed-identity').textContent ?? '';
    expect(shown).toContain('unknown (the installed files differ)');
    expect(shown).not.toContain('official:');
    expect(shown).toContain('not where it pointed');
    const evidence = screen.getByTestId('artifact-evidence').textContent ?? '';
    expect(evidence).toContain('/usr/share/app/a.js: content differs');
    expect(evidence).toContain('and 2 more');
    expect(evidence).toContain('not judged: /etc/default/app');
  });

  it('adds no identity block for a product that reports none', () => {
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp()] }] })}
        onChanged={vi.fn()}
      />,
    );
    expect(screen.queryByTestId('installed-identity')).toBeNull();
  });

  it('lists every required stop in order, ending at the offered release', () => {
    const assessed = assessment({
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
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: assessed })] }] })}
        onChanged={vi.fn()}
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
    const assessed = assessment({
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
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: assessed })] }] })}
        onChanged={vi.fn()}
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
        onChanged={vi.fn()}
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
    const answer = (status: number, body: unknown) => Promise.resolve(json(status, body));
    fetchMock.mockImplementation((url: string) => {
      const requested = String(url);
      if (requested.includes('/candidates')) {
        return answer(200, { items: [candidate()], total: 1, limit: 50, offset: 0 });
      }
      if (requested.includes('/applications/app/hosts')) return answer(200, report());
      if (requested.includes('/origins/observed')) return answer(200, []);
      if (requested.includes('/origins/trusted')) return answer(200, []);
      if (requested.includes('/mappings')) return answer(200, [mapping]);
      return answer(404, {});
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

describe('what a prerequisite or guided upgrade asks of the operator', () => {
  const show = (a: ApplicationAssessment) =>
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [hostApp({ assessment: a })] }] })}
        onChanged={vi.fn()}
      />,
    );

  it('states what each prerequisite needs beside its status', () => {
    show(
      assessment({
        prerequisites: [
          {
            id: 'recovery_readiness',
            label: 'Recovery readiness',
            status: 'checked_before_install',
            detail: 'Database and configuration backups of the installed release in /var/backups/app',
          },
          {
            id: 'plugin_compatibility',
            label: 'Plugin compatibility',
            status: 'checked_before_install',
            detail: 'Every installed plugin must declare support for the offered release',
          },
        ],
      }),
    );
    const list = screen.getByTestId('prerequisites').textContent;
    expect(list).toContain('backups of the installed release in /var/backups/app');
    expect(list).toContain('Every installed plugin must declare support');
  });

  const guided = {
    reasons: [{ code: 'series', message: 'leaving the installed series is guided' }],
    target: '6.0.0',
    next_required_stop: null,
    required_stops: [],
    reference: 'https://docs.example.com/upgrade',
    steps: ['Back up the database and configuration.', 'Confirm every plugin supports the target.'],
  };

  it('lists the guided steps when the vendor names no ordered releases', () => {
    show(assessment({ route: 'guided_upgrade', guided_upgrade: { ...guided, ordered_path: [] } }));
    const steps = within(screen.getByTestId('guided-steps')).getAllByRole('listitem');
    expect(steps.map((s) => s.textContent)).toEqual(guided.steps);
    expect(screen.queryByTestId('ordered-path')).toBeNull();
  });

  it('keeps the ordered release path as the guidance when there is one', () => {
    show(
      assessment({
        route: 'guided_upgrade',
        guided_upgrade: {
          ...guided,
          ordered_path: [{ version: '6.0.0', kind: 'target', conditional: false }],
        },
      }),
    );
    expect(screen.getByTestId('ordered-path').textContent).toContain('6.0.0 (target)');
    expect(screen.queryByTestId('guided-steps')).toBeNull();
  });
});

describe('the host check an offered update needs', () => {
  const requiredCheck: NonNullable<ApplicationAssessment['host_check']> = {
    state: 'required',
    reason: 'no host check is recorded for this installation',
    offered_version: '5.1.4-1',
    checked_at: null,
    expires_at: null,
    checks: [],
  };
  const required = assessment({
    route: 'guided_upgrade',
    host_check: requiredCheck,
  });
  const timing = { ...trackedOperationTiming };
  beforeEach(() => {
    Object.assign(trackedOperationTiming, { pollMs: 2, arrivalReads: 1 });
  });
  afterEach(() => {
    Object.assign(trackedOperationTiming, timing);
  });
  const show = (item: HostApplication, onChanged: () => void = vi.fn()) =>
    render(
      <ApplicationHostsTable
        report={report({ servers: [{ system_id: 7, hostname: 'app-1', items: [item] }] })}
        onChanged={onChanged}
      />,
    );

  it('says what is required for which offer and runs it on request', async () => {
    fetchMock.mockResolvedValue(json(200, { state: 'passed', assessment: null }));
    const onChanged = vi.fn();
    show(hostApp({ assessment: required }), onChanged);
    const shown = screen.getByTestId('host-check').textContent;
    expect(shown).toContain('Host check required');
    expect(shown).toContain('5.1.4-1');
    expect(shown).toContain('no host check is recorded');
    fireEvent.click(screen.getByText('Check this host before planning'));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain('/third-party-updates/systems/7/applications/app/host-check');
    expect(init.method).toBe('POST');
  });

  const proxyGaveUp = () => new Response('Internal Server Error', { status: 500 });
  const posts = () => fetchMock.mock.calls.filter(([, init]) => init?.method === 'POST');
  /** A check that outlasts its request and ends with the given record. */
  const slow = (ending: Record<string, unknown>) => {
    let done = false;
    fetchMock.mockImplementation((_url: string, init?: RequestInit) => {
      if (init?.method === 'POST') return Promise.resolve(proxyGaveUp());
      return Promise.resolve(
        json(
          200,
          done
            ? { operation_id: 'o', state: 'finished', ...ending }
            : { operation_id: 'o', state: 'running' },
        ),
      );
    });
    return () => {
      done = true;
    };
  };

  it('shows a refusal with its reason', async () => {
    fetchMock.mockImplementation((_url: string, init?: RequestInit) =>
      Promise.resolve(
        init?.method === 'POST'
          ? json(409, { detail: 'no update is offered' })
          : json(200, {
              operation_id: 'o',
              state: 'finished',
              status_code: 409,
              detail: 'no update is offered',
            }),
      ),
    );
    show(hostApp({ assessment: required }));
    fireEvent.click(screen.getByText('Check this host before planning'));
    expect((await screen.findByRole('alert')).textContent).toBe('no update is offered');
    expect(posts()).toHaveLength(1);
  });

  it.each([
    ['passed', 'Host check passed'],
    ['failed', 'Host check failed'],
  ])('follows a slow check to its end when it %s, asking for it once', async (state, label) => {
    const finish = slow({ status_code: 200, result: { state } });
    const onChanged = vi.fn();
    show(hostApp({ assessment: required }), onChanged);
    fireEvent.click(screen.getByText('Check this host before planning'));
    await waitFor(() =>
      expect(screen.getByTestId('host-check-running').textContent).toContain('still running'),
    );
    expect(screen.getByRole('button', { name: 'Check this host before planning' })).toHaveProperty(
      'disabled',
      true,
    );
    expect(onChanged).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).toBeNull();
    finish();
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId('host-check-finished').textContent).toContain(label);
    expect(screen.queryByTestId('host-check-running')).toBeNull();
    expect(posts()).toHaveLength(1);
  });

  it('delivers a refusal that arrives after the request was given up', async () => {
    slow({ status_code: 409, detail: 'the host lists no single server package' })();
    show(hostApp({ assessment: required }));
    fireEvent.click(screen.getByText('Check this host before planning'));
    expect((await screen.findByRole('alert')).textContent).toBe(
      'the host lists no single server package',
    );
  });

  it.each([
    ['the proxy fails', vi.fn().mockResolvedValue(proxyGaveUp()), 'HTTP 500'],
    ['the line drops', () => Promise.reject(new TypeError('network error')), 'got no answer'],
  ])(
    'says unconfirmed and reads the host again when %s and a restart lost the record',
    async (_name, send, saw) => {
      fetchMock.mockImplementation((_url: string, init?: RequestInit) =>
        init?.method === 'POST'
          ? send()
          : Promise.resolve(json(200, { operation_id: 'o', state: 'unknown' })),
      );
      const onChanged = vi.fn();
      show(hostApp({ assessment: required }), onChanged);
      fireEvent.click(screen.getByText('Check this host before planning'));
      const shown = (await screen.findByRole('alert')).textContent;
      expect(shown).toContain('The outcome could not be confirmed');
      expect(shown).toContain(saw);
      expect(onChanged).toHaveBeenCalledTimes(1);
      expect(screen.queryByTestId('host-check-finished')).toBeNull();
      expect(posts()).toHaveLength(1);
    },
  );

  it('says the same when the record disappears while it is being followed', async () => {
    let reads = 0;
    fetchMock.mockImplementation((_url: string, init?: RequestInit) => {
      if (init?.method === 'POST') return Promise.resolve(proxyGaveUp());
      reads += 1;
      return Promise.resolve(
        json(200, { operation_id: 'o', state: reads < 3 ? 'running' : 'unknown' }),
      );
    });
    const onChanged = vi.fn();
    show(hostApp({ assessment: required }), onChanged);
    fireEvent.click(screen.getByText('Check this host before planning'));
    expect((await screen.findByRole('alert')).textContent).toContain(
      'The outcome could not be confirmed',
    );
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect(posts()).toHaveLength(1);
  });

  it('shows a refusal the API answered as it is, without calling it unconfirmed', async () => {
    fetchMock.mockImplementation((_url: string, init?: RequestInit) =>
      Promise.resolve(
        init?.method === 'POST'
          ? json(403, { detail: 'not permitted for this host' })
          : json(200, { operation_id: 'o', state: 'unknown' }),
      ),
    );
    const onChanged = vi.fn();
    show(hostApp({ assessment: required }), onChanged);
    fireEvent.click(screen.getByText('Check this host before planning'));
    expect((await screen.findByRole('alert')).textContent).toBe('not permitted for this host');
    expect(onChanged).not.toHaveBeenCalled();
    expect(posts()).toHaveLength(1);
  });

  it('follows a check found running when the page opens, without asking for one', async () => {
    const finish = slow({ status_code: 200, result: { state: 'passed' } });
    const onChanged = vi.fn();
    const running = assessment({
      ...required,
      host_check: { ...requiredCheck, running_operation: 'o'.repeat(32) },
    });
    show(hostApp({ assessment: running }), onChanged);
    await waitFor(() =>
      expect(screen.getByTestId('host-check-running').textContent).toContain('still running'),
    );
    finish();
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
    expect(posts()).toHaveLength(0);
    expect(String(fetchMock.mock.calls[0][0])).toContain(`operation_id=${'o'.repeat(32)}`);
  });

  it('is not offered to a caller the route would refuse', () => {
    show(hostApp({ assessment: required, can_verify: false }));
    expect(screen.queryByText('Check this host before planning')).toBeNull();
    expect(screen.getByTestId('host-check-not-permitted')).toBeTruthy();
  });

  it('is absent for a product without one', () => {
    show(hostApp());
    expect(screen.queryByTestId('host-check')).toBeNull();
    expect(screen.queryByText('Check this host before planning')).toBeNull();
  });
});
