// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import type { RemediationRule, RulePreview } from '@/services/patchRemediationService';

const auth = vi.hoisted(() => ({ canWrite: true }));
vi.mock('next/head', () => ({ default: () => null }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock('@/components/MainLayout', () => ({
  default: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));
vi.mock('@/context/AuthContext', () => ({ useAuth: () => ({ canWrite: auth.canWrite }) }));

import { toast } from 'sonner';
import PatchRemediationPage from '@/pages/patch-remediation';

const fetchMock = vi.fn();
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

function rule(over: Partial<RemediationRule> = {}): RemediationRule {
  return {
    id: 5,
    name: 'Known exploited',
    description: null,
    enabled: false,
    mode: 'dispatch',
    scope_kind: 'all',
    scope_id: null,
    criteria: { kev_only: true },
    created_by: 1,
    enabled_by: null,
    enabled_at: null,
    last_evaluated_at: null,
    last_evaluation: null,
    ...over,
  };
}

const preview: RulePreview = {
  rule_id: 5,
  confirmation: 'conf-1',
  confirmation_expires_at: '2026-12-02T08:15:00Z',
  mode: 'dispatch',
  evaluated_at: '2026-12-02T08:00:00Z',
  counts: { dispatch: 1, wait: 1 },
  matches: [
    {
      system_id: 7,
      hostname: 'web-1',
      environment: null,
      package_name: 'libc6',
      installed_version: '1',
      candidate_version: '2',
      architectures: [
        { arch: 'amd64', installed_epoch: null, installed_version: '1', candidate_version: '2' },
        { arch: 'i386', installed_epoch: 1, installed_version: '1', candidate_version: '2' },
      ],
      state: 'proposable',
      blocking: [],
      cves: [
        {
          cve_id: 'CVE-2023-4911',
          finding_key: 'CVE-2023-4911',
          finding_ids: [],
          advisory_ids: [],
          severity: 'high',
          fixed_version: '2',
          known_exploited: true,
          priority: 90,
          expected: 'fixed',
          reason: null,
          matches_rule: true,
          triggers: true,
        },
        {
          cve_id: 'CVE-2024-0002',
          finding_key: 'CVE-2024-0002',
          finding_ids: [],
          advisory_ids: [],
          severity: 'high',
          fixed_version: '3',
          known_exploited: false,
          priority: 10,
          expected: 'remains',
          reason: 'the candidate is below the fixed version',
          matches_rule: true,
          triggers: false,
        },
        {
          cve_id: 'CVE-2024-0003',
          finding_key: 'CVE-2024-0003',
          finding_ids: [],
          advisory_ids: [],
          severity: 'low',
          fixed_version: '2',
          known_exploited: false,
          priority: 1,
          expected: 'fixed',
          reason: null,
          matches_rule: false,
          triggers: false,
        },
      ],
      addressed_count: 1,
      remaining_count: 0,
      policy: { id: 1 },
      item: null,
      matched_cves: ['CVE-2023-4911', 'CVE-2024-0002'],
      triggers: ['CVE-2023-4911'],
      would: 'dispatch',
      would_reason: null,
    },
    {
      system_id: 8,
      hostname: 'web-2',
      environment: null,
      package_name: 'openssl',
      installed_version: '1',
      candidate_version: null,
      state: 'blocked',
      blocking: [],
      cves: [],
      addressed_count: 0,
      remaining_count: 1,
      policy: { id: 1 },
      item: null,
      matched_cves: ['CVE-2099-0001'],
      triggers: [],
      would: 'wait',
      would_reason: 'the package is held on this host',
    },
  ],
};

function route(handlers: Record<string, () => Response>) {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    const key = `${init?.method ?? 'GET'} ${String(url).replace('/api/backend/patch/remediation', '')}`;
    const handler = handlers[key];
    if (!handler) throw new Error(`unexpected request ${key}`);
    return handler();
  });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.mocked(toast.error).mockClear();
  auth.canWrite = true;
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('Patch remediation page', () => {
  it('cannot enable a rule until its definition has been previewed', async () => {
    let enabledWith: string | null = null;
    route({
      'GET /rules': () => json(200, { items: [rule()], total: 1 }),
      'GET /items?limit=100': () => json(200, { items: [], total: 0 }),
      'POST /rules/5/preview': () => json(200, preview),
      'POST /rules/5/enable': () => {
        return json(200, rule({ enabled: true }));
      },
    });
    fetchMock.mockImplementation(
      ((impl) => async (url: string, init?: RequestInit) => {
        if (String(url).endsWith('/rules/5/enable')) {
          enabledWith = JSON.parse(String(init?.body)).confirmation;
        }
        return impl(url, init);
      })(fetchMock.getMockImplementation() as (u: string, i?: RequestInit) => Promise<Response>),
    );
    render(<PatchRemediationPage />);
    const row = await screen.findByTestId('rule-row');
    const enable = row.querySelector('button[title="Preview the rule first"]') as HTMLButtonElement;
    expect(enable.disabled).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
    const shown = await screen.findByTestId('rule-preview');
    expect(shown.textContent).toContain('web-1 libc6: Would dispatch once approved');
    expect(shown.textContent).toContain('web-2 openssl: Would wait (the package is held on this host)');
    const active = screen.getByRole('button', { name: 'Enable' }) as HTMLButtonElement;
    await waitFor(() => expect(active.disabled).toBe(false));
    fireEvent.click(active);
    await waitFor(() => expect(enabledWith).toBe('conf-1'));
  });

  it('shows rules and items read-only to a caller who cannot write', async () => {
    auth.canWrite = false;
    route({
      'GET /rules': () => json(200, { items: [rule({ enabled: true })], total: 1 }),
      'GET /items?limit=100': () =>
        json(200, {
          items: [
            {
              id: 1,
              system_id: 7,
              package_name: 'libc6',
              status: 'approved',
              origin: 'rule',
              rule_ids: [5],
              actor_username: 'ops',
              plan_id: 9,
              execution_id: null,
              installed_version: '1',
              candidate_version: '2',
              cves: [{ cve_id: 'CVE-2023-4911', finding_key: 'CVE-2023-4911', expected: 'fixed' }],
              waiting: { code: 'window_closed', message: 'The window is closed.', resume: 'automatic' },
              verification: null,
              attempts: 0,
              last_evaluated_at: null,
            },
          ],
          total: 1,
        }),
    });
    render(<PatchRemediationPage />);
    expect((await screen.findByTestId('item-row')).textContent).toContain('The window is closed.');
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Disable' })).toBeNull();
    expect(screen.queryByRole('form', { name: 'New rule' })).toBeNull();
    expect(screen.getByRole('link', { name: 'Plan 9' }).getAttribute('href')).toBe(
      '/patch-update-plans/9',
    );
  });

  it('shows why a fix cannot be shown yet and withholds an invisible plan', async () => {
    route({
      'GET /rules': () => json(200, { items: [], total: 0 }),
      'GET /items?limit=100': () =>
        json(200, {
          items: [
            {
              id: 2,
              system_id: 7,
              package_name: 'libc6',
              status: 'verifying',
              origin: 'manual',
              rule_ids: [],
              actor_username: 'ops',
              plan_id: null,
              execution_id: null,
              installed_version: '1',
              candidate_version: '2',
              cves: [
                {
                  cve_id: 'CVE-2023-4911',
                  finding_key: 'CVE-2023-4911',
                  expected: 'fixed',
                  outcome: 'pending_verification',
                  pending_reason: 'no current finding for this CVE, so a fix cannot be shown',
                },
              ],
              waiting: null,
              verification: null,
              attempts: 1,
              last_evaluated_at: null,
            },
          ],
          total: 1,
        }),
    });
    render(<PatchRemediationPage />);
    const row = await screen.findByTestId('item-row');
    expect(row.textContent).toContain('pending_verification (no current finding for this CVE');
    expect(screen.queryByRole('link', { name: /Plan/ })).toBeNull();
  });

  it('creates a rule disabled from the form definition', async () => {
    let created: unknown = null;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const target = String(url).replace('/api/backend/patch/remediation', '');
      if (target === '/rules' && init?.method === 'POST') {
        created = JSON.parse(String(init.body));
        return json(201, rule());
      }
      if (target === '/rules') return json(200, { items: [], total: 0 });
      return json(200, { items: [], total: 0 });
    });
    render(<PatchRemediationPage />);
    const form = await screen.findByRole('form', { name: 'New rule' });
    fireEvent.change(form.querySelector('input[required]') as HTMLInputElement, {
      target: { value: 'Exploited' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create disabled rule' }));
    await waitFor(() => expect(created).not.toBeNull());
    expect(created).toEqual({
      name: 'Exploited',
      mode: 'stage',
      scope_kind: 'all',
      criteria: { kev_only: true },
    });
  });

  it('shows each change once with its revisions and the expected outcome of every CVE', async () => {
    route({
      'GET /rules': () => json(200, { items: [rule()], total: 1 }),
      'GET /items?limit=100': () => json(200, { items: [], total: 0 }),
      'POST /rules/5/preview': () => json(200, preview),
    });
    render(<PatchRemediationPage />);
    await screen.findByTestId('rule-row');
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
    const changes = await screen.findAllByTestId('preview-change');
    const first = changes[0].textContent ?? '';
    expect(changes).toHaveLength(2);
    expect(first).toContain('amd64 1 to 2; i386 1:1 to 2');
    expect(first).toContain('CVE-2023-4911: Expected to be fixed');
    expect(first).toContain(
      'CVE-2024-0002: Will remain open (the candidate is below the fixed version)',
    );
    // Every grouped CVE is listed, and only the one the rule selects and the
    // change fixes is named as the trigger.
    const cves = within(changes[0]).getAllByTestId('preview-cve');
    expect(cves).toHaveLength(3);
    expect(cves[0].textContent).toContain('triggers the rule');
    expect(cves[1].textContent).toContain(
      'selected by the rule but not fixed by this change, so it does not trigger',
    );
    expect(cves[2].textContent).toContain('not selected by the rule, so it does not trigger');
  });

  it('keeps enabling unavailable when the preview issued no confirmation', async () => {
    route({
      'GET /rules': () => json(200, { items: [rule()], total: 1 }),
      'GET /items?limit=100': () => json(200, { items: [], total: 0 }),
      'POST /rules/5/preview': () =>
        json(200, { ...preview, confirmation: null, confirmation_expires_at: null }),
    });
    render(<PatchRemediationPage />);
    await screen.findByTestId('rule-row');
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }));
    await screen.findByTestId('rule-preview');
    expect((screen.getByRole('button', { name: 'Enable' }) as HTMLButtonElement).disabled).toBe(
      true,
    );
  });

  it('lets a scoped maintainer pick a group the backend lists and creates a group rule', async () => {
    let created: unknown = null;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const target = String(url);
      if (target === '/api/backend/groups') {
        return json(200, [{ id: 4, name: 'Web tier', created_at: '', updated_at: '' }]);
      }
      if (target === '/api/backend/smart-groups') {
        return json(200, { smart_groups: [{ id: 9, name: 'Prod', enabled: true, member_count: 2 }] });
      }
      const path = target.replace('/api/backend/patch/remediation', '');
      if (path === '/rules' && init?.method === 'POST') {
        created = JSON.parse(String(init.body));
        return json(201, rule({ scope_kind: 'group', scope_id: 4 }));
      }
      return json(200, { items: [], total: 0 });
    });
    render(<PatchRemediationPage />);
    const form = await screen.findByRole('form', { name: 'New rule' });
    fireEvent.change(form.querySelector('input[required]') as HTMLInputElement, {
      target: { value: 'Web' },
    });
    const submit = screen.getByRole('button', { name: 'Create disabled rule' }) as HTMLButtonElement;
    fireEvent.change(screen.getByLabelText('Scope'), { target: { value: 'group' } });
    expect(submit.disabled).toBe(true); // a group must be chosen
    await screen.findByRole('option', { name: 'Web tier' });
    fireEvent.change(screen.getByLabelText('Group'), { target: { value: '4' } });
    expect(screen.queryByRole('option', { name: 'Prod' })).toBeNull();
    fireEvent.click(submit);
    await waitFor(() => expect(created).not.toBeNull());
    expect(created).toEqual({
      name: 'Web',
      mode: 'stage',
      scope_kind: 'group',
      scope_id: 4,
      criteria: { kev_only: true },
    });
  });
});

describe('Patch remediation draft preview', () => {
  const draftOf = (hostname: string): RulePreview => ({
    ...preview,
    rule_id: undefined,
    confirmation: null,
    confirmation_expires_at: null,
    matches: [{ ...preview.matches[0], hostname }],
  });

  // Draft previews stay pending until the test settles them, in any order.
  function serve() {
    const drafts: Array<(res: Response) => void> = [];
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const target = String(url);
      if (target === '/api/backend/groups') {
        return json(200, [
          { id: 4, name: 'Web tier', created_at: '', updated_at: '' },
          { id: 6, name: 'Db tier', created_at: '', updated_at: '' },
        ]);
      }
      if (target === '/api/backend/smart-groups') return json(200, { smart_groups: [] });
      if (target.endsWith('/rules/draft-preview')) {
        return new Promise<Response>((resolve) => drafts.push(resolve));
      }
      if (target.endsWith('/rules/5/preview')) return json(200, preview);
      if (target.endsWith('/rules') && init?.method === 'POST') return json(201, rule());
      if (target.endsWith('/rules')) return json(200, { items: [rule()], total: 1 });
      return json(200, { items: [], total: 0 });
    });
    return drafts;
  }

  async function openForm() {
    render(<PatchRemediationPage />);
    const form = await screen.findByRole('form', { name: 'New rule' });
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Draft' } });
    return form;
  }

  const requestDraft = () => fireEvent.click(screen.getByRole('button', { name: 'Preview draft' }));
  const settle = (resolve: (res: Response) => void, res: Response) =>
    act(async () => {
      resolve(res);
      await new Promise((done) => setTimeout(done, 0));
    });
  const change = (label: string, value: string) =>
    fireEvent.change(screen.getByLabelText(label), { target: { value } });

  async function chooseGroup() {
    change('Scope', 'group');
    await screen.findByRole('option', { name: 'Web tier' });
    change('Group', '4');
  }

  const edits: Array<[string, () => void, (() => Promise<void>)?]> = [
    ['action', () => change('Action', 'dispatch')],
    ['scope', () => change('Scope', 'group')],
    ['chosen group', () => change('Group', '6'), chooseGroup],
    ['known exploited filter', () => fireEvent.click(screen.getByLabelText('Known exploited only'))],
    ['minimum severity', () => change('Minimum severity', 'critical')],
    ['CVE identifiers', () => change('CVE identifiers (optional)', 'CVE-2099-0001')],
  ];

  it.each(edits)('discards a completed preview when the %s changes', async (_, edit, arrange) => {
    const drafts = serve();
    const form = await openForm();
    await arrange?.();
    requestDraft();
    await settle(drafts[0], json(200, draftOf('old-host')));
    expect(within(form).getByTestId('rule-preview').textContent).toContain('old-host');
    edit();
    expect(within(form).queryByTestId('rule-preview')).toBeNull();
  });

  it.each(edits)('ignores a late response after the %s changes', async (_, edit, arrange) => {
    const drafts = serve();
    const form = await openForm();
    await arrange?.();
    requestDraft();
    edit();
    await settle(drafts[0], json(200, draftOf('old-host')));
    expect(within(form).queryByTestId('rule-preview')).toBeNull();
  });

  it('keeps the newer preview when a superseded request resolves last', async () => {
    const drafts = serve();
    const form = await openForm();
    requestDraft();
    change('Minimum severity', 'critical');
    requestDraft();
    await settle(drafts[1], json(200, draftOf('new-host')));
    await settle(drafts[0], json(200, draftOf('old-host')));
    const shown = within(form).getByTestId('rule-preview').textContent;
    expect(shown).toContain('new-host');
    expect(shown).not.toContain('old-host');
  });

  it('does not show a superseded response while the newer request is pending', async () => {
    const drafts = serve();
    const form = await openForm();
    requestDraft();
    requestDraft();
    await settle(drafts[0], json(200, draftOf('old-host')));
    expect(within(form).queryByTestId('rule-preview')).toBeNull();
    await settle(drafts[1], json(200, draftOf('new-host')));
    expect(within(form).getByTestId('rule-preview').textContent).toContain('new-host');
  });

  it('reports a failed draft preview only while its definition is current', async () => {
    const drafts = serve();
    await openForm();
    requestDraft();
    change('Action', 'dispatch');
    await settle(drafts[0], json(500, { detail: 'stale failure' }));
    expect(toast.error).not.toHaveBeenCalled();
    requestDraft();
    await settle(drafts[1], json(500, { detail: 'current failure' }));
    expect(toast.error).toHaveBeenCalledTimes(1);
  });

  it('ignores a response that arrives after the rule was created', async () => {
    const drafts = serve();
    const form = await openForm();
    requestDraft();
    fireEvent.click(screen.getByRole('button', { name: 'Create disabled rule' }));
    await waitFor(() => expect(toast.success).toHaveBeenCalled());
    await settle(drafts[0], json(200, draftOf('old-host')));
    expect(within(form).queryByTestId('rule-preview')).toBeNull();
  });

  it('keeps the preview when only the name changes', async () => {
    const drafts = serve();
    const form = await openForm();
    requestDraft();
    change('Name', 'Renamed');
    await settle(drafts[0], json(200, draftOf('same-host')));
    change('Name', 'Renamed again');
    expect(within(form).getByTestId('rule-preview').textContent).toContain('same-host');
  });

  it('leaves a saved rule preview and its confirmation when the draft changes', async () => {
    serve();
    await openForm();
    const row = screen.getByTestId('rule-row');
    fireEvent.click(within(row).getByRole('button', { name: 'Preview' }));
    await within(row).findByTestId('rule-preview');
    change('Minimum severity', 'critical');
    expect(within(row).getByTestId('rule-preview')).toBeTruthy();
    expect((within(row).getByRole('button', { name: 'Enable' }) as HTMLButtonElement).disabled).toBe(
      false,
    );
  });
});
