/**
 * Patch remediation.
 *
 * Operator-enabled rules that stage or dispatch governed update plans for
 * host CVEs, and the remediation items they and operators have created. A rule
 * is created disabled, previewed, and enabled only against the preview it
 * quotes. A rule never bypasses approval, windows, rings or the start gate.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { toast } from 'sonner';
import MainLayout from '@/components/MainLayout';
import { Badge, Button, LoadingState, nativeSelectClass, PageHeader } from '@/components/ui';
import { useAuth } from '@/context/AuthContext';
import { listSmartGroups, type SmartGroupListItem } from '@/services/smartGroupService';
import { fetchGroups, type GroupResponse } from '@/services/systemService';
import {
  createRule,
  deleteRule,
  disableRule,
  enableRule,
  evaluateRule,
  EXPECTED_LABELS,
  ITEM_STATUS_LABELS,
  ITEM_STATUS_TONE,
  type ItemList,
  listItems,
  listRules,
  PREVIEW_ACTION_LABELS,
  previewDraftRule,
  previewRule,
  type RemediationRule,
  RULE_MODE_LABELS,
  RULE_SEVERITIES,
  type RuleInput,
  type RuleMode,
  type RulePreview,
  type RuleScopeKind,
  type RuleSeverity,
} from '@/services/patchRemediationService';

const errorText = (err: unknown, fallback: string) =>
  err instanceof Error ? err.message : fallback;

const revisions = (m: RulePreview['matches'][number]) => {
  const rows = m.architectures ?? [];
  if (rows.length === 0) {
    return `${m.installed_version ?? 'unknown'} to ${m.candidate_version ?? 'no candidate'}`;
  }
  return rows
    .map((a) => {
      const installed = `${a.installed_epoch ? `${a.installed_epoch}:` : ''}${a.installed_version ?? 'unknown'}`;
      return `${a.arch ? `${a.arch} ` : ''}${installed} to ${a.candidate_version ?? 'no candidate'}`;
    })
    .join('; ');
};

const PreviewView: React.FC<{ preview: RulePreview }> = ({ preview }) => (
  <div className="mt-2 rounded-md border border-border-subtle p-3 text-sm" data-testid="rule-preview">
    <p className="text-content">
      {Object.entries(preview.counts)
        .map(([k, n]) => `${n} ${PREVIEW_ACTION_LABELS[k as keyof typeof PREVIEW_ACTION_LABELS].toLowerCase()}`)
        .join(', ') || 'No current finding matches this rule.'}
    </p>
    <ul className="mt-2 space-y-2">
      {preview.matches.map((m) => (
        <li key={`${m.system_id}|${m.package_name}`} className="text-content-muted" data-testid="preview-change">
          <p>
            {m.hostname} {m.package_name}: {PREVIEW_ACTION_LABELS[m.would]}
            {m.would_reason ? ` (${m.would_reason})` : ''}
          </p>
          <p className="text-xs text-content-subtle">Revisions: {revisions(m)}</p>
          <ul className="mt-1 space-y-0.5 pl-3 text-xs">
            {m.cves.map((c) => (
              <li key={c.finding_key} data-testid="preview-cve">
                {c.cve_id ?? c.finding_key}: {EXPECTED_LABELS[c.expected]}
                {c.reason ? ` (${c.reason})` : ''}
                {' - '}
                {c.triggers
                  ? 'triggers the rule'
                  : c.matches_rule
                    ? 'selected by the rule but not fixed by this change, so it does not trigger'
                    : 'not selected by the rule, so it does not trigger'}
              </li>
            ))}
          </ul>
        </li>
      ))}
    </ul>
  </div>
);

const SCOPE_LABELS: Record<RuleScopeKind, string> = {
  all: 'Whole fleet',
  system: 'One host',
  group: 'A group',
  smart_group: 'A smart group',
};

const scopeText = (
  rule: RemediationRule,
  groups: GroupResponse[],
  smartGroups: SmartGroupListItem[],
) => {
  if (rule.scope_kind === 'all') return 'Scope: whole fleet';
  const named =
    rule.scope_kind === 'group'
      ? groups.find((g) => g.id === rule.scope_id)?.name
      : rule.scope_kind === 'smart_group'
        ? smartGroups.find((g) => g.id === rule.scope_id)?.name
        : undefined;
  return `Scope: ${SCOPE_LABELS[rule.scope_kind].toLowerCase()} ${named ?? `#${rule.scope_id}`}`;
};

const EMPTY_FORM = {
  name: '',
  mode: 'stage' as RuleMode,
  kevOnly: true,
  minSeverity: '' as RuleSeverity | '',
  cveIds: '',
  scopeKind: 'all' as RuleScopeKind,
  scopeId: '',
};

const PatchRemediationPage: React.FC = () => {
  const { canWrite } = useAuth();
  const [rules, setRules] = useState<RemediationRule[] | null>(null);
  const [items, setItems] = useState<ItemList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [previews, setPreviews] = useState<Record<number, RulePreview>>({});
  const [form, setForm] = useState(EMPTY_FORM);
  const [draft, setDraft] = useState<RulePreview | null>(null);
  const [groups, setGroups] = useState<GroupResponse[]>([]);
  const [smartGroups, setSmartGroups] = useState<SmartGroupListItem[]>([]);
  const [busy, setBusy] = useState(false);
  const latest = useRef(0);
  const latestDraft = useRef(0);

  const load = useCallback(async () => {
    const token = ++latest.current;
    try {
      const [r, i] = await Promise.all([listRules(), listItems({ limit: 100 })]);
      if (token !== latest.current) return;
      setRules(r.items);
      setItems(i);
      setError(null);
    } catch (err) {
      if (token !== latest.current) return;
      setError(errorText(err, 'Could not load remediation'));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Group pickers list only the groups the backend shows this caller.
  useEffect(() => {
    if (!canWrite) return;
    void fetchGroups()
      .then((g) => setGroups(Array.isArray(g) ? g : []))
      .catch(() => setGroups([]));
    void listSmartGroups()
      .then((g) => setSmartGroups(Array.isArray(g) ? g : []))
      .catch(() => setSmartGroups([]));
  }, [canWrite]);

  const input = (): RuleInput => {
    const cves = form.cveIds
      .split(/[\s,]+/)
      .map((c) => c.trim())
      .filter(Boolean);
    return {
      name: form.name.trim(),
      mode: form.mode,
      scope_kind: form.scopeKind,
      ...(form.scopeKind !== 'all' && form.scopeId ? { scope_id: Number(form.scopeId) } : {}),
      criteria: {
        kev_only: form.kevOnly,
        ...(form.minSeverity ? { min_severity: form.minSeverity } : {}),
        ...(cves.length ? { cve_ids: cves } : {}),
      },
    };
  };

  // A draft preview describes one definition. Dropping it also supersedes any
  // request still in flight, so a late response cannot restore it.
  const discardDraft = () => {
    latestDraft.current += 1;
    setDraft(null);
  };

  // The name does not select or act on anything, so it leaves the preview alone.
  const editDefinition = (change: Partial<Omit<typeof EMPTY_FORM, 'name'>>) => {
    setForm((prev) => ({ ...prev, ...change }));
    discardDraft();
  };

  const previewDraft = async () => {
    discardDraft();
    const token = latestDraft.current;
    try {
      const result = await previewDraftRule(input());
      if (token === latestDraft.current) setDraft(result);
    } catch (err) {
      if (token === latestDraft.current) toast.error(errorText(err, 'Could not preview the rule'));
    }
  };

  const run = async (action: () => Promise<unknown>, done?: string) => {
    setBusy(true);
    try {
      await action();
      if (done) toast.success(done);
      await load();
    } catch (err) {
      toast.error(errorText(err, 'The request failed'));
    } finally {
      setBusy(false);
    }
  };

  const preview = async (rule: RemediationRule) => {
    try {
      const result = await previewRule(rule.id);
      setPreviews((prev) => ({ ...prev, [rule.id]: result }));
    } catch (err) {
      toast.error(errorText(err, 'Could not preview the rule'));
    }
  };

  return (
    <MainLayout>
      <Head>
        <title>Patch Remediation</title>
      </Head>
      <PageHeader
        title="Patch Remediation"
        subtitle="Rules that stage or dispatch governed update plans for host CVEs, and the items they track."
      />
      <div className="space-y-6 p-4">
        {error && (
          <p role="alert" className="text-danger-fg">
            {error}
          </p>
        )}
        {!rules && !error && <LoadingState label="Loading remediation..." />}
        {rules && (
          <section aria-label="Rules" className="space-y-3">
            <h2 className="text-base font-medium text-content">Rules</h2>
            <p className="text-sm text-content-muted">
              A rule acts with the authority of the operator who enabled it. Plans it raises still
              follow each host&apos;s patch policy for approval, rings, windows and reboots.
              Changing a rule disables it until it is previewed and enabled again.
            </p>
            {rules.length === 0 && (
              <p className="text-sm text-content-muted">No remediation rules yet.</p>
            )}
            <ul className="space-y-2">
              {rules.map((rule) => (
                <li
                  key={rule.id}
                  className="rounded-md border border-border-subtle p-3"
                  data-testid="rule-row"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-content">{rule.name}</span>
                    <Badge variant={rule.enabled ? 'success' : 'neutral'}>
                      {rule.enabled ? 'Enabled' : 'Disabled'}
                    </Badge>
                    <Badge variant="info">{RULE_MODE_LABELS[rule.mode]}</Badge>
                  </div>
                  <p className="mt-1 text-sm text-content-muted">
                    {scopeText(rule, groups, smartGroups)}
                  </p>
                  <p className="mt-1 text-sm text-content-muted">
                    {[
                      rule.criteria.kev_only ? 'known exploited' : null,
                      rule.criteria.min_severity ? `severity ${rule.criteria.min_severity}+` : null,
                      rule.criteria.cve_ids?.length ? rule.criteria.cve_ids.join(', ') : null,
                    ]
                      .filter(Boolean)
                      .join('; ')}
                  </p>
                  {rule.last_evaluation && (
                    <p className="mt-1 text-xs text-content-subtle">
                      {rule.last_evaluation.error
                        ? `Last evaluation could not act: ${rule.last_evaluation.error}`
                        : `Last evaluation: ${rule.last_evaluation.staged} staged, ${rule.last_evaluation.deduplicated} already tracked, ${rule.last_evaluation.waiting} waiting`}
                    </p>
                  )}
                  <div className="mt-2 flex flex-wrap gap-2">
                    <Button size="sm" variant="secondary" onClick={() => void preview(rule)}>
                      Preview
                    </Button>
                    {canWrite && !rule.enabled && (
                      <Button
                        size="sm"
                        disabled={busy || !previews[rule.id]?.confirmation}
                        title={
                          previews[rule.id]?.confirmation ? undefined : 'Preview the rule first'
                        }
                        onClick={() => {
                          const confirmation = previews[rule.id]?.confirmation;
                          if (!confirmation) return;
                          void run(() => enableRule(rule.id, confirmation), 'Rule enabled').finally(
                            () =>
                              setPreviews((prev) =>
                                Object.fromEntries(
                                  Object.entries(prev).filter(([id]) => Number(id) !== rule.id),
                                ),
                              ),
                          );
                        }}
                      >
                        Enable
                      </Button>
                    )}
                    {canWrite && rule.enabled && (
                      <>
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={busy}
                          onClick={() => void run(() => evaluateRule(rule.id), 'Rule evaluated')}
                        >
                          Evaluate now
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={busy}
                          onClick={() => void run(() => disableRule(rule.id), 'Rule disabled')}
                        >
                          Disable
                        </Button>
                      </>
                    )}
                    {canWrite && (
                      <Button
                        size="sm"
                        variant="danger"
                        disabled={busy}
                        onClick={() => void run(() => deleteRule(rule.id), 'Rule deleted')}
                      >
                        Delete
                      </Button>
                    )}
                  </div>
                  {previews[rule.id] && <PreviewView preview={previews[rule.id]} />}
                </li>
              ))}
            </ul>
            {canWrite && (
              <form
                className="space-y-2 rounded-md border border-border-subtle p-3"
                aria-label="New rule"
                onSubmit={(e) => {
                  e.preventDefault();
                  void run(async () => {
                    await createRule(input());
                    setForm(EMPTY_FORM);
                    discardDraft();
                  }, 'Rule created disabled; preview and enable it');
                }}
              >
                <h3 className="font-medium text-content">New rule</h3>
                <label className="block text-sm">
                  Name
                  <input
                    className={nativeSelectClass}
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    required
                  />
                </label>
                <label className="block text-sm">
                  Action
                  <select
                    className={nativeSelectClass}
                    value={form.mode}
                    onChange={(e) => editDefinition({ mode: e.target.value as RuleMode })}
                  >
                    {(Object.keys(RULE_MODE_LABELS) as RuleMode[]).map((m) => (
                      <option key={m} value={m}>
                        {RULE_MODE_LABELS[m]}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block text-sm">
                  Scope
                  <select
                    className={nativeSelectClass}
                    value={form.scopeKind}
                    onChange={(e) =>
                      editDefinition({ scopeKind: e.target.value as RuleScopeKind, scopeId: '' })
                    }
                  >
                    {(['all', 'group', 'smart_group'] as RuleScopeKind[]).map((k) => (
                      <option key={k} value={k}>
                        {SCOPE_LABELS[k]}
                      </option>
                    ))}
                  </select>
                </label>
                {form.scopeKind !== 'all' && (
                  <label className="block text-sm">
                    {form.scopeKind === 'group' ? 'Group' : 'Smart group'}
                    <select
                      className={nativeSelectClass}
                      value={form.scopeId}
                      onChange={(e) => editDefinition({ scopeId: e.target.value })}
                      required
                    >
                      <option value="">Choose...</option>
                      {(form.scopeKind === 'group' ? groups : smartGroups).map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </select>
                  </label>
                )}
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={form.kevOnly}
                    onChange={(e) => editDefinition({ kevOnly: e.target.checked })}
                  />
                  Known exploited only
                </label>
                <label className="block text-sm">
                  Minimum severity
                  <select
                    className={nativeSelectClass}
                    value={form.minSeverity}
                    onChange={(e) =>
                      editDefinition({ minSeverity: e.target.value as RuleSeverity | '' })
                    }
                  >
                    <option value="">Any</option>
                    {RULE_SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block text-sm">
                  CVE identifiers (optional)
                  <input
                    className={nativeSelectClass}
                    value={form.cveIds}
                    onChange={(e) => editDefinition({ cveIds: e.target.value })}
                    placeholder="CVE-2024-0001, CVE-2024-0002"
                  />
                </label>
                <div className="flex gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={busy || !form.name.trim() || (form.scopeKind !== 'all' && !form.scopeId)}
                    onClick={() => void previewDraft()}
                  >
                    Preview draft
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={busy || !form.name.trim() || (form.scopeKind !== 'all' && !form.scopeId)}
                  >
                    Create disabled rule
                  </Button>
                </div>
                {draft && <PreviewView preview={draft} />}
              </form>
            )}
          </section>
        )}
        {items && (
          <section aria-label="Items" className="space-y-2">
            <h2 className="text-base font-medium text-content">Tracked package changes</h2>
            {items.items.length === 0 && (
              <p className="text-sm text-content-muted">No remediation items yet.</p>
            )}
            <ul className="space-y-2">
              {items.items.map((item) => (
                <li
                  key={item.id}
                  className="rounded-md border border-border-subtle p-3 text-sm"
                  data-testid="item-row"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-content">{item.package_name}</span>
                    <span className="text-content-muted">host {item.system_id}</span>
                    <Badge variant={ITEM_STATUS_TONE[item.status] ?? 'neutral'}>
                      {ITEM_STATUS_LABELS[item.status] ?? item.status}
                    </Badge>
                    <span className="text-content-subtle">
                      {item.origin === 'rule' ? 'by rule' : `by ${item.actor_username ?? 'an operator'}`}
                    </span>
                  </div>
                  <p className="mt-1 text-content-muted">
                    {item.cves
                      .map((c) => {
                        const reason = c.pending_reason ? ` (${c.pending_reason})` : '';
                        return `${c.cve_id ?? c.finding_key}: ${c.outcome ?? c.expected}${reason}`;
                      })
                      .join('; ')}
                  </p>
                  {item.waiting && <p className="mt-1 text-content-muted">{item.waiting.message}</p>}
                  {item.plan_id != null && (
                    <Link href={`/patch-update-plans/${item.plan_id}`} className="text-accent-fg underline">
                      Plan {item.plan_id}
                    </Link>
                  )}
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </MainLayout>
  );
};

export default PatchRemediationPage;
