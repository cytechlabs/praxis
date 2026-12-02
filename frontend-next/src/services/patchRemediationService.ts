/**
 * Patch remediation API client.
 *
 * Governed remediation of host CVEs: the package changes that would address
 * them, the plans staged for those changes, the operator-enabled rules, and the
 * "why is this waiting" detail for a finding. The backend decides eligibility,
 * the candidate version, approval, windows and fleet scope; nothing here
 * derives any of it.
 *
 * All routes go through the `/api/backend/...` proxy prefix.
 */
import { apiFetch, formatApiError } from '../utils/api';
import type { AdvisoryTone } from './patchAdvisoryService';

export type ExpectedOutcome = 'fixed' | 'remains';

export interface ProposalCve {
  cve_id: string | null;
  finding_key: string;
  finding_ids: string[];
  advisory_ids: number[];
  severity: string | null;
  fixed_version: string | null;
  known_exploited: boolean;
  priority: number | null;
  /** Whether this change is expected to close the CVE, or leave it open. */
  expected: ExpectedOutcome;
  reason: string | null;
  block_code?: string | null;
  outcome?: string;
  /** Why a fix cannot be shown yet: missing finding, stale or unordered evidence. */
  pending_reason?: string;
  /** In a rule preview: the rule's criteria select this CVE. */
  matches_rule?: boolean;
  /** In a rule preview: selected by the rule and expected to be fixed, so it triggers the rule. */
  triggers?: boolean;
  /** On a tracked item raised by a rule: whether this CVE triggered it. */
  trigger?: boolean | null;
}

export type ProposalState = 'proposable' | 'blocked' | 'review_only' | 'in_progress';

export interface ProposalBlock {
  code: string;
  message: string;
}

export interface ItemRef {
  id: number;
  status: string;
  origin: string;
  plan_id: number | null;
  execution_id: number | null;
}

export interface ProposalArchitecture {
  arch: string | null;
  installed_epoch: string | number | null;
  installed_version: string | null;
  candidate_version: string | null;
}

export interface Proposal {
  system_id: number;
  hostname: string;
  environment: string | null;
  package_name: string;
  installed_version: string | null;
  candidate_version: string | null;
  /** Installed and offered revision for each architecture the findings cover. */
  architectures?: ProposalArchitecture[];
  state: ProposalState;
  blocking: ProposalBlock[];
  cves: ProposalCve[];
  addressed_count: number;
  remaining_count: number;
  policy: { id: number | null; name?: string; requires_approval?: boolean } & Record<
    string,
    unknown
  >;
  item: ItemRef | null;
}

export interface ProposalList {
  items: Proposal[];
  total: number;
}

export interface PlanSelection {
  system_id: number;
  package_name: string;
}

export interface CreatePlansInput {
  selections: PlanSelection[];
  name?: string;
  description?: string;
  maintenance_window_id?: number;
  reboot_window_id?: number;
}

export interface RemediationItem {
  id: number;
  system_id: number;
  package_name: string;
  status: string;
  origin: 'manual' | 'rule';
  rule_ids: number[];
  actor_username: string | null;
  plan_id: number | null;
  execution_id: number | null;
  installed_version: string | null;
  candidate_version: string | null;
  cves: ProposalCve[];
  waiting: { code: string; message: string; resume: string } | null;
  verification: Record<string, unknown> | null;
  attempts: number;
  last_evaluated_at: string | null;
}

export interface CreatePlansResult {
  plans: Array<{ id: number; name: string; state: string }>;
  items: RemediationItem[];
  skipped: Array<{ system_id: number; package_name: string; code: string }>;
}

export interface ItemList {
  items: RemediationItem[];
  total: number;
}

export type RuleMode = 'stage' | 'dispatch';
export type RuleScopeKind = 'all' | 'system' | 'group' | 'smart_group';
export const RULE_SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
export type RuleSeverity = (typeof RULE_SEVERITIES)[number];

export interface RuleCriteria {
  kev_only: boolean;
  min_severity?: RuleSeverity | null;
  cve_ids?: string[] | null;
}

export interface RuleEvaluation {
  trigger: string;
  evaluated_at: string;
  staged: number;
  deduplicated: number;
  waiting: number;
  error?: string;
}

export interface RemediationRule {
  id: number;
  name: string;
  description: string | null;
  enabled: boolean;
  mode: RuleMode;
  scope_kind: RuleScopeKind;
  scope_id: number | null;
  criteria: RuleCriteria;
  created_by: number | null;
  enabled_by: number | null;
  enabled_at: string | null;
  last_evaluated_at: string | null;
  last_evaluation: RuleEvaluation | null;
}

export interface RuleInput {
  name: string;
  description?: string;
  mode: RuleMode;
  scope_kind: RuleScopeKind;
  scope_id?: number | null;
  criteria: RuleCriteria;
}

export type PreviewAction = 'stage' | 'dispatch' | 'wait';

export interface RulePreview {
  rule_id?: number;
  mode: RuleMode;
  /** Issued only by an operator's preview of a saved rule; enabling must quote it. */
  confirmation: string | null;
  confirmation_expires_at: string | null;
  evaluated_at: string;
  counts: Partial<Record<PreviewAction, number>>;
  matches: Array<
    Proposal & {
      matched_cves: string[];
      /** The CVEs the rule selects that this change is expected to fix. */
      triggers: string[];
      would: PreviewAction;
      would_reason: string | null;
    }
  >;
}

export interface WaitingDetail {
  finding_id: string;
  system_id: number;
  package: string;
  evaluated_at: string;
  state: string;
  blocking_condition: string;
  resume: 'automatic' | 'operator' | 'none';
  next_action: { code: string; label: string };
  item: { id: number; status: string; origin: string; rule_ids: number[] } | null;
  plan: { id: number; name: string; state: string; link: string } | null;
  approval: Record<string, unknown> | null;
  ring: { ring: string | null; resolution: string | null; wave_index: number | null } | null;
  canary: Record<string, unknown> | null;
  window: {
    state: string;
    usable: boolean;
    message: string;
    timezone: string;
    next_open_at?: string | null;
  } | null;
  scheduled_execution: { scheduled_start_at: string; timezone: string } | null;
  policy: Record<string, unknown>;
}

export class PatchRemediationApiError extends Error {
  status: number;
  detail: unknown;

  constructor(status: number, message: string, detail: unknown = null) {
    super(message);
    this.name = 'PatchRemediationApiError';
    this.status = status;
    this.detail = detail;
  }
}

async function expectOk(res: Response, label: string): Promise<void> {
  if (res.ok) return;
  let detail: unknown = null;
  try {
    detail = await res.clone().json();
  } catch {
    try {
      detail = await res.text();
    } catch {
      detail = null;
    }
  }
  const fallback = `${label} (${res.status})`;
  const message =
    typeof detail === 'string' && detail ? detail : formatApiError(detail, fallback);
  throw new PatchRemediationApiError(res.status, message || fallback, detail);
}

function query(params: Record<string, string | number | boolean | undefined>): string {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== '') search.set(key, String(value));
  });
  const text = search.toString();
  return text ? `?${text}` : '';
}

const JSON_HEADERS = { 'Content-Type': 'application/json' };
const BASE = '/api/backend/patch/remediation';

export async function listProposals(filter: {
  cve_id?: string;
  system_id?: number;
}): Promise<ProposalList> {
  const res = await apiFetch(`${BASE}/proposals${query({ ...filter })}`);
  await expectOk(res, 'list remediation proposals failed');
  return res.json();
}

export async function createPlans(input: CreatePlansInput): Promise<CreatePlansResult> {
  const res = await apiFetch(`${BASE}/plans`, {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify(input),
  });
  await expectOk(res, 'create remediation plans failed');
  return res.json();
}

export async function listItems(
  filter: { system_id?: number; status?: string; offset?: number; limit?: number } = {},
): Promise<ItemList> {
  const res = await apiFetch(`${BASE}/items${query({ ...filter })}`);
  await expectOk(res, 'list remediation items failed');
  return res.json();
}

export async function getWaiting(args: {
  system_id: number;
  finding_key: string;
  package: string;
  arch?: string;
}): Promise<WaitingDetail> {
  const res = await apiFetch(`${BASE}/waiting${query({ ...args })}`);
  await expectOk(res, 'fetch the waiting detail failed');
  return res.json();
}

export async function listRules(): Promise<{ items: RemediationRule[]; total: number }> {
  const res = await apiFetch(`${BASE}/rules`);
  await expectOk(res, 'list remediation rules failed');
  return res.json();
}

export async function createRule(input: RuleInput): Promise<RemediationRule> {
  const res = await apiFetch(`${BASE}/rules`, {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify(input),
  });
  await expectOk(res, 'create remediation rule failed');
  return res.json();
}

export async function updateRule(
  id: number,
  input: Partial<RuleInput>,
): Promise<RemediationRule> {
  const res = await apiFetch(`${BASE}/rules/${id}`, {
    method: 'PATCH',
    headers: JSON_HEADERS,
    body: JSON.stringify(input),
  });
  await expectOk(res, `update rule ${id} failed`);
  return res.json();
}

export async function deleteRule(id: number): Promise<void> {
  const res = await apiFetch(`${BASE}/rules/${id}`, { method: 'DELETE' });
  await expectOk(res, `delete rule ${id} failed`);
}

export async function previewDraftRule(input: RuleInput): Promise<RulePreview> {
  const res = await apiFetch(`${BASE}/rules/draft-preview`, {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify(input),
  });
  await expectOk(res, 'preview remediation rule failed');
  return res.json();
}

export async function previewRule(id: number): Promise<RulePreview> {
  const res = await apiFetch(`${BASE}/rules/${id}/preview`, { method: 'POST' });
  await expectOk(res, `preview rule ${id} failed`);
  return res.json();
}

export async function enableRule(id: number, confirmation: string): Promise<RemediationRule> {
  const res = await apiFetch(`${BASE}/rules/${id}/enable`, {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify({ confirmation }),
  });
  await expectOk(res, `enable rule ${id} failed`);
  return res.json();
}

export async function disableRule(id: number): Promise<RemediationRule> {
  const res = await apiFetch(`${BASE}/rules/${id}/disable`, { method: 'POST' });
  await expectOk(res, `disable rule ${id} failed`);
  return res.json();
}

export async function evaluateRule(id: number): Promise<RuleEvaluation> {
  const res = await apiFetch(`${BASE}/rules/${id}/evaluate`, { method: 'POST' });
  await expectOk(res, `evaluate rule ${id} failed`);
  return res.json();
}

// ---------------------------------------------------------------------------
// Display helpers
// ---------------------------------------------------------------------------

export const PROPOSAL_STATE_LABELS: Record<ProposalState, string> = {
  proposable: 'Ready to stage',
  blocked: 'Blocked',
  review_only: 'Review only',
  in_progress: 'Already tracked',
};

export const PROPOSAL_STATE_TONE: Record<ProposalState, AdvisoryTone> = {
  proposable: 'success',
  blocked: 'warning',
  review_only: 'neutral',
  in_progress: 'info',
};

export const EXPECTED_LABELS: Record<ExpectedOutcome, string> = {
  fixed: 'Expected to be fixed',
  remains: 'Will remain open',
};

export const ITEM_STATUS_LABELS: Record<string, string> = {
  staged: 'Staged for review',
  awaiting_approval: 'Awaiting approval',
  approved: 'Approved',
  in_progress: 'In progress',
  verifying: 'Verifying',
  held: 'Held',
  verified_fixed: 'Verified fixed',
  still_affected: 'Still affected',
  failed: 'Failed',
  canceled: 'Canceled',
};

export const ITEM_STATUS_TONE: Record<string, AdvisoryTone> = {
  staged: 'info',
  awaiting_approval: 'warning',
  approved: 'info',
  in_progress: 'info',
  verifying: 'warning',
  held: 'warning',
  verified_fixed: 'success',
  still_affected: 'danger',
  failed: 'danger',
  canceled: 'neutral',
};

export const RULE_MODE_LABELS: Record<RuleMode, string> = {
  stage: 'Stage plans for review',
  dispatch: 'Dispatch after approval',
};

export const PREVIEW_ACTION_LABELS: Record<PreviewAction, string> = {
  stage: 'Would stage',
  dispatch: 'Would dispatch once approved',
  wait: 'Would wait',
};

export const RESUME_LABELS: Record<WaitingDetail['resume'], string> = {
  automatic: 'Resumes automatically',
  operator: 'Needs an operator',
  none: 'Nothing to resume',
};
