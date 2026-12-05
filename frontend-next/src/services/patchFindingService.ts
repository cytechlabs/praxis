/**
 * Patch findings API client.
 *
 * Ranked, explainable patch priorities: the fleet and host views, outcome
 * groups, coverage, the exact-CVE lookup, and the two operator actions
 * (recheck inventory, review a potential match). The backend is the only
 * authority on verdicts, ranking and what may be remediated; nothing here
 * derives any of it.
 *
 * All routes go through the `/api/backend/...` proxy prefix.
 */
import { apiFetch, formatApiError } from '../utils/api';
import type { AdvisoryTone, KevStatus } from './patchAdvisoryService';

// ---------------------------------------------------------------------------
// Locked vocabularies (mirror backend constants)
// ---------------------------------------------------------------------------

export type FindingVerdict =
  | 'confirmed_affected'
  | 'potentially_vulnerable'
  | 'fixed'
  | 'not_applicable'
  | 'unknown';

export const FINDING_VERDICT_VALUES: FindingVerdict[] = [
  'confirmed_affected',
  'potentially_vulnerable',
  'fixed',
  'not_applicable',
  'unknown',
];

export type NextAction =
  | 'pending_vendor_fix'
  | 'pending_repository_update'
  | 'update_available'
  | 'fixed'
  | 'stale_evidence'
  | 'unassessed'
  | 'potentially_vulnerable'
  | 'pending_verification'
  | 'not_applicable';

export const NEXT_ACTION_VALUES: NextAction[] = [
  'pending_vendor_fix',
  'pending_repository_update',
  'update_available',
  'fixed',
  'stale_evidence',
  'unassessed',
  'potentially_vulnerable',
  'pending_verification',
  'not_applicable',
];

export type PriorityBand = 'urgent' | 'high' | 'medium' | 'low';
export const BAND_VALUES: PriorityBand[] = ['urgent', 'high', 'medium', 'low'];

export type RemediationStatus =
  | 'none'
  | 'planned'
  | 'awaiting_approval'
  | 'awaiting_window'
  | 'in_progress'
  | 'held'
  | 'skipped'
  | 'failed'
  | 'verification_pending'
  | 'reboot_pending'
  | 'still_affected'
  | 'verified_fixed'
  | 'unknown';

export const REMEDIATION_VALUES: RemediationStatus[] = [
  'none',
  'planned',
  'awaiting_approval',
  'awaiting_window',
  'in_progress',
  'held',
  'skipped',
  'failed',
  'verification_pending',
  'reboot_pending',
  'still_affected',
  'verified_fixed',
  'unknown',
];

export type ReviewDecision =
  | 'likely_affected'
  | 'likely_not_affected'
  | 'needs_investigation';

export const REVIEW_DECISION_VALUES: ReviewDecision[] = [
  'likely_affected',
  'likely_not_affected',
  'needs_investigation',
];

export type ReviewStatus = 'none' | 'current' | 'reopened';

export const FINDING_SEVERITY_VALUES = [
  'critical',
  'high',
  'medium',
  'low',
  'negligible',
  'unknown',
] as const;

// ---------------------------------------------------------------------------
// Read shapes
// ---------------------------------------------------------------------------

export interface ScoreComponent {
  key: string;
  label: string;
  points: number;
  max_points: number;
  status: 'known' | 'missing';
  value: unknown;
  detail: string;
}

export interface FindingPriority {
  score: number;
  max_score: number;
  band: PriorityBand;
  confidence: 'complete' | 'reduced';
  confidence_reasons: string[];
  components: ScoreComponent[];
  missing_inputs: string[];
  missing_evidence: string[];
  stale_evidence: string[];
  superseded_evidence: string[];
  summary: string;
}

export interface TimelineMoment {
  at: string | null;
  elapsed_seconds: number | null;
  missing?: string;
  version?: string | null;
  offered_now?: boolean;
}

export interface FindingTimeline {
  source: 'praxis_observation';
  /** `first_detected` and `fix_first_available` are for the host and CVE: the
   *  earliest across every package, architecture and episode. */
  scope: 'host_and_cve';
  first_detected: TimelineMoment;
  fix_first_available: TimelineMoment & { package?: string | null };
  /** This package and architecture alone. */
  package: { first_detected: TimelineMoment; fix_first_available: TimelineMoment };
  episode: number | null;
  episode_started_at: string | null;
  /** The current run of the finding; it restarts when a resolved finding returns. */
  episode_detail: {
    number: number | null;
    started: TimelineMoment;
    fix_first_available: TimelineMoment;
  };
}

export interface PotentialBasis {
  matched_on: string | null;
  matched_value: string | null;
  identity_level: string | null;
  vendor: string | null;
  product: string | null;
  package_name: string | null;
  alias: string | null;
  affected_ranges: Array<Record<string, unknown>>;
  default_status: string | null;
  range_result: string;
  reason: string | null;
  uncertainty: string[];
  record_revision: string | null;
}

export interface ReviewHistoryEntry {
  id: number;
  decision: ReviewDecision;
  reason: string;
  reviewed_by: string | null;
  reviewed_at: string;
  evidence_basis: string;
  applies_now: boolean;
}

export interface FindingReview {
  status: ReviewStatus;
  decision?: ReviewDecision;
  reason?: string;
  reviewed_by?: string | null;
  reviewed_at?: string;
  reopened_because?: string[];
  note?: string;
  /** The newest review's id: sent back with a new review so a review recorded
   *  meanwhile is detected. Null when the finding has never been reviewed. */
  event_id?: number | null;
  history?: ReviewHistoryEntry[];
}

export interface FindingRemediation {
  status: RemediationStatus;
  reason: string | null;
  plan_id: number | null;
  plan_name?: string;
  plan_state?: string;
  execution_id?: number | null;
  scheduled_start_at?: string | null;
  unrelated_plans?: Array<{ plan_id: number; why: string }>;
}

export interface FindingActivation {
  /** `true` only on proof: a current evaluation, fresh inventory and an
   *  installed revision at or above the fixed version. `null` is not proven. */
  installed: boolean | null;
  active: boolean | null;
  restart_outstanding: boolean | null;
  /** For a kernel package: the running kernel compared with the fixed version. */
  kernel?: {
    state: 'active' | 'reboot_pending' | 'unknown' | 'not_kernel';
    running: string | null;
    observed_at?: string | null;
    reason: string | null;
  } | null;
  note: string | null;
}

export interface FindingVendor {
  advisory_id: number;
  source_kind: string;
  source_advisory_id: string;
  title: string;
  severity: string;
  origin: string;
  source_revision: string | null;
  evaluated_revision?: string | null;
  state: string;
  fixed_version: string | null;
  backport_released: boolean | null;
  superseded: boolean;
  pending_reason: string | null;
  observed_at: string | null;
  freshness: string | null;
  evaluated_at: string | null;
}

export interface FindingEvaluation {
  /** False when the stored evaluation no longer matches current evidence. */
  current: boolean;
  reasons: string[];
  evaluated: {
    verdict: FindingVerdict;
    installed_version: string | null;
    fixed_version: string | null;
    advisory_revision: string | null;
    record_revision: string | null;
    evaluated_at: string | null;
  };
  current_evidence: {
    installed_version: string | null;
    installed_observed_at: string | null;
    advisory_revision: string | null;
    fixed_version: string | null;
    record_revision: string | null;
  };
}

export interface Finding {
  id: string;
  system_id: number;
  hostname: string;
  environment: string | null;
  distro_id: string | null;
  release: string | null;
  finding_key: string;
  cve_id: string | null;
  verdict: FindingVerdict;
  /** The verdict the stored evaluation reached, when it differs from `verdict`
   *  because that evaluation is no longer current. */
  evaluated_verdict: FindingVerdict;
  evaluation: FindingEvaluation;
  verdict_reason: string | null;
  next_action: { state: NextAction; label: string; why: string };
  package: {
    name: string;
    arch: string | null;
    installed_version: string | null;
    installed_epoch: number | null;
    candidate_version: string | null;
    fixed_version: string | null;
  };
  advisories: Array<{
    id: number;
    source_kind: string;
    source_advisory_id: string;
    severity: string;
    title: string;
  }>;
  vendor: FindingVendor | null;
  backport_released: boolean | null;
  potential: PotentialBasis | null;
  record: {
    cve_id: string;
    title: string | null;
    revision: string | null;
    observed_at: string | null;
    assigner: string | null;
  } | null;
  exploitation: {
    status: KevStatus;
    entry: { cve_id: string; due_date?: string | null; known_ransomware_use?: string | null } | null;
    catalog_freshness: string | null;
    catalog_revision: string | null;
    catalog_last_success_at: string | null;
    source: string;
  };
  evidence: {
    installed: { source: string; observed_at: string | null; state: string };
    repository: {
      state: string | null;
      reason: string | null;
      observed_at: string | null;
      candidate_version: string | null;
      source: string | null;
    };
    vendor_observed_at: string | null;
    match_evaluated_at: string | null;
  };
  timeline: FindingTimeline;
  remediation: FindingRemediation;
  activation: FindingActivation;
  review: FindingReview;
  /** Digest of the evidence a review is written against; sent back with it. */
  review_basis: string;
  priority: FindingPriority | null;
  missing_evidence: string[];
  last_change_at: string | null;
  links: { cve?: string | null; advisories?: Array<{ label: string; url: string }> } & Record<
    string,
    unknown
  >;
}

export type VerdictCounts = Record<FindingVerdict, number>;

export interface FindingCounts {
  findings: VerdictCounts;
  hosts: VerdictCounts;
  host_findings: VerdictCounts;
}

export interface FindingList {
  total: number;
  offset: number;
  limit: number;
  counts: FindingCounts;
  items: Finding[];
  generated_at: string;
  order: string;
}

export interface HostRollup {
  system_id: number;
  hostname: string;
  environment: string | null;
  distro_id: string | null;
  release: string | null;
  assessed: boolean;
  inventory_state: string;
  inventory_observed_at: string | null;
  repository_state: string | null;
  repository_observed_at: string | null;
  assessed_at: string | null;
  top_score: number | null;
  top_band: PriorityBand | null;
  top_finding: { id: string; cve_id: string | null; finding_key: string; package: string } | null;
  kev_findings: number;
  counts: FindingCounts;
  next_actions: Partial<Record<NextAction, number>>;
}

export interface HostRollupList {
  total: number;
  assessed: number;
  unassessed: number;
  offset: number;
  limit: number;
  items: HostRollup[];
  generated_at: string;
}

export interface HostFindings {
  host: HostRollup | null;
  items: Finding[];
  counts: FindingCounts;
  generated_at?: string;
}

export interface OutcomeGroups {
  groups: Array<{
    state: NextAction;
    label: string;
    findings: number;
    hosts: number;
    cves: number;
  }>;
  mixed_cves: Array<{ cve_id: string; outcomes: Partial<Record<NextAction, number>>; hosts: number }>;
  generated_at: string;
}

export interface FindingCoverage {
  hosts_total: number;
  hosts_assessed: number;
  hosts_unassessed: number;
  /** Assessed hosts whose assessment is stale, superseded or queued for recompute. */
  hosts_not_current: number;
  inventory: { fresh: number; stale: number; missing: number; max_age_hours: number };
  repository: { observed: number; unknown: number };
  supported_distributions: Array<{ distro_id: string; release: string }>;
  hosts_by_distribution: Array<{ distribution: string; hosts: number; assessed: number }>;
  last_feed_refresh_at: string | null;
  feeds: Array<{
    source_kind: string;
    enabled: boolean;
    freshness: string;
    last_success_at: string | null;
  }>;
  oldest_assessment_at: string | null;
  newest_assessment_at: string | null;
  complete: boolean;
  generated_at: string;
}

export type CveLookupStatus =
  | 'not_in_catalog'
  | 'no_hosts_in_scope'
  | 'incomplete_assessment'
  | 'assessed_no_affected_hosts'
  | 'affected_hosts';

export type CveHostGroup =
  | 'with_finding'
  | 'assessed_no_finding'
  | 'not_current'
  | 'unassessed';

export const CVE_HOST_GROUP_VALUES: CveHostGroup[] = [
  'with_finding',
  'assessed_no_finding',
  'not_current',
  'unassessed',
];

/** A host with no finding for the CVE, in the lookup drill-down. */
export interface CveLookupHost {
  kind: 'host';
  system_id: number;
  hostname: string;
  environment: string | null;
  distro_id: string | null;
  release: string | null;
  assessed: boolean;
  inventory_state: string;
  inventory_observed_at: string | null;
  assessed_at: string | null;
  outcome: 'no_finding_assessed' | 'assessment_not_current' | 'unassessed';
  not_current_reasons: string[];
  note: string;
}

export interface CveLookup {
  cve_id: string;
  status: CveLookupStatus;
  catalog: { present: boolean; sources: string[] };
  links: { cve: string };
  title: string | null;
  known_exploited: {
    status: KevStatus;
    entry: { cve_id: string; due_date?: string | null; known_ransomware_use?: string | null } | null;
  };
  counts: {
    hosts: VerdictCounts;
    findings: VerdictCounts;
    unassessed_hosts: number;
    /** Assessed hosts with no finding whose assessment is current. */
    assessed_hosts_without_finding: number;
    not_current_hosts_without_finding: number;
    hosts_by_outcome: Partial<Record<NextAction, number>>;
  };
  coverage: {
    hosts_in_scope: number;
    hosts_assessed: number;
    hosts_unassessed: number;
    hosts_with_stale_or_missing_inventory: number;
    hosts_not_current: number;
    stale_feeds: string[];
    complete: boolean;
    oldest_assessment_at: string | null;
    kev_catalog: Record<string, unknown>;
    feeds: Record<string, string>;
  };
  by_distribution: Array<{ distribution: string; hosts: VerdictCounts }>;
  filter: {
    verdict: FindingVerdict | null;
    outcome: NextAction | null;
    host_group: CveHostGroup | null;
    remediation?: RemediationStatus | null;
    fix?: 'published' | null;
  };
  item_kind: 'finding' | 'host';
  total: number;
  offset: number;
  limit: number;
  items: Array<Finding | CveLookupHost>;
  generated_at: string;
}

export interface FindingListFilters {
  verdict?: FindingVerdict;
  next_action?: NextAction;
  kev?: boolean;
  severity?: string;
  band?: PriorityBand;
  cve_id?: string;
  system_id?: number;
  review_status?: ReviewStatus;
  remediation?: RemediationStatus;
  include_closed?: boolean;
  offset?: number;
  limit?: number;
}

export interface ReviewInput {
  finding_key: string;
  package_name: string;
  package_arch: string;
  decision: ReviewDecision;
  reason: string;
  /** `review_basis` of the finding as shown to the operator. */
  evidence_basis: string;
  /** `review.event_id` of the finding as shown, or null when it had none. */
  previous_event_id: number | null;
}

export interface RecheckResult {
  scan: {
    status: string;
    scanned_at: string | null;
    scan_state: string | null;
    message: string | null;
  };
  host: HostRollup | null;
  counts: FindingCounts;
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class PatchFindingApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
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
  throw new PatchFindingApiError(res.status, message || fallback);
}

function query(params: Record<string, string | number | boolean | undefined>): string {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== '') search.set(key, String(value));
  });
  const text = search.toString();
  return text ? `?${text}` : '';
}

// ---------------------------------------------------------------------------
// CVE status changes
// ---------------------------------------------------------------------------

export type CveChangeKind =
  | 'exposure_confirmed'
  | 'vendor_fix_published'
  | 'update_available'
  | 'verification_pending'
  | 'verified_fixed'
  | 'still_affected';

export interface CveChangeTransition {
  kind: CveChangeKind;
  label: string;
  /** Hosts in the viewer's fleet scope that ever went through this change. */
  hosts: number;
  /** Of those, the hosts for which it still holds now. */
  current_hosts: number;
  /** When Praxis first observed it, however many times it repeated. */
  first_at: string | null;
  /** The most recent occurrence. */
  latest_at: string | null;
  /** The most separate times it happened to any one host, runs inside one episode
   *  included (1 when it never repeated). */
  episodes: number;
  /** Separate times it happened, summed over hosts. */
  occurrences?: number;
  /** Hosts it happened to more than once. */
  repeated_hosts?: number;
  /** When its most recent occurrences happened, oldest first. */
  occurrence_times?: string[];
  /** Exact-CVE page narrowed to the hosts this change is about. */
  href: string;
}

export interface CveChangeState {
  hosts: number;
  affected_hosts: number;
  hosts_with_update_offer: number;
  by_verdict: Record<string, number>;
  by_remediation: Record<string, number>;
  by_next_action: Record<string, number>;
}

export interface CveChange {
  cve_id: string;
  latest_change_at: string | null;
  first_change_at: string | null;
  transitions: CveChangeTransition[];
  /** Where the hosts that changed stand now, from the live findings. */
  current: CveChangeState;
  href: string;
}

export interface CveChanges {
  window_days: number;
  total: number;
  items: CveChange[];
  generated_at: string;
}

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------

const BASE = '/api/backend/patch/findings';

export async function listFindings(filters: FindingListFilters = {}): Promise<FindingList> {
  const res = await apiFetch(`${BASE}${query({ ...filters })}`);
  await expectOk(res, 'list patch findings failed');
  return res.json();
}

export async function listFindingHosts(
  opts: { offset?: number; limit?: number } = {},
): Promise<HostRollupList> {
  const res = await apiFetch(`${BASE}/hosts${query({ ...opts })}`);
  await expectOk(res, 'list host priorities failed');
  return res.json();
}

export async function getOutcomeGroups(): Promise<OutcomeGroups> {
  const res = await apiFetch(`${BASE}/outcomes`);
  await expectOk(res, 'fetch patch outcomes failed');
  return res.json();
}

export async function getCveChanges(opts: { limit?: number } = {}): Promise<CveChanges> {
  const res = await apiFetch(`${BASE}/changes${query({ ...opts })}`);
  await expectOk(res, 'fetch CVE status changes failed');
  return res.json();
}

export async function getFindingCoverage(): Promise<FindingCoverage> {
  const res = await apiFetch(`${BASE}/coverage`);
  await expectOk(res, 'fetch assessment coverage failed');
  return res.json();
}

export async function lookupCve(
  cveId: string,
  opts: {
    verdict?: FindingVerdict;
    outcome?: NextAction;
    host_group?: CveHostGroup;
    remediation?: RemediationStatus;
    fix?: 'published';
    offset?: number;
    limit?: number;
  } = {},
): Promise<CveLookup> {
  const res = await apiFetch(
    `${BASE}/cve/${encodeURIComponent(cveId.trim())}${query({ ...opts })}`,
  );
  await expectOk(res, `look up ${cveId} failed`);
  return res.json();
}

export async function getHostFindings(systemId: number): Promise<HostFindings> {
  const res = await apiFetch(`/api/backend/systems/${systemId}/patch-findings`);
  await expectOk(res, `fetch findings for host ${systemId} failed`);
  return res.json();
}

export async function recheckHostInventory(systemId: number): Promise<RecheckResult> {
  const res = await apiFetch(`/api/backend/systems/${systemId}/patch-findings/recheck`, {
    method: 'POST',
  });
  await expectOk(res, `recheck host ${systemId} failed`);
  return res.json();
}

export async function reviewPotentialMatch(
  systemId: number,
  input: ReviewInput,
): Promise<Finding> {
  const res = await apiFetch(`/api/backend/systems/${systemId}/patch-findings/reviews`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
  await expectOk(res, `review for host ${systemId} failed`);
  return res.json();
}

// ---------------------------------------------------------------------------
// Display helpers
// ---------------------------------------------------------------------------

export const VERDICT_LABELS: Record<FindingVerdict, string> = {
  confirmed_affected: 'Confirmed affected',
  potentially_vulnerable: 'Potentially vulnerable',
  fixed: 'Fixed',
  not_applicable: 'Not applicable',
  unknown: 'Unknown / not yet verified',
};

export const VERDICT_TONE: Record<FindingVerdict, AdvisoryTone> = {
  confirmed_affected: 'danger',
  potentially_vulnerable: 'warning',
  fixed: 'success',
  not_applicable: 'neutral',
  unknown: 'neutral',
};

export const NEXT_ACTION_LABELS: Record<NextAction, string> = {
  pending_vendor_fix: 'Pending vendor fix',
  pending_repository_update: 'Pending repository update',
  update_available: 'Update available',
  fixed: 'Fixed',
  stale_evidence: 'Stale evidence',
  unassessed: 'Unassessed',
  potentially_vulnerable: 'Potentially vulnerable',
  pending_verification: 'Pending verification',
  not_applicable: 'Not applicable',
};

export const NEXT_ACTION_TONE: Record<NextAction, AdvisoryTone> = {
  pending_vendor_fix: 'danger',
  pending_repository_update: 'warning',
  update_available: 'info',
  fixed: 'success',
  stale_evidence: 'warning',
  unassessed: 'neutral',
  potentially_vulnerable: 'warning',
  pending_verification: 'warning',
  not_applicable: 'neutral',
};

export const BAND_LABELS: Record<PriorityBand, string> = {
  urgent: 'Urgent',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

export const BAND_TONE: Record<PriorityBand, AdvisoryTone> = {
  urgent: 'danger',
  high: 'warning',
  medium: 'info',
  low: 'neutral',
};

export const REMEDIATION_LABELS: Record<RemediationStatus, string> = {
  none: 'No remediation planned',
  planned: 'Planned',
  awaiting_approval: 'Awaiting approval',
  awaiting_window: 'Awaiting window',
  in_progress: 'In progress',
  held: 'Held',
  skipped: 'Skipped',
  failed: 'Failed',
  verification_pending: 'Verification pending',
  reboot_pending: 'Reboot pending',
  still_affected: 'Still affected',
  verified_fixed: 'Verified fixed',
  unknown: 'Result unknown',
};

export const REMEDIATION_TONE: Record<RemediationStatus, AdvisoryTone> = {
  none: 'neutral',
  planned: 'info',
  awaiting_approval: 'warning',
  awaiting_window: 'info',
  in_progress: 'info',
  held: 'warning',
  skipped: 'warning',
  failed: 'danger',
  verification_pending: 'warning',
  reboot_pending: 'warning',
  still_affected: 'danger',
  verified_fixed: 'success',
  unknown: 'warning',
};

export const REVIEW_DECISION_LABELS: Record<ReviewDecision, string> = {
  likely_affected: 'Likely affected',
  likely_not_affected: 'Likely not affected',
  needs_investigation: 'Needs investigation',
};

export const CVE_LOOKUP_STATUS_LABELS: Record<CveLookupStatus, string> = {
  not_in_catalog: 'Not in the catalog',
  assessed_no_affected_hosts: 'Assessed: no affected hosts',
  affected_hosts: 'Affected hosts found',
  no_hosts_in_scope: 'No hosts in your scope',
  incomplete_assessment: 'Incomplete: assessments are missing or not current',
};

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;

/** The identifier in canonical form, or ``null`` when it is not a CVE ID. */
export function normalizeCveId(value: string): string | null {
  const text = value.trim();
  return CVE_PATTERN.test(text) ? text.toUpperCase() : null;
}

/** Elapsed time since a Praxis observation, in the largest sensible unit. */
export function formatElapsed(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || seconds < 0) return 'unknown';
  if (seconds < 60) return 'under a minute';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} minute${minutes === 1 ? '' : 's'}`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours} hour${hours === 1 ? '' : 's'}`;
  const days = Math.floor(hours / 24);
  return `${days} day${days === 1 ? '' : 's'}`;
}

/** The package in `name arch` form for display. */
export function packageLabel(finding: Pick<Finding, 'package'>): string {
  const { name, arch } = finding.package;
  return arch ? `${name} (${arch})` : name;
}
