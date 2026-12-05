/**
 * Patch advisory API client.
 *
 * Operator surface over native distribution advisories: read/list/detail,
 * fleet + per-host applicability, an operator-triggered host applicability
 * recompute, and operator-triggered advisory import (raw native payloads)
 * plus import-run history.
 *
 * All routes go through the `/api/backend/...` proxy prefix.
 */
import { apiFetch, formatApiError } from '../utils/api';

// ---------------------------------------------------------------------------
// Locked vocabularies (mirror backend constants)
// ---------------------------------------------------------------------------

export type AdvisorySourceKind =
  | 'ubuntu_usn'
  | 'debian_security'
  | 'redhat_updateinfo';

/** Every refreshable source: the advisory publishers and the enrichment feeds. */
export type FeedSourceKind = AdvisorySourceKind | 'cisa_kev' | 'cve_list_v5';

export const ENRICHMENT_SOURCE_KINDS: FeedSourceKind[] = ['cisa_kev', 'cve_list_v5'];

export function isEnrichmentSource(kind: FeedSourceKind): boolean {
  return ENRICHMENT_SOURCE_KINDS.includes(kind);
}

export type AdvisoryClass =
  | 'security'
  | 'bugfix'
  | 'enhancement'
  | 'other';

export type AdvisorySeverity =
  | 'critical'
  | 'high'
  | 'medium'
  | 'low'
  | 'negligible'
  | 'unknown';

export type AdvisoryDistroFamily = 'debian' | 'rhel';

export type ApplicabilityState =
  | 'applicable'
  | 'fixed'
  | 'not_applicable'
  | 'unknown';

export type AdvisoryOrigin = 'manual' | 'feed';

export type AdvisoryStatusFilter = 'active' | 'withdrawn' | 'all';

export type FixedPackageKind = 'binary' | 'source';

export type VendorState = 'fixed' | 'affected' | 'not_affected';

export type BackportKind = 'vendor_backport' | 'upstream';

export const ADVISORY_SOURCE_KIND_VALUES: AdvisorySourceKind[] = [
  'ubuntu_usn',
  'debian_security',
  'redhat_updateinfo',
];
export const ADVISORY_CLASS_VALUES: AdvisoryClass[] = [
  'security',
  'bugfix',
  'enhancement',
  'other',
];
export const ADVISORY_SEVERITY_VALUES: AdvisorySeverity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'negligible',
  'unknown',
];
export const ADVISORY_DISTRO_FAMILY_VALUES: AdvisoryDistroFamily[] = [
  'debian',
  'rhel',
];
export const APPLICABILITY_STATE_VALUES: ApplicabilityState[] = [
  'applicable',
  'fixed',
  'not_applicable',
  'unknown',
];

// ---------------------------------------------------------------------------
// Read shapes (mirror backend Pydantic schemas)
// ---------------------------------------------------------------------------

export interface PatchAdvisory {
  id: number;
  source_kind: AdvisorySourceKind;
  source_advisory_id: string;
  advisory_class: AdvisoryClass;
  severity: AdvisorySeverity;
  title: string;
  summary: string | null;
  distro_family: AdvisoryDistroFamily;
  published_at: string | null;
  source_updated_at: string | null;
  cve_ids: string[] | null;
  external_refs: string[] | null;
  raw: Record<string, unknown> | null;
  digest: string;
  origin: AdvisoryOrigin;
  source_revision: string | null;
  withdrawn_at: string | null;
  /** When the publisher statement was last committed; not the feed's freshness. */
  vendor_observed_at?: string | null;
  withdrawn_reason: string | null;
  /** Exploitation standing by exact CVE identifier; informs priority only. */
  prioritization?: Prioritization | null;
  created_at: string;
  updated_at: string;
}

export type KevStatus =
  | 'listed'
  | 'removed'
  | 'not_listed'
  | 'unknown'
  | 'no_cve_id';

export interface KevEntry {
  cve_id: string;
  vendor_project: string | null;
  product: string | null;
  vulnerability_name: string | null;
  date_added: string | null;
  due_date: string | null;
  known_ransomware_use: string | null;
  required_action: string | null;
  short_description: string | null;
  notes: string | null;
  cwes: string[];
  catalog_revision: string | null;
  origin: 'feed' | 'import';
  first_seen_at: string | null;
  last_seen_at: string | null;
  removed_at: string | null;
  removed_reason: string | null;
}

export interface KevCatalogState {
  /** False until a catalog has been loaded; nothing is "not listed" before. */
  known: boolean;
  enabled: boolean;
  freshness: FeedFreshnessState;
  revision: string | null;
  released_at: string | null;
  last_success_at: string | null;
  offline: boolean;
}

export interface Prioritization {
  kev: {
    status: KevStatus;
    entries: KevEntry[];
    removed_entries: KevEntry[];
    catalog: KevCatalogState;
  };
}

export interface PatchAdvisoryFixedPackage {
  id: number;
  advisory_id: number;
  distro_id: string;
  distro_release: string;
  package_name: string;
  fixed_version: string | null;
  package_kind: FixedPackageKind;
  /** Empty string means the target applies to every architecture. */
  arch: string;
  /** RPM module stream (name:stream); empty for a non-modular package. */
  module: string;
  vendor_state: VendorState;
  backport: BackportKind | null;
  evidence: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
}

export interface PatchAdvisoryDetail extends PatchAdvisory {
  fixed_packages: PatchAdvisoryFixedPackage[];
}

export interface HostAdvisoryRow {
  id: number;
  system_id: number;
  advisory_id: number;
  fixed_package_id: number | null;
  package_name: string;
  /** Architecture of the installed package this row is about, when recorded. */
  package_arch?: string | null;
  installed_version: string | null;
  required_version: string | null;
  state: ApplicabilityState;
  reason: string | null;
  evaluated_at: string;
  advisory_revision?: string | null;
  /** Null on rows evaluated before evidence was recorded. */
  evidence?: HostAdvisoryEvidence | null;
  prioritization?: Prioritization | null;
  advisory: PatchAdvisory;
}

export type RepositoryEvidenceState = 'candidate' | 'none' | 'unknown';

export type AdvisoryEligibility =
  | 'eligible'
  | 'awaiting_vendor_fix'
  | 'repository_behind'
  | 'repository_unknown'
  | 'not_needed'
  | 'not_applicable'
  | 'pending_reassessment'
  | 'unknown';

export interface HostAdvisoryEvidence {
  host: {
    distro_id: string | null;
    release: string | null;
    facts_collected_at: string | null;
  };
  vendor: {
    source_kind: AdvisorySourceKind;
    source_advisory_id: string;
    source_revision: string | null;
    /** When the vendor statement was last observed; not the revision. */
    observed_at?: string | null;
    /**
     * True when the publisher has since corrected the advisory: revision, fix
     * and observation time here are those of the statement the finding was
     * evaluated against, not the one now published.
     */
    superseded?: boolean;
    origin: AdvisoryOrigin;
    distro_id: string;
    release: string;
    release_exact: boolean;
    state: VendorState;
    package_kind: FixedPackageKind;
    package_name: string;
    arch: string | null;
    module?: string | null;
    fixed_version: string | null;
    backport: BackportKind | null;
    publisher: string | null;
    urgency: string | null;
  } | null;
  repository: {
    state: RepositoryEvidenceState;
    reason: string | null;
    observed_at: string | null;
    candidate_version: string | null;
    /** The candidate's own epoch; null when the listing did not report one. */
    candidate_epoch?: number | null;
    candidate_arch?: string | null;
    update_type: string | null;
    source?: string | null;
  };
  installed: {
    name: string;
    version: string;
    epoch: number | null;
    architecture: string | null;
    source_name: string | null;
    source_version: string | null;
    compared_revision: string | null;
    distro_id: string | null;
    release: string | null;
    observed_at: string | null;
  } | null;
  eligibility: AdvisoryEligibility;
  /** Present while the finding waits for its host to be reassessed. */
  pending?: {
    reason: string;
    /** The statement now published, with its own revision and time. */
    current: {
      source_revision: string | null;
      observed_at: string | null;
    };
  };
}

export interface HostAdvisoryCounts {
  system_id: number;
  counts: Record<ApplicabilityState, number>;
  /**
   * Slice 4-a: true iff the host has no usable
   * `HostFacts.distro_id_facts` / `HostFacts.distro_release` — same
   * predicate the Slice 2 resolver uses to short-circuit
   * applicability computation. Surfaced on the counts endpoint so
   * the per-host card can render the facts-missing callout on
   * initial load (before any operator-triggered recompute).
   */
  host_facts_missing: boolean;
}

export interface FleetAdvisoryCounts {
  severity: Record<AdvisorySeverity, number>;
  advisory_class: Record<AdvisoryClass, number>;
  total: number;
}

export interface ApplicabilityResultBody {
  system_id: number;
  counts: Record<ApplicabilityState, number>;
  rows_added: number;
  rows_updated: number;
  rows_removed: number;
  advisories_touched: number;
  host_facts_missing: boolean;
  changed: boolean;
}

export type AdvisoryImportStatus = 'success' | 'partial' | 'failed';
export type AdvisoryImportAction =
  | 'imported'
  | 'refreshed'
  | 'unchanged'
  | 'error';

export interface PatchAdvisoryImportRun {
  id: number;
  source_kind: AdvisorySourceKind;
  status: AdvisoryImportStatus;
  started_at: string;
  finished_at: string | null;
  imported_count: number;
  refreshed_count: number;
  unchanged_count: number;
  error_count: number;
  error_details: Array<{ source_advisory_id?: string; error?: string }> | null;
  created_by: number;
  created_at: string;
}

export interface AdvisoryImportOutcome {
  source_advisory_id: string;
  action: AdvisoryImportAction;
  advisory_id: number | null;
  error: string | null;
}

export interface AdvisoryImportResponse {
  run: PatchAdvisoryImportRun;
  outcomes: AdvisoryImportOutcome[];
}

// ---------------------------------------------------------------------------
// Error handling
// ---------------------------------------------------------------------------

async function _bodyDetail(res: Response): Promise<string> {
  try {
    const data = await res.clone().json();
    if (data && typeof data === 'object') {
      if (typeof data.detail === 'string') return data.detail;
      if (data.detail) return JSON.stringify(data.detail);
    }
  } catch {
    // fall through
  }
  try {
    return await res.text();
  } catch {
    return '';
  }
}

export class PatchAdvisoryApiError extends Error {
  status: number;
  detail: unknown;
  constructor(status: number, message: string, detail?: unknown) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

async function _expect(res: Response, label: string): Promise<void> {
  if (res.ok) return;
  let detail: unknown = null;
  try {
    detail = await res.clone().json();
  } catch {
    detail = await _bodyDetail(res);
  }
  const fallback = `${label} (${res.status})`;
  const msg =
    typeof detail === 'string' && detail ? detail : formatApiError(detail, fallback);
  throw new PatchAdvisoryApiError(res.status, msg || fallback, detail);
}

// ---------------------------------------------------------------------------
// Advisory list / detail / fleet counts
// ---------------------------------------------------------------------------

export interface ListAdvisoriesOpts {
  source_kind?: AdvisorySourceKind;
  advisory_class?: AdvisoryClass;
  severity?: AdvisorySeverity;
  distro_family?: AdvisoryDistroFamily;
  /** Defaults to active on the server. */
  status?: AdvisoryStatusFilter;
  offset?: number;
  limit?: number;
  /** Only advisories that do (true) or do not (false) name a KEV-listed CVE. */
  kev?: boolean;
}

export async function listPatchAdvisories(
  opts: ListAdvisoriesOpts = {},
): Promise<PatchAdvisory[]> {
  const params = new URLSearchParams();
  if (opts.source_kind) params.set('source_kind', opts.source_kind);
  if (opts.advisory_class) params.set('advisory_class', opts.advisory_class);
  if (opts.severity) params.set('severity', opts.severity);
  if (opts.distro_family) params.set('distro_family', opts.distro_family);
  if (opts.status) params.set('status', opts.status);
  if (opts.kev !== undefined) params.set('kev', String(opts.kev));
  if (opts.offset !== undefined) params.set('offset', String(opts.offset));
  if (opts.limit !== undefined) params.set('limit', String(opts.limit));
  const qs = params.toString();
  const res = await apiFetch(
    `/api/backend/patch/advisories${qs ? `?${qs}` : ''}`,
  );
  await _expect(res, 'list patch advisories failed');
  return res.json();
}

export async function getPatchAdvisory(
  id: number,
): Promise<PatchAdvisoryDetail> {
  const res = await apiFetch(`/api/backend/patch/advisories/${id}`);
  await _expect(res, `get patch advisory ${id} failed`);
  return res.json();
}

export async function getFleetAdvisoryCounts(): Promise<FleetAdvisoryCounts> {
  const res = await apiFetch('/api/backend/patch/advisories/counts');
  await _expect(res, 'fetch fleet advisory counts failed');
  return res.json();
}

// ---------------------------------------------------------------------------
// Per-host advisories
// ---------------------------------------------------------------------------

export async function listHostAdvisories(
  systemId: number,
  opts: { state?: ApplicabilityState; offset?: number; limit?: number } = {},
): Promise<HostAdvisoryRow[]> {
  const params = new URLSearchParams();
  if (opts.state) params.set('state', opts.state);
  if (opts.offset !== undefined) params.set('offset', String(opts.offset));
  if (opts.limit !== undefined) params.set('limit', String(opts.limit));
  const qs = params.toString();
  const res = await apiFetch(
    `/api/backend/systems/${systemId}/patch-advisories${qs ? `?${qs}` : ''}`,
  );
  await _expect(res, `list host ${systemId} advisories failed`);
  return res.json();
}

export async function getHostAdvisoryCounts(
  systemId: number,
): Promise<HostAdvisoryCounts> {
  const res = await apiFetch(
    `/api/backend/systems/${systemId}/patch-advisories/counts`,
  );
  await _expect(res, `fetch host ${systemId} advisory counts failed`);
  return res.json();
}

export async function recomputeHostAdvisories(
  systemId: number,
): Promise<ApplicabilityResultBody> {
  const res = await apiFetch(
    `/api/backend/systems/${systemId}/patch-advisories/recompute`,
    { method: 'POST' },
  );
  await _expect(res, `recompute host ${systemId} advisories failed`);
  return res.json();
}

// ---------------------------------------------------------------------------
// Operator import + import-run history
// ---------------------------------------------------------------------------

export async function listAdvisoryImportRuns(
  opts: { source_kind?: AdvisorySourceKind; limit?: number } = {},
): Promise<PatchAdvisoryImportRun[]> {
  const params = new URLSearchParams();
  if (opts.source_kind) params.set('source_kind', opts.source_kind);
  if (opts.limit !== undefined) params.set('limit', String(opts.limit));
  const qs = params.toString();
  const res = await apiFetch(
    `/api/backend/patch/advisories/imports${qs ? `?${qs}` : ''}`,
  );
  await _expect(res, 'list advisory import runs failed');
  return res.json();
}

/**
 * Import one or more raw native advisory payloads. `payloads` are the
 * raw source shapes (Ubuntu USN / Debian security / Red Hat updateinfo
 * JSON); the backend normalizes them before storage. Admin/maintainer
 * only — read-only users get a 403.
 */
export async function importAdvisories(
  sourceKind: AdvisorySourceKind,
  payloads: Record<string, unknown>[],
): Promise<AdvisoryImportResponse> {
  const res = await apiFetch('/api/backend/patch/advisories/imports', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source_kind: sourceKind, payloads }),
  });
  await _expect(res, 'import advisories failed');
  return res.json();
}

// ---------------------------------------------------------------------------
// Feed sources, runs, and fleet assessment
// ---------------------------------------------------------------------------

export type FeedFreshnessState = 'disabled' | 'never' | 'fresh' | 'stale';

export type FeedRunStatus =
  | 'success'
  | 'unchanged'
  | 'failed'
  | 'interrupted'
  | 'skipped_offline';

export type FeedRunTrigger = 'scheduled' | 'manual';

export interface FeedScope {
  releases: string[];
  options: Record<string, unknown>;
}

export interface FeedFreshness {
  state: FeedFreshnessState;
  stale_after_hours: number;
  deadline_at: string | null;
  overdue: boolean;
  stale_since: string | null;
  recovered_at: string | null;
  changed_at: string | null;
}

export interface FeedSchedule {
  expected_every_hours: number;
  next_expected_at: string | null;
  last_attempt_at: string | null;
}

export interface FeedSource {
  source_kind: FeedSourceKind;
  label: string;
  publisher: string;
  format: string;
  enabled: boolean;
  interval_hours: number;
  scope: FeedScope;
  offline: boolean;
  freshness: FeedFreshness;
  schedule: FeedSchedule;
  last_success_at: string | null;
  last_source_timestamp: string | null;
  last_revision: string | null;
  last_status: FeedRunStatus | null;
  last_error: string | null;
  counts: { advisories: number; withdrawn: number };
  coverage: Record<string, unknown> | null;
  backlog: number;
  running_run_id: number | null;
  last_run_id: number | null;
}

export interface FeedListResponse {
  offline: boolean;
  sources: FeedSource[];
}

export interface FeedUpdateBody {
  enabled?: boolean;
  /** 1 to 168 hours. */
  interval_hours?: number;
  scope?: { releases?: string[]; options?: Record<string, unknown> };
}

export interface FeedSyncResponse {
  accepted: boolean;
  already_running: boolean;
  source_kind: string;
  run_id: number | null;
}

export interface FeedRun {
  id: number;
  source_id: number;
  source_kind: FeedSourceKind;
  trigger: FeedRunTrigger;
  status: FeedRunStatus | 'running';
  started_at: string;
  finished_at: string | null;
  source_timestamp: string | null;
  revision: string | null;
  imported_count: number;
  refreshed_count: number;
  unchanged_count: number;
  withdrawn_count: number;
  error_count: number;
  bytes_fetched: number;
  error: string | null;
  details: Record<string, unknown> | null;
}

export interface AssessmentFeedLine {
  source_kind: FeedSourceKind;
  label: string;
  enabled: boolean;
  freshness_state: FeedFreshnessState;
  last_success_at: string | null;
  next_expected_at: string | null;
  offline: boolean;
}

export interface AssessmentSummary {
  hosts_total: number;
  hosts_assessed: number;
  hosts_affected: number;
  hosts_unknown: number;
  findings: Record<ApplicabilityState, number>;
  awaiting_vendor_fix: number;
  coverage_ratio: number | null;
  last_assessment_at: string | null;
  feeds: AssessmentFeedLine[];
  /** Applicable findings (and their hosts) whose CVE the KEV catalog lists. */
  kev?: {
    findings: number;
    hosts: number;
    catalog: KevCatalogState;
  } | null;
}

export const FEED_INTERVAL_MIN_HOURS = 1;
export const FEED_INTERVAL_MAX_HOURS = 168;

export async function listAdvisoryFeeds(): Promise<FeedListResponse> {
  const res = await apiFetch('/api/backend/patch/advisories/feeds');
  await _expect(res, 'list advisory feeds failed');
  return res.json();
}

export async function getAdvisoryFeed(
  sourceKind: FeedSourceKind,
): Promise<FeedSource> {
  const res = await apiFetch(
    `/api/backend/patch/advisories/feeds/${encodeURIComponent(sourceKind)}`,
  );
  await _expect(res, `get advisory feed ${sourceKind} failed`);
  return res.json();
}

/** Admin only: the server answers 403 for other roles and 422 with a reason for invalid config. */
export async function updateAdvisoryFeed(
  sourceKind: FeedSourceKind,
  body: FeedUpdateBody,
): Promise<FeedSource> {
  const res = await apiFetch(
    `/api/backend/patch/advisories/feeds/${encodeURIComponent(sourceKind)}`,
    {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
  );
  await _expect(res, `update advisory feed ${sourceKind} failed`);
  return res.json();
}

/**
 * Request a background refresh. Admin or maintainer. The server answers 409
 * when the feed is disabled or offline mode is on.
 */
export async function syncAdvisoryFeed(
  sourceKind: FeedSourceKind,
): Promise<FeedSyncResponse> {
  const res = await apiFetch(
    `/api/backend/patch/advisories/feeds/${encodeURIComponent(sourceKind)}/sync`,
    { method: 'POST' },
  );
  await _expect(res, `sync advisory feed ${sourceKind} failed`);
  return res.json();
}

export async function listAdvisoryFeedRuns(
  opts: { source_kind?: AdvisorySourceKind; limit?: number } = {},
): Promise<FeedRun[]> {
  const params = new URLSearchParams();
  if (opts.source_kind) params.set('source_kind', opts.source_kind);
  if (opts.limit !== undefined) params.set('limit', String(opts.limit));
  const qs = params.toString();
  const res = await apiFetch(
    `/api/backend/patch/advisories/feeds/runs${qs ? `?${qs}` : ''}`,
  );
  await _expect(res, 'list advisory feed runs failed');
  return res.json();
}

export interface FeedImportResult {
  source_kind: FeedSourceKind;
  status: string;
  run_id: number | null;
  imported: number;
  refreshed: number;
  unchanged: number;
  withdrawn: number;
  errors: number;
}

/**
 * Load a CISA KEV catalog or CVE records from a file, with no network. Admin or
 * maintainer. `body` is the JSON document exactly as the publisher serves it.
 */
export async function importFeedDocument(
  sourceKind: FeedSourceKind,
  body: string,
): Promise<FeedImportResult> {
  const res = await apiFetch(
    `/api/backend/patch/advisories/feeds/${encodeURIComponent(sourceKind)}/import`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
    },
  );
  await _expect(res, `import into ${sourceKind} failed`);
  return res.json();
}

// ---------------------------------------------------------------------------
// Upstream CVE record evidence for a host
// ---------------------------------------------------------------------------

export type CveMatchState = 'in_range' | 'out_of_range' | 'unknown' | 'superseded';

export interface CveMatchIdentity {
  level: 'package_name' | 'cpe_product' | 'product';
  credible: boolean;
  matched_on?: string;
  matched_value?: string;
  vendor?: string | null;
  product?: string | null;
  package_name?: string | null;
}

export interface CveMatchEvidence {
  source: string;
  record: {
    cve_id: string;
    revision: string | null;
    date_updated: string | null;
    observed_at: string | null;
    assigner: string | null;
    origin: 'feed' | 'import';
  };
  entries: Array<{
    state: CveMatchState;
    reason: string;
    identity: CveMatchIdentity;
    comparison: Record<string, unknown>;
    scoped_to_host_os?: boolean;
    overridden_by_os_statement?: boolean;
  }>;
  missing_evidence: string[];
  caveats: string[];
  distribution: {
    authoritative: boolean;
    upstream_state: CveMatchState;
    upstream_reason: string;
    verdicts: Array<{
      source_kind: AdvisorySourceKind;
      source_advisory_id: string;
      state: ApplicabilityState;
      required_version: string | null;
      installed_version: string | null;
    }>;
  } | null;
}

export interface HostCveMatch {
  id: number;
  system_id: number;
  cve_id: string;
  package_name: string;
  package_arch: string | null;
  installed_version: string | null;
  state: CveMatchState;
  reason: string | null;
  evidence: CveMatchEvidence | null;
  record_revision: string | null;
  evaluated_at: string;
  /** Set when the record changed after this evaluation; the row is stale. */
  pending_reassessment: string | null;
  record: { cve_id: string; state: 'published' | 'rejected'; title: string | null };
  prioritization: Prioritization | null;
}

export async function listHostCveMatches(
  systemId: number,
  opts: { state?: CveMatchState; limit?: number; offset?: number } = {},
): Promise<HostCveMatch[]> {
  const params = new URLSearchParams();
  if (opts.state) params.set('state', opts.state);
  if (opts.limit !== undefined) params.set('limit', String(opts.limit));
  if (opts.offset !== undefined) params.set('offset', String(opts.offset));
  const qs = params.toString();
  const res = await apiFetch(
    `/api/backend/systems/${systemId}/cve-matches${qs ? `?${qs}` : ''}`,
  );
  await _expect(res, `list CVE matches for host ${systemId} failed`);
  return res.json();
}

export async function getAssessmentSummary(): Promise<AssessmentSummary> {
  const res = await apiFetch('/api/backend/patch/advisories/assessment');
  await _expect(res, 'fetch advisory assessment failed');
  return res.json();
}

// ---------------------------------------------------------------------------
// Display helpers
// ---------------------------------------------------------------------------

export const SOURCE_KIND_LABELS: Record<AdvisorySourceKind, string> = {
  ubuntu_usn: 'Ubuntu USN',
  debian_security: 'Debian DSA',
  redhat_updateinfo: 'Red Hat updateinfo',
};

export const FEED_KIND_LABELS: Record<FeedSourceKind, string> = {
  ...SOURCE_KIND_LABELS,
  cisa_kev: 'CISA Known Exploited Vulnerabilities',
  cve_list_v5: 'CVE List V5 records',
};

export const CVE_MATCH_STATE_LABELS: Record<CveMatchState, string> = {
  in_range: 'In affected range',
  out_of_range: 'Outside affected range',
  unknown: 'Unknown',
  superseded: 'Superseded by distribution verdict',
};

export const ADVISORY_CLASS_LABELS: Record<AdvisoryClass, string> = {
  security: 'Security',
  bugfix: 'Bugfix',
  enhancement: 'Enhancement',
  other: 'Other',
};

export const SEVERITY_LABELS: Record<AdvisorySeverity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  negligible: 'Negligible',
  unknown: 'Unknown',
};

export const DISTRO_FAMILY_LABELS: Record<AdvisoryDistroFamily, string> = {
  debian: 'Debian family',
  rhel: 'RHEL family',
};

export const APPLICABILITY_STATE_LABELS: Record<ApplicabilityState, string> = {
  applicable: 'Applicable',
  fixed: 'Fixed',
  not_applicable: 'Not applicable',
  unknown: 'Unknown',
};

// Tailwind accent classes per severity for the dashboard tile + per-row
// chips. Keep these in one place so list / detail / dashboard stay in
// visual lockstep.
export const SEVERITY_ACCENT: Record<AdvisorySeverity, string> = {
  critical: 'bg-red-500',
  high: 'bg-orange-500',
  medium: 'bg-yellow-500',
  low: 'bg-blue-500',
  negligible: 'bg-gray-500',
  unknown: 'bg-gray-600',
};

export const APPLICABILITY_STATE_ACCENT: Record<ApplicabilityState, string> = {
  applicable: 'bg-orange-500',
  fixed: 'bg-emerald-500',
  not_applicable: 'bg-gray-500',
  unknown: 'bg-yellow-500',
};

export const ORIGIN_LABELS: Record<AdvisoryOrigin, string> = {
  feed: 'Feed',
  manual: 'Imported',
};

export const STATUS_FILTER_LABELS: Record<AdvisoryStatusFilter, string> = {
  active: 'Active',
  withdrawn: 'Withdrawn',
  all: 'All',
};

export const FEED_FRESHNESS_LABELS: Record<FeedFreshnessState, string> = {
  fresh: 'Fresh',
  stale: 'Stale',
  never: 'Never refreshed',
  disabled: 'Disabled',
};

export const FEED_FRESHNESS_ACCENT: Record<FeedFreshnessState, string> = {
  fresh: 'bg-success',
  stale: 'bg-warning',
  never: 'bg-content-subtle',
  disabled: 'bg-content-subtle',
};

export const FEED_RUN_STATUS_LABELS: Record<FeedRunStatus | 'running', string> = {
  running: 'Running',
  success: 'Success',
  unchanged: 'Unchanged',
  failed: 'Failed',
  interrupted: 'Interrupted',
  skipped_offline: 'Skipped (offline)',
};

export const FEED_RUN_STATUS_ACCENT: Record<FeedRunStatus | 'running', string> = {
  running: 'bg-info',
  success: 'bg-success',
  unchanged: 'bg-content-subtle',
  failed: 'bg-danger',
  interrupted: 'bg-warning',
  skipped_offline: 'bg-content-subtle',
};

export const ELIGIBILITY_LABELS: Record<AdvisoryEligibility, string> = {
  eligible: 'Fix available to install',
  awaiting_vendor_fix: 'Awaiting vendor fix',
  repository_behind: 'Repository behind vendor fix',
  repository_unknown: 'Repository candidate unknown',
  not_needed: 'Already fixed',
  not_applicable: 'Not applicable',
  pending_reassessment: 'Pending reassessment',
  unknown: 'Insufficient evidence',
};

export const ELIGIBILITY_ACCENT: Record<AdvisoryEligibility, string> = {
  eligible: 'bg-warning',
  awaiting_vendor_fix: 'bg-danger',
  repository_behind: 'bg-warning',
  repository_unknown: 'bg-warning',
  not_needed: 'bg-success',
  not_applicable: 'bg-content-subtle',
  pending_reassessment: 'bg-warning',
  unknown: 'bg-content-subtle',
};

export const VENDOR_STATE_LABELS: Record<VendorState, string> = {
  fixed: 'Fixed',
  affected: 'Affected, no fix published',
  not_affected: 'Not affected',
};

export const VENDOR_STATE_ACCENT: Record<VendorState, string> = {
  fixed: 'bg-success',
  affected: 'bg-danger',
  not_affected: 'bg-content-subtle',
};

export const BACKPORT_LABELS: Record<BackportKind, string> = {
  vendor_backport: 'Vendor backport',
  upstream: 'Upstream version',
};

export const FIXED_PACKAGE_KIND_LABELS: Record<FixedPackageKind, string> = {
  binary: 'Binary package',
  source: 'Source package',
};

export const REPOSITORY_STATE_LABELS: Record<RepositoryEvidenceState, string> = {
  candidate: 'Candidate available',
  none: 'No newer candidate',
  unknown: 'Repository candidate unknown',
};

/** Badge tone names; they match the shared Badge variants. */
export type AdvisoryTone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

export const FEED_FRESHNESS_TONE: Record<FeedFreshnessState, AdvisoryTone> = {
  fresh: 'success',
  stale: 'warning',
  never: 'neutral',
  disabled: 'neutral',
};

export const FEED_RUN_STATUS_TONE: Record<FeedRunStatus | 'running', AdvisoryTone> = {
  running: 'info',
  success: 'success',
  unchanged: 'neutral',
  failed: 'danger',
  interrupted: 'warning',
  skipped_offline: 'neutral',
};

export const ELIGIBILITY_TONE: Record<AdvisoryEligibility, AdvisoryTone> = {
  eligible: 'warning',
  awaiting_vendor_fix: 'danger',
  repository_behind: 'warning',
  repository_unknown: 'warning',
  not_needed: 'success',
  not_applicable: 'neutral',
  pending_reassessment: 'warning',
  unknown: 'neutral',
};

export const CVE_MATCH_STATE_TONE: Record<CveMatchState, AdvisoryTone> = {
  in_range: 'warning',
  out_of_range: 'neutral',
  unknown: 'neutral',
  superseded: 'info',
};

/**
 * Operator-facing standing of an advisory or finding on the CISA KEV catalog.
 * Only a current listing is a priority signal; the catalog's own age is part of
 * the answer, so a stale catalog is never read as a clean one.
 */
export function describeKev(
  prioritization: Prioritization | null | undefined,
): { label: string; tone: AdvisoryTone; detail: string } | null {
  const kev = prioritization?.kev;
  if (!kev || kev.status === 'no_cve_id') return null;
  const stale = kev.catalog.freshness === 'stale' ? ' The catalog is stale.' : '';
  if (kev.status === 'listed') {
    const ids = kev.entries.map((e) => e.cve_id).join(', ');
    const ransomware = kev.entries.some((e) => e.known_ransomware_use === 'Known');
    return {
      label: 'Known exploited',
      tone: 'danger',
      detail: `Listed in the CISA KEV catalog (${ids})${ransomware ? ', used in ransomware campaigns' : ''}.${stale}`,
    };
  }
  if (kev.status === 'removed') {
    return {
      label: 'Delisted from KEV',
      tone: 'neutral',
      detail: `Previously listed in the CISA KEV catalog, no longer listed.${stale}`,
    };
  }
  if (kev.status === 'not_listed') {
    return {
      label: 'Not on KEV',
      tone: 'neutral',
      detail: `Not listed in the CISA KEV catalog as of its last load.${stale}`,
    };
  }
  return {
    label: 'KEV unknown',
    tone: 'neutral',
    detail: 'No KEV catalog has been loaded, so exploitation status is not known.',
  };
}

export const VENDOR_STATE_TONE: Record<VendorState, AdvisoryTone> = {
  fixed: 'success',
  affected: 'danger',
  not_affected: 'neutral',
};

/**
 * Operator-facing label and tone for a host applicability row.
 *
 * An applicable row with no required version means the vendor confirms the
 * release is affected and has not published a fix yet. That reads differently
 * from unknown (the evidence is insufficient) and from fixed.
 */
export function describeRowState(
  state: ApplicabilityState,
  requiredVersion: string | null,
): { label: string; tone: AdvisoryTone } {
  if (state === 'applicable' && requiredVersion === null) {
    return { label: 'Affected, awaiting vendor fix', tone: 'danger' };
  }
  if (state === 'applicable') return { label: 'Applicable', tone: 'danger' };
  if (state === 'fixed') return { label: 'Fixed', tone: 'success' };
  if (state === 'unknown') return { label: 'Unknown', tone: 'warning' };
  return { label: 'Not applicable', tone: 'neutral' };
}
