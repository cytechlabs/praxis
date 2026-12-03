/**
 * Repository update discovery API client.
 *
 * Candidates, observed and trusted repositories, and application mappings. The
 * interface reads these generic structures; nothing here knows any product.
 * Every route goes through the `/api/backend/...` proxy prefix.
 */
import { apiFetch, formatApiError } from '../utils/api';
import {
  followOperation,
  type FollowOptions,
  type OperationRecord,
  runTrackedOperation,
} from './trackedOperation';
import { PackageScope, scopeSearchParams } from './packageScope';

const BASE = '/api/backend/third-party-updates';

export type TrustState = 'trusted' | 'untrusted' | 'unknown';
export type MetadataState = 'fresh' | 'stale' | 'unverified' | 'missing';
export type CapabilityName =
  | 'detection'
  | 'guided_upgrade'
  | 'package_update'
  | 'verification';
export type CapabilityStatus = 'supported' | 'partial' | 'unsupported';

export const CAPABILITY_LABELS: Record<CapabilityName, string> = {
  detection: 'Detection',
  guided_upgrade: 'Guided upgrade',
  package_update: 'Package update',
  verification: 'Verification',
};

export interface Blocker {
  code: string;
  message: string;
}

export interface CandidateOrigin {
  repository: string | null;
  channel: string | null;
  priority: number | null;
  /** Every repository and channel instance that offers exactly this version. */
  sources: Array<{ repo: string; channel: string | null }>;
  /** False when the full set of offering sources could not be established. */
  sources_complete: boolean | null;
  trust: TrustState;
  trust_id: number | null;
  trust_label: string | null;
  trust_reason: string | null;
  /** The trusted repository's administrator accepts an unknown or different installed origin. */
  accepts_installed_origin_change: boolean;
}

/**
 * Where the installed revision came from, kept apart from the offered origin.
 * `repository` is set only when the package manager recorded it; `unknown`
 * means no record exists, never "same as the offered repository".
 */
export interface InstalledOrigin {
  repository: string | null;
  evidence: string | null;
  state: 'same' | 'different' | 'unknown';
}

export type PrerequisiteStatus = 'met' | 'unmet' | 'unknown' | 'checked_before_install';

export interface PrerequisiteCheck {
  id: string;
  label: string;
  status: PrerequisiteStatus;
  detail: string;
}

export type FixState =
  | 'fix_offered'
  | 'repository_lag'
  | 'no_branch_fix'
  | 'no_vendor_finding'
  | 'insufficient_evidence';

export type UpdateRoute = 'package_update' | 'guided_upgrade' | 'blocked' | 'none';

/** How many official release notices are held and how current they are. */
export interface ReleaseNoticeStatus {
  /** Notices retrieved from the vendor; only these can corroborate a fix. */
  count: number;
  /** Operator-supplied notices that are stored but never used as evidence. */
  unverified_imports?: number;
  newest_published: string | null;
  last_observed: string | null;
}

/** Whether the official release notices bear out the vendor's records for a host. */
export interface NoticeReview {
  held: ReleaseNoticeStatus;
  /** The notice that announces the offered release for the installed edition. */
  released: { title: string; url: string; published: string | null } | null;
  /** CVEs whose notice states the same editions and ranges as the record. */
  corroborated: string[];
  /** CVEs whose record and notice disagree; no fixed version is shown for them. */
  disputed?: string[];
  /** Why the notices do not confirm the records; empty when they do. */
  problems: Array<{ cve_id: string | null; reason: string }>;
}

/** The comparison of the installed files with the vendor's authenticated artifact. */
export interface ArtifactEvidence {
  state: 'pass' | 'fail' | 'unknown';
  package?: string;
  version?: string | null;
  architecture?: string | null;
  sha256?: string;
  /** Fingerprint of the vendor key that signed the repository metadata. */
  signed_by?: string;
  files_compared?: number;
  difference_count?: number;
  /** At most the first few departures from the artifact. */
  differences?: string[];
  /** Declared configuration files that differ; reported and not judged. */
  configuration_differences?: string[];
}

/** How the installed package reached the host, which is separate from what it is. */
export interface AcquisitionHistory {
  state: 'governed_installation' | 'repository_id_recorded' | 'not_recorded';
  repository?: string | null;
  reason: string;
}

/** What the vendor's own records say about the installed release and its fix. */
export interface VendorEvidence {
  state: FixState;
  reason: string;
  installed_upstream: string | null;
  offered_upstream: string | null;
  required_fixed_version: string | null;
  records_considered: number;
  claimed: boolean;
  /** Releases of the vendor's records the offered version is still inside. */
  offered_affected?: string[];
  /** The official release notices read against the records; absent from older servers. */
  notices?: NoticeReview;
  /** Whether the offered release is the official release of the installed edition. */
  identity?: {
    verified: boolean;
    edition: string | null;
    reason: string;
    /** Provenance of the installed package, judged even when nothing is offered. */
    installed?: {
      status: 'official' | 'unknown' | 'unofficial';
      repository?: string | null;
      /** How the package is known: the package manager's record, a governed installation
       * or a match of its files with the official artifact. */
      evidence?: 'dnf_from_repo' | 'governed_install' | 'official_artifact' | null;
      /** What an official verdict rests on, for products that identify by artifact. */
      basis?: 'artifact_identity' | 'governed_installation';
      reason: string;
    };
    /** Provenance of the offered release. */
    offered?: { status: 'official' | 'unconfirmed' | 'unofficial' | 'none'; reason: string };
    /** Present for products that report identity and acquisition history apart. */
    acquisition?: AcquisitionHistory;
    artifact?: ArtifactEvidence | null;
  } | null;
  findings: Array<{
    cve_id: string;
    title: string | null;
    affected_branch: string;
    fixed_in: string | null;
    fixed_branches: Array<{ branch: string; fixed: string }>;
    published: string | null;
  }>;
  unresolved: Array<{ cve_id: string; reason: string }>;
}

export interface GuidedUpgrade {
  reasons: Blocker[];
  /** The release the repository offers; the guidance never goes past it. */
  target?: string | null;
  next_required_stop: string | null;
  /** A required stop above the target, which the repository does not offer yet. */
  stop_beyond_target?: string | null;
  /** Every release to install, in order: the remaining required stops, then the target. */
  ordered_path?: Array<{ version: string; kind: 'required_stop' | 'target'; conditional: boolean; target?: boolean }>;
  required_stops: Array<{ series: string; patch?: number; conditional?: boolean }>;
  reference: string | null;
  steps: string[];
}

export interface InstallationCoverage {
  observed: string[];
  unknown: Array<{ type: string; status: 'unknown'; reason: string }>;
}

export type HostCheckState = 'required' | 'passed' | 'failed' | 'unknown';

/**
 * The recorded read-only check of one installation and pinned offer. `required`
 * means no recorded check applies to what is installed and offered now.
 */
export interface HostCheck {
  state: HostCheckState;
  reason: string | null;
  offered_version: string;
  checked_at: string | null;
  expires_at: string | null;
  checks: Array<{ id: string; status: 'pass' | 'fail' | 'unknown'; detail: string }>;
  /** The id of a check running now, for callers who may run one. */
  running_operation?: string;
}

/** The product assessment an application mapping's assessor adds to a candidate or host. */
export interface ApplicationAssessment {
  role?: string;
  versions: { installed: string; offered: string | null; fixed: string | null };
  vendor: VendorEvidence;
  topology: { state: string; detail: string };
  prerequisites: PrerequisiteCheck[];
  /** Present for products with a host check, when an update is offered. */
  host_check?: HostCheck | null;
  route: UpdateRoute;
  guided_upgrade: GuidedUpgrade | null;
  coverage: InstallationCoverage;
  blockers: Blocker[];
}

export interface CandidateApplication {
  mapping_id: string;
  product: string;
  edition: string;
  capabilities: Record<CapabilityName, CapabilityStatus>;
  qualification: {
    qualified: boolean;
    code: string;
    reason: string;
    required_stop: string | null;
  };
  assessment?: ApplicationAssessment | null;
}

export type VerificationState = 'not_applicable' | 'pending' | 'verified' | 'failed';

export interface ApplicationVerification {
  state: VerificationState;
  reason?: string | null;
  checked_at?: string;
  running_version?: string | null;
  checks?: Array<{ id: string; status: 'pass' | 'fail' | 'unknown'; detail: string }>;
}

export interface HostApplication {
  mapping_id: string;
  product: string;
  role: 'server' | 'excluded_component';
  package?: string;
  edition?: string;
  installed_version: string;
  assessment?: ApplicationAssessment | null;
  verification?: ApplicationVerification | null;
  /** Whether the caller's role may run the verify action on this host. */
  can_verify?: boolean;
  component_role?: string;
  excluded_reason?: string;
}

export interface ApplicationHostsReport {
  mapping_id: string;
  product: string;
  servers: Array<{ system_id: number; hostname: string; items: HostApplication[] }>;
  excluded_hosts: Array<{ system_id: number; hostname: string; items: HostApplication[] }>;
  coverage: InstallationCoverage | null;
  release_notices?: ReleaseNoticeStatus | null;
}

export interface UpdateCandidate {
  system_id: number;
  hostname: string;
  name: string;
  architecture: string | null;
  package_manager: 'apt' | 'rpm' | null;
  installed_version: string;
  installed_origin: InstalledOrigin;
  offered_version: string;
  update_type: string;
  origin: CandidateOrigin;
  observed_at: string | null;
  listing_state: string | null;
  metadata: { state: MetadataState; detail: string | null };
  held: boolean;
  pinned: boolean;
  application: CandidateApplication | null;
  fix_claim: { claimed: boolean; basis: string; fixed_version?: string; cves?: string[] };
  governed: boolean;
  /**
   * `repository`: a trusted repository or an application mapping names the
   * candidate, so `blockers` apply. `ordinary`: any other update, which keeps
   * its established behaviour; `strict_blockers` then only informs.
   */
  path: 'repository' | 'ordinary';
  eligible: boolean;
  blockers: Blocker[];
  strict_blockers: Blocker[];
}

export interface CandidateList {
  items: UpdateCandidate[];
  total: number;
  limit: number;
  offset: number;
}

export interface ObservedOrigin {
  package_manager: 'apt' | 'rpm';
  repository: string;
  channel: string | null;
  system_count: number;
  package_count: number;
  trust: TrustState;
  trust_id: number | null;
  trust_reason: string | null;
  suggested_by_mapping: string | null;
}

export interface TrustedOrigin {
  id: number;
  label: string;
  package_manager: 'apt' | 'rpm';
  origin: string;
  channels: string[];
  enabled: boolean;
  allow_installed_origin_change: boolean;
  notes: string | null;
  created_at: string;
  updated_at: string;
}

export interface MappingCapability {
  status: CapabilityStatus;
  reason: string | null;
}

export interface ApplicationMapping {
  id: string;
  product: string;
  vendor: string;
  editions: Array<{
    id: string;
    name: string;
    packages: Array<{ manager: 'apt' | 'rpm'; name: string }>;
  }>;
  installation_types: { supported: string[]; unsupported: string[] };
  /** Packages of the vendor that are not the product, excluded from its findings. */
  non_server_components?: Array<{ manager: 'apt' | 'rpm'; name: string; role: string; reason: string }>;
  /** True when the mapping has a product assessor, so hosts carry an assessment. */
  assessed?: boolean;
  trusted_origins: Array<{ manager: 'apt' | 'rpm'; origin: string; note?: string }>;
  version: {
    scheme: string;
    supported_range: { min: string; max_exclusive: string };
  };
  fix_sources: Array<{
    kind: string;
    name: string;
    description?: string;
    url?: string;
    cadence?: string;
  }>;
  upgrade_constraints: {
    downgrade: string;
    major_upgrade: string;
    required_stops: Array<{ series: string; conditional?: boolean }>;
    reference: string | null;
  };
  running_version_evidence: Array<{
    id: string;
    kind: string;
    collected: boolean;
    description: string;
  }>;
  capabilities: Record<CapabilityName, MappingCapability>;
}

export class ThirdPartyUpdateApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ThirdPartyUpdateApiError';
    this.status = status;
  }
}

async function expectOk(res: Response, label: string): Promise<void> {
  if (res.ok) return;
  let detail: unknown = null;
  try {
    detail = await res.clone().json();
  } catch {
    detail = null;
  }
  const fallback = `${label} (${res.status})`;
  throw new ThirdPartyUpdateApiError(res.status, formatApiError(detail, fallback) || fallback);
}

export interface CandidateQuery {
  scope?: PackageScope;
  /** Only candidates a trusted repository or an application mapping names. */
  governedOnly?: boolean;
  limit?: number;
  offset?: number;
}

export async function listCandidates(q: CandidateQuery = {}): Promise<CandidateList> {
  const params = new URLSearchParams(q.scope ? scopeSearchParams(q.scope) : {});
  if (q.governedOnly) params.set('governed_only', 'true');
  if (q.limit !== undefined) params.set('limit', String(q.limit));
  if (q.offset !== undefined) params.set('offset', String(q.offset));
  const qs = params.toString();
  const res = await apiFetch(`${BASE}/candidates${qs ? `?${qs}` : ''}`);
  await expectOk(res, 'list update candidates failed');
  return res.json();
}

export async function listObservedOrigins(scope?: PackageScope): Promise<ObservedOrigin[]> {
  const qs = new URLSearchParams(scope ? scopeSearchParams(scope) : {}).toString();
  const res = await apiFetch(`${BASE}/origins/observed${qs ? `?${qs}` : ''}`);
  await expectOk(res, 'list observed repositories failed');
  return res.json();
}

export async function listTrustedOrigins(): Promise<TrustedOrigin[]> {
  const res = await apiFetch(`${BASE}/origins/trusted`);
  await expectOk(res, 'list trusted repositories failed');
  return res.json();
}

export interface TrustedOriginInput {
  label: string;
  package_manager: 'apt' | 'rpm';
  origin: string;
  channels?: string[];
  enabled?: boolean;
  allow_installed_origin_change?: boolean;
  notes?: string | null;
}

export async function createTrustedOrigin(body: TrustedOriginInput): Promise<TrustedOrigin> {
  const res = await apiFetch(`${BASE}/origins/trusted`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  await expectOk(res, 'trust repository failed');
  return res.json();
}

export async function updateTrustedOrigin(
  id: number,
  body: Partial<
    Pick<TrustedOrigin, 'label' | 'channels' | 'enabled' | 'allow_installed_origin_change' | 'notes'>
  >,
): Promise<TrustedOrigin> {
  const res = await apiFetch(`${BASE}/origins/trusted/${id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  await expectOk(res, 'update trusted repository failed');
  return res.json();
}

export async function deleteTrustedOrigin(id: number): Promise<void> {
  const res = await apiFetch(`${BASE}/origins/trusted/${id}`, { method: 'DELETE' });
  await expectOk(res, 'remove trusted repository failed');
}

export async function listApplicationMappings(): Promise<ApplicationMapping[]> {
  const res = await apiFetch(`${BASE}/mappings`);
  await expectOk(res, 'list application mappings failed');
  return res.json();
}

export async function listApplicationHosts(
  mappingId: string,
  scope?: PackageScope,
): Promise<ApplicationHostsReport> {
  const qs = new URLSearchParams(scope ? scopeSearchParams(scope) : {}).toString();
  const res = await apiFetch(
    `${BASE}/applications/${encodeURIComponent(mappingId)}/hosts${qs ? `?${qs}` : ''}`,
  );
  await expectOk(res, 'list application hosts failed');
  return res.json();
}

/** Load the vendor's patch release notices from its official address (administrators and maintainers). */
export async function fetchReleaseNotices(): Promise<{
  imported: number;
  refreshed: number;
  unchanged: number;
  stale: number;
  errors: Array<{ entry: string; error: string }>;
}> {
  const res = await apiFetch(`${BASE}/release-notices/gitlab/fetch`, { method: 'POST' });
  await expectOk(res, 'fetch release notices failed');
  return res.json();
}

const hostCheckUrl = (systemId: number, mappingId: string) =>
  `${BASE}/systems/${systemId}/applications/${encodeURIComponent(mappingId)}/host-check`;

const hostCheckRead =
  (systemId: number, mappingId: string) =>
  async (operationId?: string): Promise<OperationRecord> => {
    const query = operationId ? `?operation_id=${operationId}` : '';
    const res = await apiFetch(`${hostCheckUrl(systemId, mappingId)}/operation${query}`);
    await expectOk(res, 'read host check outcome failed');
    return res.json();
  };

/**
 * Run the read-only checks an offered update depends on and record the result.
 * A check that outlasts the request is followed through its operation record.
 */
export async function checkApplicationHost(
  systemId: number,
  mappingId: string,
  options: FollowOptions = {},
): Promise<{ state: HostCheckState }> {
  return runTrackedOperation<{ state: HostCheckState }>(
    {
      send: (operationId) =>
        apiFetch(`${hostCheckUrl(systemId, mappingId)}?operation_id=${operationId}`, {
          method: 'POST',
        }),
      read: hostCheckRead(systemId, mappingId),
      reject: (res) => expectOk(res, 'host check failed'),
    },
    options,
  );
}

/** Follow a host check that is already running, without asking for another. */
export async function followHostCheck(
  systemId: number,
  mappingId: string,
  operationId: string,
  options: FollowOptions = {},
): Promise<{ state: HostCheckState }> {
  return followOperation(hostCheckRead(systemId, mappingId), operationId, options);
}

/** Run the read-only running-version and health check on a host and record it. */
export async function verifyApplication(
  systemId: number,
  mappingId: string,
): Promise<{ state: VerificationState; verification: ApplicationVerification }> {
  const res = await apiFetch(
    `${BASE}/systems/${systemId}/applications/${encodeURIComponent(mappingId)}/verify`,
    { method: 'POST' },
  );
  await expectOk(res, 'verify application failed');
  return res.json();
}

/** The reason line a blocked candidate shows: the first blocker's message. */
export function blockedReason(c: Pick<UpdateCandidate, 'eligible' | 'blockers'>): string {
  if (c.eligible) return '';
  return c.blockers.map((b) => b.message).join('; ');
}

/** What the repository policy would say about an ordinary update, for review. */
export function reviewNote(c: Pick<UpdateCandidate, 'path' | 'strict_blockers'>): string {
  if (c.path !== 'ordinary') return '';
  return c.strict_blockers.map((b) => b.message).join('; ');
}
