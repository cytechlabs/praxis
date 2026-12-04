import { apiFetch, formatApiError } from '../utils/api';
import { PackageScope, scopeSearchParams } from './packageScope';

// Types

export interface PackageItem {
  id: number;
  name: string;
  installed_version: string;
  package_type: string;
  is_security_critical: boolean;
  is_held: boolean;
  installation_date: string | null;
  last_audited: string | null;
}

export interface PackageListResponse {
  system_id: number;
  total: number;
  limit: number;
  offset: number;
  packages: PackageItem[];
}

export interface ScanResult {
  system_id: number;
  hostname: string;
  status: string;
  packages_found: number;
  packages_added: number;
  packages_updated: number;
  updates_available: number;
  scanned_at: string;
  message?: string;
  /** `complete` only when the counts were established against verified metadata. */
  scan_state?: 'complete' | 'partial' | 'failed';
  apt_metadata?: AptMetadata;
  /** True when output limits clipped the evidence; counts are last-known. */
  evidence_incomplete?: boolean;
  /** Stored security updates retained when a security scan could not read its list. */
  last_known_updates?: number;
}

export type AptMetadataState =
  | 'unknown'
  | 'fresh'
  | 'partial'
  | 'failed'
  | 'cached';

/**
 * The latest APT metadata observation for a host. Only `verified` vouches for
 * candidate versions. `refreshed_at` is the last verified refresh and survives
 * later failed or cached-only checks.
 */
export interface AptMetadata {
  state: AptMetadataState;
  verified: boolean;
  refreshed_at: string | null;
  checked_at: string | null;
  detail: string | null;
}

export interface AptMetadataFreshness extends AptMetadata {
  system_id: number;
  hostname: string;
}

export interface PackageUpdateItem {
  id: number;
  package_id: number;
  package_name: string;
  system_id: number;
  installed_version: string;
  available_version: string;
  update_type: string;
  discovered_on: string;
}

/**
 * One authoritative reboot-required observation taken after a package
 * mutation succeeded. `value` is meaningful only when `outcome` is
 * `success`; every other outcome means the host's reboot state could not
 * be established, and is never a "no reboot needed" answer.
 */
export interface RebootEvidence {
  value: boolean | null;
  source: string;
  outcome: string;
  collected_at: string | null;
  family?: string;
  exit_code?: number | null;
  detail?: string;
}

export interface ApplyUpdatesResult {
  system_id: number;
  hostname: string;
  status: string;
  packages_updated: number;
  applied_at?: string;
  message?: string;
  /** Null when the observation did not conclude. Read with `reboot_evidence`. */
  reboot_required?: boolean | null;
  /** Absent when no package was actually changed, so no probe ran. */
  reboot_evidence?: RebootEvidence;
  packages_skipped?: number;
  /** The durable record of this update. */
  operation_id?: number;
  plan_id?: number | null;
  execution_id?: number | null;
  pending_action?: UpdatePendingAction | null;
  operation?: UpdateOperation;
}

export interface UpdatePendingAction {
  code: string;
  message: string;
}

export interface UpdatePackageRow {
  name: string;
  installed_version: string | null;
  target_version: string | null;
  update_type: string | null;
  state: 'selected' | 'held' | 'unavailable' | 'blocked' | 'in_progress';
  message: string | null;
  outcome?: string | null;
  installed_after?: string | null;
}

export interface UpdateWindowView {
  name?: string | null;
  state?: string;
  message?: string;
  next_open_at?: string | null;
}

export interface UpdateRebootBehavior {
  policy: string;
  positive: string;
  negative: string;
  unknown: string;
  note: string | null;
}

export interface UpdatePolicyView {
  id: number;
  name: string;
  requires_approval: boolean;
  required_approvals: number;
  failure_policy: string;
  rollout_cadence: string;
  reboot_policy: string;
}

export interface UpdatePreviewHost {
  system_id: number;
  hostname: string;
  disposition: string;
  code: string | null;
  message: string | null;
  policy: UpdatePolicyView | null;
  approval_required: boolean;
  maintenance_window: UpdateWindowView | null;
  reboot_window: UpdateWindowView | null;
  reboot: UpdateRebootBehavior | null;
  /** Only security updates are selected, by request or by policy. */
  security_only?: boolean;
  packages: UpdatePackageRow[];
}

export interface UpdatePreview {
  request: { max_parallel: number };
  hosts: UpdatePreviewHost[];
  preview_digest: string;
}

export interface UpdateOperationHost {
  system_id: number;
  hostname: string;
  status: string;
  message: string | null;
  policy: UpdatePolicyView | null;
  approval_required: boolean;
  approval: { id: number; status: string; required_approvals: number } | null;
  maintenance_window: UpdateWindowView | null;
  reboot_window: UpdateWindowView | null;
  reboot_behavior: UpdateRebootBehavior | null;
  plan_id: number | null;
  execution_id: number | null;
  packages: UpdatePackageRow[];
  verification: { status: string; message?: string | null };
  reboot: {
    state: string;
    decision_code: string;
    reboot_required: boolean | null;
    scheduled_for_at: string | null;
  } | null;
  reboot_evidence: RebootEvidence | null;
  pending_action: UpdatePendingAction | null;
  /** How the command of a running host was sent, when that was recorded. */
  delivery?: string | null;
  /** The command may still be queued for delivery, so reading the host cannot
   * settle it and resolving it takes a separate confirmation. */
  delivery_confirmation_required?: boolean;
  /** The last look at a host whose command result has not arrived. */
  host_check?: {
    state: 'busy' | 'unknown' | 'versions_unreadable' | 'delivery_unconfirmed';
    processes: string[];
    at: string;
  } | null;
}

export interface UpdateOperation {
  id: number;
  requested_username: string | null;
  created_at: string;
  status: string;
  request: {
    system_ids: number[];
    package_names: string[] | null;
    security_only: boolean;
    max_parallel: number;
  };
  hosts: UpdateOperationHost[];
}

export interface UpdateRequestSpec {
  systemIds: number[];
  /** Omit to select every pending update. */
  packageNames?: string[];
  securityOnly?: boolean;
}

export interface UpdateSubmitOptions {
  previewDigest?: string;
  /** Must match the previewed intent, or the confirmation is refused as stale. */
  securityOnly?: boolean;
  /** Repeating a key returns the same operation instead of starting another. */
  requestKey?: string;
  maxParallel?: number;
}

/** A refusal from the direct update API, with its stable reason code. */
export class UpdateRequestError extends Error {
  code?: string;
  operationId?: number;
  preview?: UpdatePreview;

  constructor(message: string, detail: { code?: string; operation_id?: number; preview?: UpdatePreview } = {}) {
    super(message);
    this.name = 'UpdateRequestError';
    this.code = detail.code;
    this.operationId = detail.operation_id;
    this.preview = detail.preview;
  }
}

export interface PackageHistoryItem {
  id: number;
  package_id: number;
  package_name: string;
  system_id: number;
  operation: string;
  old_version: string | null;
  new_version: string | null;
  status: string;
  error_message: string | null;
  performed_at: string;
  performed_by: string | null;
}

export interface PackageHistoryResponse {
  total: number;
  limit: number;
  offset: number;
  history: PackageHistoryItem[];
}

export interface FleetSearchResult {
  package_id: number;
  name: string;
  installed_version: string;
  package_type: string;
  is_held: boolean;
  is_security_critical: boolean;
  system_id: number;
  hostname: string;
  available_version: string | null;
  update_type: string | null;
  has_update: boolean;
}

export interface FleetSearchResponse {
  total: number;
  limit: number;
  offset: number;
  results: FleetSearchResult[];
}

export interface BulkPackageResult {
  system_id: number;
  hostname: string;
  status: string;
  message?: string;
  operation_id?: number;
  plan_id?: number | null;
  pending_action?: UpdatePendingAction | null;
  packages_updated?: number;
  packages_skipped?: number;
  packages_held?: number;
  packages_unheld?: number;
}

export interface BulkUpdateResponse {
  total_systems: number;
  total_updated: number;
  total_skipped: number;
  total_errors: number;
  total_pending: number;
  operation_id: number;
  results: BulkPackageResult[];
}

export interface BulkHoldResponse {
  total_systems: number;
  total_held: number;
  total_errors: number;
  results: BulkPackageResult[];
}

export interface BulkUnholdResponse {
  total_systems: number;
  total_unheld: number;
  total_errors: number;
  results: BulkPackageResult[];
}

// API functions

export const fetchPackages = async (
  systemId: number,
  search?: string,
  limit = 100,
  offset = 0
): Promise<PackageListResponse> => {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (search) params.set('search', search);

  const response = await apiFetch(`/api/backend/packages/${systemId}?${params}`);
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to fetch packages'));
  }
  return response.json();
};

export const scanPackages = async (systemId: number): Promise<ScanResult> => {
  const response = await apiFetch(`/api/backend/packages/${systemId}/scan`, {
    method: 'POST',
  });
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to scan packages'));
  }
  return response.json();
};

// Aggregate inventory row — a package plus the host it is installed on.
export interface ScopedPackageRow extends PackageItem {
  system_id: number;
  hostname: string;
}

export interface ScopedInventoryResponse {
  total: number;
  limit: number;
  offset: number;
  packages: ScopedPackageRow[];
}

/**
 * Installed-package inventory across a cohort (fleet / group / smart
 * group). Each row carries its hostname. `scope.type === 'system'` should use
 * {@link fetchPackages} instead; this endpoint is the multi-host aggregate.
 */
export const fetchScopedInventory = async (
  scope: PackageScope,
  search?: string,
  limit = 100,
  offset = 0
): Promise<ScopedInventoryResponse> => {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (search) params.set('search', search);
  for (const [k, v] of Object.entries(scopeSearchParams(scope))) params.set(k, v);
  const response = await apiFetch(`/api/backend/packages/inventory?${params}`);
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to load package inventory'));
  }
  return response.json();
};

export const fetchAllUpdates = async (
  scope?: PackageScope
): Promise<PackageUpdateItem[]> => {
  const params = new URLSearchParams(scope ? scopeSearchParams(scope) : {});
  const qs = params.toString();
  const response = await apiFetch(
    `/api/backend/packages/updates/all${qs ? `?${qs}` : ''}`
  );
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to fetch updates'));
  }
  return response.json();
};

export const fetchAptMetadataFreshness = async (
  scope?: PackageScope
): Promise<AptMetadataFreshness[]> => {
  const params = new URLSearchParams(scope ? scopeSearchParams(scope) : {});
  const qs = params.toString();
  const response = await apiFetch(
    `/api/backend/packages/metadata-freshness${qs ? `?${qs}` : ''}`
  );
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to fetch metadata freshness'));
  }
  return response.json();
};

export const fetchSystemUpdates = async (systemId: number): Promise<PackageUpdateItem[]> => {
  const response = await apiFetch(`/api/backend/packages/updates/${systemId}`);
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to fetch updates'));
  }
  return response.json();
};

/** The server answered and turned the request down, so nothing was accepted. */
export function wasRefused(error: unknown): boolean {
  if (error instanceof UpdateRequestError) return true;
  const status = (error as { status?: number } | null)?.status;
  return typeof status === 'number' && status >= 400 && status < 500;
}

async function updateError(response: Response, fallback: string): Promise<Error> {
  const body = await response.json().catch(() => null);
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
    const typed = detail as { message?: string; code?: string; operation_id?: number; preview?: UpdatePreview };
    return new UpdateRequestError(typed.message || fallback, typed);
  }
  return Object.assign(new Error(formatApiError(body, fallback)), { status: response.status });
}

async function postUpdate<T>(path: string, body: Record<string, unknown>, fallback: string): Promise<T> {
  const response = await apiFetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw await updateError(response, fallback);
  return response.json();
}

function submitFields(options: UpdateSubmitOptions): Record<string, unknown> {
  return {
    ...(options.previewDigest ? { preview_digest: options.previewDigest } : {}),
    ...(options.requestKey ? { request_key: options.requestKey } : {}),
    ...(options.securityOnly ? { security_only: true } : {}),
  };
}

/** What an update would do: hosts, packages, approval, windows and reboot handling. */
export const previewUpdates = (spec: UpdateRequestSpec): Promise<UpdatePreview> =>
  postUpdate(
    '/api/backend/packages/updates/preview',
    {
      system_ids: spec.systemIds,
      package_names: spec.packageNames ?? null,
      security_only: Boolean(spec.securityOnly),
    },
    'Failed to preview the update'
  );

/**
 * Submit a single-host update. The answer comes as soon as the operation is
 * recorded; unless `status` is already `success` or `error`, the outcome is read
 * from the operation record.
 */
export const applyUpdates = (
  systemId: number,
  packageNames?: string[],
  options: UpdateSubmitOptions = {}
): Promise<ApplyUpdatesResult> =>
  postUpdate(
    `/api/backend/packages/${systemId}/update`,
    { ...(packageNames ? { package_names: packageNames } : {}), ...submitFields(options) },
    'Failed to apply updates'
  );

export const fetchAllSecurityUpdates = async (
  scope?: PackageScope
): Promise<PackageUpdateItem[]> => {
  const params = new URLSearchParams(scope ? scopeSearchParams(scope) : {});
  const qs = params.toString();
  const response = await apiFetch(
    `/api/backend/packages/security/all${qs ? `?${qs}` : ''}`
  );
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to fetch security updates'));
  }
  return response.json();
};

export const fetchSystemSecurityUpdates = async (
  systemId: number
): Promise<PackageUpdateItem[]> => {
  const response = await apiFetch(`/api/backend/packages/security/${systemId}`);
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to fetch security updates'));
  }
  return response.json();
};

export const scanSecurityUpdates = async (systemId: number): Promise<ScanResult> => {
  const response = await apiFetch(`/api/backend/packages/${systemId}/scan-security`, {
    method: 'POST',
  });
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to scan security updates'));
  }
  return response.json();
};

export const applySecurityUpdates = (
  systemId: number,
  options: UpdateSubmitOptions = {}
): Promise<ApplyUpdatesResult> =>
  postUpdate(
    `/api/backend/packages/${systemId}/update-security`,
    submitFields(options),
    'Failed to apply security updates'
  );

export const fetchUpdateOperations = async (): Promise<UpdateOperation[]> => {
  const response = await apiFetch('/api/backend/packages/operations');
  if (!response.ok) throw await updateError(response, 'Failed to list update operations');
  return response.json();
};

/** The caller's own operation submitted with `requestKey`, without submitting. */
export const findUpdateOperation = async (requestKey: string): Promise<UpdateOperation | null> => {
  const params = new URLSearchParams({ request_key: requestKey });
  const response = await apiFetch(`/api/backend/packages/operations?${params}`);
  if (!response.ok) throw await updateError(response, 'Failed to look up the update operation');
  const found: UpdateOperation[] = await response.json();
  return found[0] ?? null;
};

export const fetchUpdateOperation = async (operationId: number): Promise<UpdateOperation> => {
  const response = await apiFetch(`/api/backend/packages/operations/${operationId}`);
  if (!response.ok) throw await updateError(response, 'Failed to load the update operation');
  return response.json();
};

export const cancelUpdateOperation = (operationId: number): Promise<UpdateOperation> =>
  postUpdate(
    `/api/backend/packages/operations/${operationId}/cancel`,
    {},
    'Failed to cancel the update operation'
  );

/**
 * An administrator's decision about a host whose command result never arrived.
 * The backend checks the host first and refuses while package work runs on it.
 */
export const resolveUnresolvedHost = (
  operationId: number,
  systemId: number,
  reason: string,
  noQueuedDeliveryConfirmed = false
): Promise<UpdateOperation> =>
  postUpdate(
    `/api/backend/packages/operations/${operationId}/hosts/${systemId}/resolve`,
    {
      reason,
      no_package_work_confirmed: true,
      no_queued_delivery_confirmed: noQueuedDeliveryConfirmed,
    },
    'Failed to resolve the host'
  );

export const holdPackages = async (
  systemId: number,
  packageNames: string[]
): Promise<{ system_id: number; hostname: string; status: string; packages_held: number }> => {
  const response = await apiFetch(`/api/backend/packages/${systemId}/hold`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ package_names: packageNames }),
  });
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to hold packages'));
  }
  return response.json();
};

export const unholdPackages = async (
  systemId: number,
  packageNames: string[]
): Promise<{ system_id: number; hostname: string; status: string; packages_unheld: number }> => {
  const response = await apiFetch(`/api/backend/packages/${systemId}/unhold`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ package_names: packageNames }),
  });
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to unhold packages'));
  }
  return response.json();
};

export const removePackages = async (
  systemId: number,
  packageNames: string[]
): Promise<{
  system_id: number;
  hostname: string;
  status: string;
  packages_removed: number;
  packages_skipped: number;
}> => {
  const response = await apiFetch(`/api/backend/packages/${systemId}/remove`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ package_names: packageNames }),
  });
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to remove packages'));
  }
  return response.json();
};

export const fetchAllHistory = async (
  limit = 50,
  offset = 0,
  scope?: PackageScope
): Promise<PackageHistoryResponse> => {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (scope) {
    for (const [k, v] of Object.entries(scopeSearchParams(scope))) params.set(k, v);
  }
  const response = await apiFetch(`/api/backend/packages/history/all?${params}`);
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to fetch history'));
  }
  return response.json();
};

export const fetchSystemHistory = async (
  systemId: number,
  limit = 50,
  offset = 0
): Promise<PackageHistoryResponse> => {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  const response = await apiFetch(`/api/backend/packages/history/${systemId}?${params}`);
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to fetch history'));
  }
  return response.json();
};

export const searchFleetPackages = async (
  name: string,
  version?: string,
  isHeld?: boolean,
  hasUpdate?: boolean,
  limit = 50,
  offset = 0,
  scope?: PackageScope
): Promise<FleetSearchResponse> => {
  const params = new URLSearchParams({ name, limit: String(limit), offset: String(offset) });
  if (version) params.set('version', version);
  if (isHeld !== undefined) params.set('is_held', String(isHeld));
  if (hasUpdate !== undefined) params.set('has_update', String(hasUpdate));
  if (scope) {
    for (const [k, v] of Object.entries(scopeSearchParams(scope))) params.set(k, v);
  }

  const response = await apiFetch(`/api/backend/packages/search?${params}`);
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to search packages'));
  }
  return response.json();
};

export const bulkUpdatePackages = (
  systemIds: number[],
  packageNames?: string[],
  options: UpdateSubmitOptions = {}
): Promise<BulkUpdateResponse> =>
  postUpdate(
    '/api/backend/packages/bulk/update',
    {
      system_ids: systemIds,
      package_names: packageNames || null,
      ...submitFields(options),
      ...(options.maxParallel ? { max_parallel: options.maxParallel } : {}),
    },
    'Failed to bulk update packages'
  );

export interface RebootBatchResult {
  pause_reason?: string | null;
  dispatched_count?: number;
  verified_count?: number;
  succeeded_count: number;
  failed_count: number;
  not_due_count: number;
  no_due: boolean;
}

/**
 * Act on the reboot queue of an operation's execution. Each call handles one
 * bounded batch of the reboots that are due.
 */
/** Ask the hosts again and refresh the reboot queue of an execution. */
export const reconcileRebootQueue = (executionId: number): Promise<unknown> =>
  postUpdate(
    `/api/backend/patch/update-executions/${executionId}/reboots/reconcile`,
    {},
    'Failed to reconcile the reboot queue'
  );

export const runDueReboots = (
  executionId: number,
  step: 'dispatch-due' | 'verify-due'
): Promise<RebootBatchResult> =>
  postUpdate(
    `/api/backend/patch/update-executions/${executionId}/reboots/${step}`,
    {},
    step === 'dispatch-due' ? 'Failed to send reboots' : 'Failed to verify reboots'
  );

export const bulkHoldPackages = async (
  systemIds: number[],
  packageNames: string[]
): Promise<BulkHoldResponse> => {
  const response = await apiFetch('/api/backend/packages/bulk/hold', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ system_ids: systemIds, package_names: packageNames }),
  });
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to bulk hold packages'));
  }
  return response.json();
};

export const bulkUnholdPackages = async (
  systemIds: number[],
  packageNames: string[]
): Promise<BulkUnholdResponse> => {
  const response = await apiFetch('/api/backend/packages/bulk/unhold', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ system_ids: systemIds, package_names: packageNames }),
  });
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Failed to unhold packages'));
  }
  return response.json();
};

// Cohort package/security refresh scan across a group/smart-group scope.
export interface CohortScanHostResult {
  system_id: number;
  hostname: string;
  status: string; // success | error | already_running
  message?: string | null;
  /** `partial` when the host scanned but its counts rest on unverified metadata. */
  scan_state?: string | null;
}

export interface CohortScanResult {
  scope_type: string;
  scope_id: number | null;
  security: boolean;
  total: number;
  success_count: number;
  failure_count: number;
  skipped_count: number;
  /** Hosts counted in success_count whose counts are not verified. */
  partial_count?: number;
  results: CohortScanHostResult[];
  fleet_operation_id: number | null;
}

/**
 * Scan package (or security) inventory across a resolved cohort. The backend
 * resolves the scope and reports per-host scan status.
 */
export const scanScope = async (
  scope: PackageScope,
  opts?: { security?: boolean }
): Promise<CohortScanResult> => {
  const response = await apiFetch('/api/backend/packages/scope/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      scope_type: scope.type,
      scope_id: scope.id,
      security: Boolean(opts?.security),
    }),
  });
  if (!response.ok) {
    const error = await response.json();
    throw new Error(formatApiError(error, 'Cohort scan failed'));
  }
  return response.json();
};
