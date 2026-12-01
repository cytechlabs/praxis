/**
 * Repository update discovery API client.
 *
 * Candidates, observed and trusted repositories, and application mappings. The
 * interface reads these generic structures; nothing here knows any product.
 * Every route goes through the `/api/backend/...` proxy prefix.
 */
import { apiFetch, formatApiError } from '../utils/api';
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
  fix_claim: { claimed: boolean; basis: string };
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
