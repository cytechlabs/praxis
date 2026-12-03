/**
 * Repository update discovery: candidates offered by the hosts' configured
 * repositories, the repositories they come from, the operator's trusted
 * repositories, and the application mappings that qualify candidates.
 *
 * The view is generic. Product rules arrive from the API as data and are shown
 * as capabilities; nothing here names a product. Authorization is enforced by
 * the backend; `isAdmin` only decides whether the trust controls are enabled.
 */
import React, { useCallback, useEffect, useState } from 'react';
import Pagination from '@/components/Pagination';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorState,
  LoadingState,
} from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import { ApplicationInstallations, AssessmentSummary } from './ApplicationInstallations';
import {
  type ApplicationMapping,
  blockedReason,
  reviewNote,
  CAPABILITY_LABELS,
  type CapabilityName,
  type CapabilityStatus,
  createTrustedOrigin,
  deleteTrustedOrigin,
  listApplicationMappings,
  listCandidates,
  listObservedOrigins,
  listTrustedOrigins,
  type MetadataState,
  type ObservedOrigin,
  type TrustedOrigin,
  type TrustState,
  type UpdateCandidate,
  updateTrustedOrigin,
} from '@/services/thirdPartyUpdateService';

const TRUST_TONE: Record<TrustState, 'success' | 'warning' | 'neutral'> = {
  trusted: 'success',
  untrusted: 'warning',
  unknown: 'neutral',
};
const TRUST_LABEL: Record<TrustState, string> = {
  trusted: 'Trusted repository',
  untrusted: 'Repository not trusted',
  unknown: 'Repository unknown',
};
const METADATA_TONE: Record<MetadataState, 'success' | 'warning' | 'neutral'> = {
  fresh: 'success',
  stale: 'warning',
  unverified: 'warning',
  missing: 'neutral',
};
const METADATA_LABEL: Record<MetadataState, string> = {
  fresh: 'Metadata current',
  stale: 'Metadata stale',
  unverified: 'Metadata unverified',
  missing: 'Metadata missing',
};
const CAPABILITY_TONE: Record<CapabilityStatus, 'success' | 'warning' | 'neutral'> = {
  supported: 'success',
  partial: 'warning',
  unsupported: 'neutral',
};

export const PAGE_SIZE = 50;

const INSTALLED_ORIGIN_LABEL: Record<string, string> = {
  same: 'Installed from the same repository',
  different: 'Installed from a different repository',
  unknown: 'Installed origin not recorded',
};

const errorText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

interface Props {
  isAdmin: boolean;
}

const CandidateRow: React.FC<{ c: UpdateCandidate }> = ({ c }) => (
  <tr className="border-t border-border align-top" data-testid="candidate-row">
    <td className="px-3 py-2 text-sm">
      <div className="font-medium text-content">{c.name}</div>
      <div className="text-xs text-content-subtle">
        {c.hostname}
        {c.architecture ? ` (${c.architecture})` : ''}
      </div>
      {c.application && (
        <div className="text-xs text-content-subtle">
          {c.application.product} {c.application.edition}
        </div>
      )}
    </td>
    <td className="px-3 py-2 text-sm">
      <div>{c.installed_version}</div>
      <div className="text-xs text-content-subtle">installed</div>
      <div className="mt-1 break-all text-xs text-content-muted" data-testid="installed-origin">
        {c.installed_origin.repository
          ? `From ${c.installed_origin.repository}`
          : INSTALLED_ORIGIN_LABEL.unknown}
      </div>
      {c.installed_origin.state === 'different' && (
        <Badge variant="warning">{INSTALLED_ORIGIN_LABEL.different}</Badge>
      )}
    </td>
    <td className="px-3 py-2 text-sm">
      <div>{c.offered_version}</div>
      <div className="text-xs text-content-subtle">offered</div>
    </td>
    <td className="px-3 py-2 text-sm">
      <div className="break-all">{c.origin.repository ?? 'Not reported'}</div>
      <div className="text-xs text-content-subtle">
        {c.origin.channel ? `Channel ${c.origin.channel}` : 'No channel'}
      </div>
      {c.origin.sources.length > 1 && (
        <div className="text-xs text-warning" data-testid="several-sources">
          Also offered by {c.origin.sources.length - 1} other source
          {c.origin.sources.length === 2 ? '' : 's'}
        </div>
      )}
      <Badge variant={TRUST_TONE[c.origin.trust]}>{TRUST_LABEL[c.origin.trust]}</Badge>
    </td>
    <td className="px-3 py-2 text-sm">
      {c.observed_at ? <FormattedTimestamp value={c.observed_at} /> : 'Never observed'}
      <div className="mt-1">
        <Badge variant={METADATA_TONE[c.metadata.state]}>
          {METADATA_LABEL[c.metadata.state]}
        </Badge>
      </div>
    </td>
    <td className="px-3 py-2 text-sm">
      <div className="flex flex-wrap gap-1">
        {c.held && <Badge variant="warning">Held</Badge>}
        {c.pinned && <Badge variant="info">Pinned</Badge>}
        {!c.held && !c.pinned && <span className="text-content-subtle">None</span>}
      </div>
    </td>
    <td className="px-3 py-2 text-sm">
      {c.path === 'ordinary' ? (
        <>
          <Badge variant="neutral">Ordinary update</Badge>
          <div className="mt-1 text-xs text-content-muted">
            No trusted repository or mapping names it, so the repository policy is not applied.
          </div>
          {reviewNote(c) && (
            <div className="mt-1 text-xs text-content-subtle" data-testid="review-note">
              If its repository were trusted: {reviewNote(c)}
            </div>
          )}
        </>
      ) : c.eligible ? (
        <Badge variant="success">Can be selected</Badge>
      ) : (
        <>
          <Badge variant="danger">Blocked</Badge>
          <div className="mt-1 text-xs text-content-muted">{blockedReason(c)}</div>
        </>
      )}
      {c.application?.assessment && (
        <div className="mt-2">
          <AssessmentSummary assessment={c.application.assessment} />
        </div>
      )}
      <div className="mt-1 text-xs text-content-subtle" data-testid="fix-claim">
        {c.fix_claim.claimed
          ? `Fix claimed from vendor records: fixed in ${c.fix_claim.fixed_version ?? 'the offered version'}${
              c.fix_claim.cves?.length ? ` (${c.fix_claim.cves.join(', ')})` : ''
            }`
          : 'Update only, no fix claimed'}
      </div>
    </td>
  </tr>
);

export const CandidatesTable: React.FC<{ items: UpdateCandidate[] }> = ({ items }) => (
  <div className="overflow-x-auto">
    <table className="w-full text-left">
      <thead className="text-xs text-content-subtle">
        <tr>
          <th className="px-3 py-2 font-medium">Package</th>
          <th className="px-3 py-2 font-medium">Installed and its origin</th>
          <th className="px-3 py-2 font-medium">Offered</th>
          <th className="px-3 py-2 font-medium">Offered from</th>
          <th className="px-3 py-2 font-medium">Observed</th>
          <th className="px-3 py-2 font-medium">Holds and pins</th>
          <th className="px-3 py-2 font-medium">Selection</th>
        </tr>
      </thead>
      <tbody>
        {items.map((c) => (
          <CandidateRow key={`${c.system_id}:${c.name}:${c.architecture ?? ''}`} c={c} />
        ))}
      </tbody>
    </table>
  </div>
);

export const MappingCapabilities: React.FC<{ mapping: ApplicationMapping }> = ({ mapping }) => (
  <div data-testid={`mapping-${mapping.id}`}>
    <div className="text-sm font-medium text-content">
      {mapping.product}{' '}
      <span className="text-content-subtle">
        ({mapping.editions.map((e) => e.name).join(', ')})
      </span>
    </div>
    <ul className="mt-2 space-y-1">
      {(Object.keys(CAPABILITY_LABELS) as CapabilityName[]).map((cap) => {
        const entry = mapping.capabilities[cap];
        return (
          <li key={cap} className="flex flex-wrap items-center gap-2 text-sm">
            <span className="w-36 text-content-muted">{CAPABILITY_LABELS[cap]}</span>
            <Badge variant={CAPABILITY_TONE[entry.status]}>{entry.status}</Badge>
            {entry.reason && (
              <span className="text-xs text-content-subtle">{entry.reason}</span>
            )}
          </li>
        );
      })}
    </ul>
    <p className="mt-2 text-xs text-content-subtle">
      Supported versions {mapping.version.supported_range.min} up to{' '}
      {mapping.version.supported_range.max_exclusive}. Installation types:{' '}
      {mapping.installation_types.supported.join(', ')}.
    </p>
  </div>
);

const RepositoryUpdates: React.FC<Props> = ({ isAdmin }) => {
  const [governedOnly, setGovernedOnly] = useState(false);
  const [offset, setOffset] = useState(0);
  const [items, setItems] = useState<UpdateCandidate[] | null>(null);
  const [total, setTotal] = useState(0);
  const [observed, setObserved] = useState<ObservedOrigin[]>([]);
  const [trusted, setTrusted] = useState<TrustedOrigin[]>([]);
  const [mappings, setMappings] = useState<ApplicationMapping[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [cands, obs, tr, maps] = await Promise.all([
        listCandidates({ governedOnly, limit: PAGE_SIZE, offset }),
        listObservedOrigins(),
        listTrustedOrigins(),
        listApplicationMappings(),
      ]);
      // After a change the page can fall past the end; go to the last page.
      if (cands.items.length === 0 && cands.total > 0 && offset > 0) {
        setOffset(Math.floor((cands.total - 1) / PAGE_SIZE) * PAGE_SIZE);
        return;
      }
      setItems(cands.items);
      setTotal(cands.total);
      setObserved(obs);
      setTrusted(tr);
      setMappings(maps);
    } catch (e) {
      setError(errorText(e));
    }
  }, [governedOnly, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setActionError(null);
    try {
      await fn();
      await load();
    } catch (e) {
      setActionError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  if (error) {
    return <ErrorState title="Could not load repository updates" description={error} onRetry={load} />;
  }
  if (items === null) return <LoadingState label="Loading repository updates" />;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader
          action={
            <label className="flex items-center gap-2 text-sm text-content-muted">
              <input
                type="checkbox"
                checked={governedOnly}
                onChange={(e) => {
                  setOffset(0);
                  setGovernedOnly(e.target.checked);
                }}
              />
              Only trusted repositories and mapped applications
            </label>
          }
        >
          Update candidates
        </CardHeader>
        <CardBody>
          {items.length === 0 ? (
            <EmptyState
              title="No candidates to show"
              description="Update candidates appear here after a package scan. Trusting a repository applies the repository policy to its updates; other updates are unaffected."
            />
          ) : (
            <>
              <CandidatesTable items={items} />
              {total > PAGE_SIZE && (
                <Pagination
                  offset={offset}
                  limit={PAGE_SIZE}
                  total={total}
                  onPageChange={(next) => setOffset(Math.max(0, next))}
                />
              )}
            </>
          )}
        </CardBody>
      </Card>

      <ApplicationInstallations mappings={mappings} />

      <Card>
        <CardHeader>Repositories seen on hosts</CardHeader>
        <CardBody>
          {actionError && (
            <p role="alert" className="mb-2 text-sm text-danger">
              {actionError}
            </p>
          )}
          {observed.length === 0 ? (
            <p className="text-sm text-content-muted">No repository evidence has been collected yet.</p>
          ) : (
            <ul className="divide-y divide-border">
              {observed.map((o) => (
                <li
                  key={`${o.package_manager}:${o.repository}:${o.channel ?? ''}`}
                  className="flex flex-wrap items-center justify-between gap-2 py-2"
                  data-testid="observed-origin"
                >
                  <div className="min-w-0">
                    <div className="break-all text-sm text-content">{o.repository}</div>
                    <div className="text-xs text-content-subtle">
                      {o.package_manager.toUpperCase()}
                      {o.channel ? `, channel ${o.channel}` : ''}, {o.package_count} package
                      {o.package_count === 1 ? '' : 's'} on {o.system_count} host
                      {o.system_count === 1 ? '' : 's'}
                      {o.suggested_by_mapping ? `, suggested by the ${o.suggested_by_mapping} mapping` : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant={TRUST_TONE[o.trust]}>{TRUST_LABEL[o.trust]}</Badge>
                    {o.trust !== 'trusted' && (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={!isAdmin || busy}
                        title={isAdmin ? undefined : 'Only an administrator can trust a repository'}
                        onClick={() =>
                          act(() =>
                            createTrustedOrigin({
                              label: o.repository,
                              package_manager: o.package_manager,
                              origin: o.repository,
                            }),
                          )
                        }
                      >
                        Trust repository
                      </Button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader>Trusted repositories</CardHeader>
        <CardBody>
          {trusted.length === 0 ? (
            <p className="text-sm text-content-muted">
              No repository is trusted yet. Candidates for mapped applications stay blocked until one is.
            </p>
          ) : (
            <ul className="divide-y divide-border">
              {trusted.map((t) => (
                <li
                  key={t.id}
                  className="flex flex-wrap items-center justify-between gap-2 py-2"
                  data-testid="trusted-origin"
                >
                  <div className="min-w-0">
                    <div className="text-sm text-content">{t.label}</div>
                    <div className="break-all text-xs text-content-subtle">
                      {t.package_manager.toUpperCase()} {t.origin}
                      {t.channels.length > 0 ? `, channels ${t.channels.join(', ')}` : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant={t.enabled ? 'success' : 'neutral'}>
                      {t.enabled ? 'Enabled' : 'Disabled'}
                    </Badge>
                    <Badge variant={t.allow_installed_origin_change ? 'warning' : 'neutral'}>
                      {t.allow_installed_origin_change
                        ? 'Installed origin change accepted'
                        : 'Installed origin must match'}
                    </Badge>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={!isAdmin || busy}
                      onClick={() =>
                        act(() =>
                          updateTrustedOrigin(t.id, {
                            allow_installed_origin_change: !t.allow_installed_origin_change,
                          }),
                        )
                      }
                    >
                      {t.allow_installed_origin_change ? 'Require origin match' : 'Accept origin change'}
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={!isAdmin || busy}
                      onClick={() => act(() => updateTrustedOrigin(t.id, { enabled: !t.enabled }))}
                    >
                      {t.enabled ? 'Disable' : 'Enable'}
                    </Button>
                    <Button
                      size="sm"
                      variant="danger"
                      disabled={!isAdmin || busy}
                      onClick={() => act(() => deleteTrustedOrigin(t.id))}
                    >
                      Remove
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader>Application mappings</CardHeader>
        <CardBody>
          <div className="grid gap-4 md:grid-cols-2">
            {mappings.map((m) => (
              <MappingCapabilities key={m.id} mapping={m} />
            ))}
          </div>
        </CardBody>
      </Card>
    </div>
  );
};

export default RepositoryUpdates;
