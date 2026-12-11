/**
 * Installed, offered and fixed versions per host for applications whose mapping
 * has a product assessor, and the assessment shown beside an update candidate.
 *
 * Everything displayed arrives from the API: the fix state, the route an update
 * takes (a pinned package update or a guided upgrade), the prerequisites, the
 * verification state and the installation types the inventory cannot see. The
 * view holds no product rules and decides nothing; the backend does.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import TableColumns from '@/components/patch/TableColumns';
import { Badge, Button, Card, CardBody, CardHeader } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import {
  type ApplicationAssessment,
  type ApplicationHostsReport,
  type ApplicationMapping,
  type ApplicationVerification,
  checkApplicationHost,
  fetchReleaseNotices,
  type FixState,
  followHostCheck,
  type HostApplication,
  type HostCheckState,
  listApplicationHosts,
  type NoticeReview,
  type PrerequisiteStatus,
  type ReleaseNoticeStatus,
  type UpdateRoute,
  type VendorEvidence,
  verifyApplication,
} from '@/services/thirdPartyUpdateService';
import { type FollowOptions, isAbort, OperationUnconfirmedError } from '@/services/trackedOperation';

type Tone = 'success' | 'warning' | 'neutral' | 'info' | 'danger';

export const FIX_LABEL: Record<FixState, string> = {
  fix_offered: 'Offered version fixes it',
  repository_lag: 'Repository lag',
  no_branch_fix: 'No fix for this branch',
  no_vendor_finding: 'No vendor finding',
  insufficient_evidence: 'Insufficient evidence',
};
const FIX_TONE: Record<FixState, Tone> = {
  fix_offered: 'success',
  repository_lag: 'warning',
  no_branch_fix: 'danger',
  no_vendor_finding: 'neutral',
  insufficient_evidence: 'neutral',
};
export const ROUTE_LABEL: Record<UpdateRoute, string> = {
  package_update: 'Pinned package update',
  guided_upgrade: 'Guided upgrade',
  blocked: 'Blocked',
  none: 'No update offered',
};
const ROUTE_TONE: Record<UpdateRoute, Tone> = {
  package_update: 'success',
  guided_upgrade: 'info',
  blocked: 'danger',
  none: 'neutral',
};
const PREREQ_LABEL: Record<PrerequisiteStatus, string> = {
  met: 'Met',
  unmet: 'Not met',
  unknown: 'Unknown',
  checked_before_install: 'Checked on the host before install',
};
const PREREQ_TONE: Record<PrerequisiteStatus, Tone> = {
  met: 'success',
  unmet: 'danger',
  unknown: 'warning',
  checked_before_install: 'neutral',
};
const HOST_CHECK_LABEL: Record<HostCheckState, string> = {
  required: 'Host check required',
  passed: 'Host check passed',
  failed: 'Host check failed',
  unknown: 'Host check could not establish everything',
};
const HOST_CHECK_TONE: Record<HostCheckState, Tone> = {
  required: 'warning',
  passed: 'success',
  failed: 'danger',
  unknown: 'warning',
};
const VERIFICATION_LABEL: Record<string, string> = {
  verified: 'Verified',
  pending: 'Verification pending',
  failed: 'Verification failed',
  not_applicable: 'Not applicable',
};
const VERIFICATION_TONE: Record<string, Tone> = {
  verified: 'success',
  pending: 'warning',
  failed: 'danger',
  not_applicable: 'neutral',
};

const errorText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** What the official release notices say about this host's fix, beside the vendor records. */
const NoticeEvidence: React.FC<{ review: NoticeReview }> = ({ review }) => {
  // A server may send only the held count when it could not compare anything.
  const problems = review.problems ?? [];
  const corroborated = review.corroborated ?? [];
  if (problems.length > 0) {
    return (
      <div className="text-xs text-content-muted" data-testid="notice-problems">
        Release notices do not confirm the records: {problems[0].reason}
        {problems.length > 1 && ` (and ${problems.length - 1} more)`}
      </div>
    );
  }
  if (corroborated.length === 0 && !review.released) return null;
  return (
    <div className="text-xs text-content-muted" data-testid="notice-confirmed">
      Release notice confirms {corroborated.length > 0 ? corroborated.join(', ') : 'the release'}
      {review.released && (
        <>
          {': '}
          <a href={review.released.url} target="_blank" rel="noreferrer" className="underline">
            {review.released.title}
          </a>
        </>
      )}
    </div>
  );
};

/** How many official release notices are held and a way to load them. */
const ReleaseNoticePanel: React.FC<{
  status: ReleaseNoticeStatus;
  canRefresh: boolean;
  onChanged: () => void;
}> = ({ status, canRefresh, onChanged }) => {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const refresh = async () => {
    setBusy(true);
    setError(null);
    try {
      await fetchReleaseNotices();
      onChanged();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="text-xs text-content-muted" data-testid="release-notices">
      {status.count === 0
        ? 'No release notices have been retrieved from the vendor, so no fix is claimed.'
        : `${status.count} release notice${status.count === 1 ? '' : 's'} retrieved from the vendor; newest published ${
            status.newest_published ? status.newest_published.slice(0, 10) : 'unknown'
          }, last loaded ${status.last_observed ? status.last_observed.slice(0, 10) : 'unknown'}.`}
      {(status.unverified_imports ?? 0) > 0 &&
        ` ${status.unverified_imports} uploaded notice${status.unverified_imports === 1 ? ' is' : 's are'} unverified and not used as evidence.`}{' '}
      {canRefresh && (
        <button
          type="button"
          className="underline"
          disabled={busy}
          onClick={() => {
            refresh();
          }}
          data-testid="refresh-notices"
        >
          {busy ? 'Loading' : 'Load from the vendor'}
        </button>
      )}
      {error && (
        <span role="alert" className="ml-2 text-danger">
          {error}
        </span>
      )}
    </div>
  );
};

/** What the installed package is and, separately, how it got there. */
const InstalledIdentity: React.FC<{ identity: VendorEvidence['identity'] }> = ({ identity }) => {
  if (!identity?.installed || !identity.acquisition) return null;
  const { installed, acquisition, artifact } = identity;
  let basis = installed.status === 'official' ? 'official' : `${installed.status} (${installed.reason})`;
  if (installed.basis === 'artifact_identity') basis = 'official: the installed files match the vendor artifact';
  if (installed.basis === 'governed_installation') basis = 'official: installed by a governed Praxis run';
  return (
    <div className="text-xs text-content-muted" data-testid="installed-identity">
      <div>Installed package: {basis}</div>
      {artifact?.sha256 && (
        <div className="text-content-subtle" data-testid="artifact-evidence">
          Compared with {artifact.package} {artifact.version} {artifact.architecture}
          {artifact.files_compared ? `, ${artifact.files_compared} files` : ''} (sha256{' '}
          {artifact.sha256.slice(0, 12)}
          {artifact.signed_by ? `, metadata signed by key ${artifact.signed_by.slice(-16)}` : ''})
          {artifact.differences && artifact.differences.length > 0 && (
            <ul className="ml-4 list-disc">
              {artifact.differences.map((d) => (
                <li key={d}>{d}</li>
              ))}
              {(artifact.difference_count ?? 0) > artifact.differences.length && (
                <li>and {(artifact.difference_count ?? 0) - artifact.differences.length} more</li>
              )}
            </ul>
          )}
          {artifact.configuration_differences && artifact.configuration_differences.length > 0 && (
            <div>Configuration files that differ, not judged: {artifact.configuration_differences.join('; ')}</div>
          )}
        </div>
      )}
      <div>Acquisition history: {acquisition.reason}</div>
    </div>
  );
};

/** Fix state, route, prerequisites and guided steps for one assessed installation. */
export const AssessmentSummary: React.FC<{ assessment: ApplicationAssessment }> = ({
  assessment,
}) => (
  <div className="space-y-1" data-testid="assessment">
    <div className="flex flex-wrap gap-1">
      <Badge variant={FIX_TONE[assessment.vendor.state]}>{FIX_LABEL[assessment.vendor.state]}</Badge>
      <Badge variant={ROUTE_TONE[assessment.route]}>{ROUTE_LABEL[assessment.route]}</Badge>
    </div>
    <div className="text-xs text-content-muted" data-testid="fix-reason">
      {assessment.vendor.reason}
    </div>
    {assessment.vendor.identity && !assessment.vendor.identity.verified && (
      <div className="text-xs text-content-muted" data-testid="identity-unverified">
        Provenance not confirmed:{' '}
        {assessment.vendor.identity.installed && assessment.vendor.identity.installed.status !== 'official'
          ? `installed package is ${assessment.vendor.identity.installed.status} (${assessment.vendor.identity.installed.reason})`
          : assessment.vendor.identity.reason}
      </div>
    )}
    <InstalledIdentity identity={assessment.vendor.identity} />
    {assessment.vendor.notices && <NoticeEvidence review={assessment.vendor.notices} />}
    {assessment.guided_upgrade && (
      <div className="text-xs text-content-muted" data-testid="guided-upgrade">
        <div>Guided upgrade required:</div>
        <ul className="ml-4 list-disc">
          {assessment.guided_upgrade.reasons.map((r) => (
            <li key={r.code}>{r.message}</li>
          ))}
        </ul>
        {assessment.guided_upgrade.ordered_path && assessment.guided_upgrade.ordered_path.length > 0 && (
          <ol className="ml-4 list-decimal" data-testid="ordered-path">
            {assessment.guided_upgrade.ordered_path.map((step) => (
              <li key={step.version}>
                {step.version}
                {step.kind === 'required_stop' ? ' (required stop)' : ' (target)'}
                {step.conditional ? ', conditional' : ''}
              </li>
            ))}
          </ol>
        )}
        {!assessment.guided_upgrade.ordered_path?.length && assessment.guided_upgrade.steps?.length > 0 && (
          <ol className="ml-4 list-decimal" data-testid="guided-steps">
            {assessment.guided_upgrade.steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        )}
        {assessment.guided_upgrade.next_required_stop && (
          <div>Next required stop: {assessment.guided_upgrade.next_required_stop}</div>
        )}
        {assessment.guided_upgrade.stop_beyond_target && (
          <div data-testid="stop-beyond-target">
            Required stop {assessment.guided_upgrade.stop_beyond_target} is above the
            {assessment.guided_upgrade.target ? ` offered ${assessment.guided_upgrade.target}` : ' offered release'}
            {' '}and is not offered by the repository yet.
          </div>
        )}
        {assessment.guided_upgrade.reference && (
          <a
            className="text-brand underline"
            href={assessment.guided_upgrade.reference}
            target="_blank"
            rel="noreferrer"
          >
            Vendor upgrade path
          </a>
        )}
      </div>
    )}
    {assessment.host_check && (
      <div className="text-xs text-content-muted" data-testid="host-check">
        <Badge variant={HOST_CHECK_TONE[assessment.host_check.state]}>
          {HOST_CHECK_LABEL[assessment.host_check.state]}
        </Badge>{' '}
        for offered {assessment.host_check.offered_version}
        {assessment.host_check.reason && `: ${assessment.host_check.reason}`}
        {assessment.host_check.checked_at && (
          <>
            , checked <FormattedTimestamp value={assessment.host_check.checked_at} />
          </>
        )}
        {assessment.host_check.expires_at && (
          <>
            , counts until <FormattedTimestamp value={assessment.host_check.expires_at} />
          </>
        )}
      </div>
    )}
    <ul className="space-y-0.5" data-testid="prerequisites">
      {assessment.prerequisites.map((p) => (
        <li key={p.id} className="flex flex-wrap items-center gap-1 text-xs">
          <span className="text-content-muted">{p.label}</span>
          <Badge variant={PREREQ_TONE[p.status]}>{PREREQ_LABEL[p.status]}</Badge>
          {p.detail && <span className="w-full text-content-subtle">{p.detail}</span>}
        </li>
      ))}
    </ul>
  </div>
);

const VerificationCell: React.FC<{
  item: HostApplication;
  systemId: number;
  mappingId: string;
  onChanged: () => void;
}> = ({ item, systemId, mappingId, onChanged }) => {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const verification: ApplicationVerification | null | undefined = item.verification;
  if (!verification) return <span className="text-content-subtle">Not available</span>;
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      await verifyApplication(systemId, mappingId);
      onChanged();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-1" data-testid="verification">
      <Badge variant={VERIFICATION_TONE[verification.state] ?? 'neutral'}>
        {VERIFICATION_LABEL[verification.state] ?? verification.state}
      </Badge>
      {verification.reason && <div className="text-xs text-content-muted">{verification.reason}</div>}
      {verification.checked_at && (
        <div className="text-xs text-content-subtle">
          Checked <FormattedTimestamp value={verification.checked_at} />
          {verification.running_version ? `, running ${verification.running_version}` : ''}
        </div>
      )}
      {verification.checks
        ?.filter((c) => c.status !== 'pass')
        .map((c) => (
          <div key={c.id} className="text-xs text-content-muted">
            {c.detail}
          </div>
        ))}
      {item.can_verify ? (
        <Button size="sm" variant="secondary" disabled={busy} onClick={run}>
          Check running version and health
        </Button>
      ) : (
        <div className="text-xs text-content-subtle" data-testid="verify-not-permitted">
          Running a check needs an administrator or maintainer role.
        </div>
      )}
      {error && (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      )}
    </div>
  );
};

/**
 * Runs the host check an offered update needs before it can be planned. A check
 * that outlasts the request, or one found running when the page opens, is
 * followed to its recorded end; it is never asked for a second time.
 */
const HostCheckAction: React.FC<{
  item: HostApplication;
  systemId: number;
  mappingId: string;
  onChanged: () => void;
}> = ({ item, systemId, mappingId, onChanged }) => {
  const [busy, setBusy] = useState(false);
  const [following, setFollowing] = useState(false);
  const [finished, setFinished] = useState<HostCheckState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const active = useRef(false);
  const stop = useRef<AbortController | null>(null);
  const changed = useRef(onChanged);
  useEffect(() => {
    changed.current = onChanged;
  }, [onChanged]);
  const runningElsewhere = item.assessment?.host_check?.running_operation;

  const track = useCallback(
    async (work: (options: FollowOptions) => Promise<{ state: HostCheckState }>) => {
      if (active.current) return;
      active.current = true;
      const controller = new AbortController();
      stop.current = controller;
      setBusy(true);
      setError(null);
      setFinished(null);
      try {
        const result = await work({
          signal: controller.signal,
          onWaiting: () => setFollowing(true),
        });
        setFinished(result.state);
        changed.current();
      } catch (e) {
        if (isAbort(e)) return;
        setError(errorText(e));
        // The records may hold more than the answer that was lost.
        if (e instanceof OperationUnconfirmedError) changed.current();
      } finally {
        if (stop.current === controller) active.current = false;
        if (!controller.signal.aborted) {
          setBusy(false);
          setFollowing(false);
        }
      }
    },
    [],
  );

  useEffect(
    () => () => {
      stop.current?.abort();
      active.current = false;
    },
    [],
  );
  useEffect(() => {
    if (!runningElsewhere) return;
    track((options) => followHostCheck(systemId, mappingId, runningElsewhere, options));
  }, [runningElsewhere, systemId, mappingId, track]);

  if (!item.assessment?.host_check) return null;
  if (!item.can_verify) {
    return (
      <div className="mt-1 text-xs text-content-subtle" data-testid="host-check-not-permitted">
        Running the host check needs an administrator or maintainer role.
      </div>
    );
  }
  return (
    <div className="mt-1 space-y-1">
      <Button
        size="sm"
        variant="secondary"
        disabled={busy}
        onClick={() => {
          track((options) => checkApplicationHost(systemId, mappingId, options));
        }}
      >
        Check this host before planning
      </Button>
      {busy && (
        <p role="status" className="text-xs text-content-subtle" data-testid="host-check-running">
          {following
            ? 'The check is still running. Its result will appear here; there is no need to reload or start it again.'
            : 'Checking the host. The first check of a revision downloads the vendor package.'}
        </p>
      )}
      {finished && (
        <p role="status" className="text-xs text-content-muted" data-testid="host-check-finished">
          This check finished: {HOST_CHECK_LABEL[finished]}.
        </p>
      )}
      {error && (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      )}
    </div>
  );
};

const HostRow: React.FC<{
  systemId: number;
  hostname: string;
  item: HostApplication;
  mappingId: string;
  onChanged: () => void;
}> = ({ systemId, hostname, item, mappingId, onChanged }) => {
  const assessment = item.assessment;
  return (
    <tr className="border-t border-border align-top" data-testid="application-host">
      <td className="px-3 py-2 text-sm">
        <div className="font-medium text-content">{hostname}</div>
        <div className="text-xs text-content-subtle">
          {item.edition} ({item.package})
        </div>
      </td>
      <td className="px-3 py-2 text-sm" data-testid="host-versions">
        <div>
          <span className="text-content-subtle">Installed </span>
          {item.installed_version}
        </div>
        <div>
          <span className="text-content-subtle">Offered </span>
          {assessment?.versions.offered ?? 'None'}
        </div>
        <div>
          <span className="text-content-subtle">Fixed </span>
          {assessment?.versions.fixed ?? 'Not established'}
        </div>
      </td>
      <td className="px-3 py-2 text-sm">
        {assessment ? <AssessmentSummary assessment={assessment} /> : <span>Not assessed</span>}
        <HostCheckAction
          item={item}
          systemId={systemId}
          mappingId={mappingId}
          onChanged={onChanged}
        />
        {assessment && assessment.vendor.findings.length > 0 && (
          <ul className="mt-1 text-xs text-content-muted" data-testid="findings">
            {assessment.vendor.findings.map((f) => (
              <li key={f.cve_id}>
                {f.cve_id}: affects {f.affected_branch}
                {f.fixed_in ? `, fixed in ${f.fixed_in}` : ', no fix for this branch'}
                {f.fixed_branches.length > 0 &&
                  ` (fixed branches ${f.fixed_branches.map((b) => `${b.branch}: ${b.fixed}`).join(', ')})`}
              </li>
            ))}
          </ul>
        )}
      </td>
      <td className="px-3 py-2 text-sm">
        <VerificationCell
          item={item}
          systemId={systemId}
          mappingId={mappingId}
          onChanged={onChanged}
        />
      </td>
    </tr>
  );
};

const HOST_COLUMNS = [
  'Host',
  'Installed, offered and fixed',
  'Assessment',
  'Running version and health',
];

const ServerTable: React.FC<{
  report: ApplicationHostsReport;
  onChanged: () => void;
}> = ({ report, onChanged }) => (
  <div className="overflow-x-auto">
    <table className="w-full text-left">
      <TableColumns
        columns={HOST_COLUMNS}
        className="text-xs text-content-subtle"
        cellClassName="px-3 py-2 font-medium"
      />
      <tbody>
        {report.servers.flatMap((h) =>
          h.items.map((item) => (
            <HostRow
              key={`${h.system_id}:${item.package}`}
              systemId={h.system_id}
              hostname={h.hostname}
              item={item}
              mappingId={report.mapping_id}
              onChanged={onChanged}
            />
          )),
        )}
      </tbody>
    </table>
  </div>
);

export const ApplicationHostsTable: React.FC<{
  report: ApplicationHostsReport;
  onChanged: () => void;
}> = ({ report, onChanged }) => (
  <div className="space-y-3" data-testid={`application-${report.mapping_id}`}>
    {report.servers.length === 0 ? (
      <p className="text-sm text-content-muted">
        No {report.product} server package was found in the package inventory.
      </p>
    ) : (
      <ServerTable report={report} onChanged={onChanged} />
    )}
    {report.release_notices && (
      <ReleaseNoticePanel
        status={report.release_notices}
        canRefresh={report.servers.some((h) => h.items.some((i) => i.can_verify))}
        onChanged={onChanged}
      />
    )}
    {report.excluded_hosts.length > 0 && (
      <div data-testid="excluded-hosts">
        <div className="text-sm font-medium text-content">Excluded from server findings</div>
        <ul className="mt-1 space-y-1">
          {report.excluded_hosts.map((h) => (
            <li key={h.system_id} className="text-xs text-content-muted">
              {h.hostname}: {h.items.map((i) => `${i.package} (${i.component_role})`).join(', ')}.{' '}
              {h.items[0]?.excluded_reason}
            </li>
          ))}
        </ul>
      </div>
    )}
    {report.coverage && report.coverage.unknown.length > 0 && (
      <div data-testid="coverage">
        <div className="text-sm font-medium text-content">Coverage not observed</div>
        <ul className="mt-1 space-y-1">
          {report.coverage.unknown.map((u) => (
            <li key={u.type} className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="neutral">Unknown</Badge>
              <span className="text-content-muted">{u.reason}</span>
            </li>
          ))}
        </ul>
      </div>
    )}
  </div>
);

/** One card listing every assessed application across the caller's fleet scope. */
export const ApplicationInstallations: React.FC<{ mappings: ApplicationMapping[] }> = ({
  mappings,
}) => {
  const assessed = mappings.filter((m) => m.assessed);
  const [reports, setReports] = useState<ApplicationHostsReport[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const ids = assessed.map((m) => m.id).join(',');

  const load = useCallback(async () => {
    setError(null);
    try {
      setReports(
        await Promise.all(ids.split(',').filter(Boolean).map((id) => listApplicationHosts(id))),
      );
    } catch (e) {
      setError(errorText(e));
    }
  }, [ids]);

  useEffect(() => {
    load();
  }, [load]);

  if (assessed.length === 0) return null;
  return (
    <Card>
      <CardHeader>Application installations</CardHeader>
      <CardBody>
        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}
        {reports?.map((r) => <ApplicationHostsTable key={r.mapping_id} report={r} onChanged={load} />)}
      </CardBody>
    </Card>
  );
};
