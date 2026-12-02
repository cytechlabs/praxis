/**
 * Everything Praxis holds about one finding: the ranking and why, the evidence
 * and its freshness, what is missing, the two Praxis-observed timestamps,
 * remediation progress (kept apart from the verdict) and, for a potential match,
 * the reasoned review. A review annotates; it never changes the verdict.
 */
import React, { useState } from 'react';
import { toast } from 'sonner';
import WhyWaiting from '@/components/patch-remediation/WhyWaiting';
import { Badge, Button, nativeSelectClass } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import {
  BAND_LABELS,
  BAND_TONE,
  type Finding,
  formatElapsed,
  PatchFindingApiError,
  REMEDIATION_LABELS,
  REMEDIATION_TONE,
  REVIEW_DECISION_LABELS,
  REVIEW_DECISION_VALUES,
  type ReviewDecision,
  reviewPotentialMatch,
  VERDICT_LABELS,
} from '@/services/patchFindingService';

interface Props {
  finding: Finding;
  /** Admins and maintainers may review; the backend enforces it too. */
  canReview: boolean;
  onReviewed?: () => void;
}

const Row: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <div className="flex gap-3 py-0.5">
    <dt className="w-44 shrink-0 text-content-subtle">{label}</dt>
    <dd className="min-w-0 break-words text-content">{children}</dd>
  </div>
);

const Moment: React.FC<{ moment: Finding['timeline']['first_detected'] }> = ({ moment }) =>
  moment.at ? (
    <>
      <FormattedTimestamp value={moment.at} /> ({formatElapsed(moment.elapsed_seconds)} ago)
    </>
  ) : (
    <span className="text-content-muted">Not observed: {moment.missing}</span>
  );

const FindingDetail: React.FC<Props> = ({ finding, canReview, onReviewed }) => {
  const { priority, package: pkg, timeline, remediation, activation, review } = finding;
  const [decision, setDecision] = useState<ReviewDecision>('needs_investigation');
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    setSaving(true);
    setError(null);
    try {
      await reviewPotentialMatch(finding.system_id, {
        finding_key: finding.finding_key,
        package_name: pkg.name,
        package_arch: pkg.arch ?? '',
        decision,
        reason: reason.trim(),
        evidence_basis: finding.review_basis,
        previous_event_id: review.event_id ?? null,
      });
      toast.success('Review recorded. The finding keeps its verdict and ranking.');
      setReason('');
      onReviewed?.();
    } catch (e) {
      setError(e instanceof PatchFindingApiError ? e.message : String(e));
      // A stale request means the evidence or the review moved on: load what
      // the operator should be looking at now.
      if (e instanceof PatchFindingApiError && e.status === 409) onReviewed?.();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4 py-2 text-xs" data-testid={`finding-detail-${finding.id}`}>
      <section aria-label="Why it is ranked here">
        <h4 className="mb-1 font-medium text-content">Why it is ranked here</h4>
        {priority ? (
          <>
            <p className="mb-1 text-content-muted">
              {priority.summary} Confidence: {priority.confidence}.
            </p>
            {priority.confidence_reasons.length > 0 && (
              <ul
                className="mb-1 list-disc pl-5 text-content-muted"
                data-testid="confidence-reasons"
              >
                {priority.confidence_reasons.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            )}
            <table className="w-full max-w-3xl text-left">
              <tbody className="divide-y divide-border">
                {priority.components.map((c) => (
                  <tr key={c.key} data-testid={`score-${c.key}`}>
                    <td className="w-40 py-1 text-content">{c.label}</td>
                    <td className="w-20 py-1 font-mono text-content">
                      {c.points}/{c.max_points}
                    </td>
                    <td className="py-1 text-content-subtle">
                      {c.status === 'missing' && (
                        <Badge variant="warning" className="mr-2">
                          Missing
                        </Badge>
                      )}
                      {c.detail}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        ) : (
          <p className="text-content-muted">
            Closed findings are not ranked. This one is {finding.verdict.replace('_', ' ')}.
          </p>
        )}
      </section>

      {!finding.evaluation.current && (
        <section aria-label="Evaluation is not current" data-testid="evaluation-stale">
          <h4 className="mb-1 font-medium text-content">
            <Badge variant="warning" className="mr-2">
              Not current
            </Badge>
            The stored evaluation no longer matches current evidence
          </h4>
          <p className="mb-1 text-content-muted">
            Last evaluated as {VERDICT_LABELS[finding.evaluated_verdict].toLowerCase()}
            {finding.evaluation.evaluated.evaluated_at ? (
              <>
                {' '}
                at <FormattedTimestamp value={finding.evaluation.evaluated.evaluated_at} />
              </>
            ) : null}
            . It is shown for history and is not asserted until the host is reassessed.
          </p>
          <ul className="list-disc pl-5 text-content-muted">
            {finding.evaluation.reasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
          <dl className="mt-1">
            <Row label="Evaluated installed version">
              {finding.evaluation.evaluated.installed_version ?? 'unknown'}
            </Row>
            <Row label="Current installed version">
              {finding.evaluation.current_evidence.installed_version ?? 'unknown'}
            </Row>
            <Row label="Evaluated fixed version">
              {finding.evaluation.evaluated.fixed_version ?? 'none'}
            </Row>
            <Row label="Current fixed version">
              {finding.evaluation.current_evidence.fixed_version ?? 'none'}
            </Row>
          </dl>
        </section>
      )}

      <section aria-label="Evidence">
        <h4 className="mb-1 font-medium text-content">Evidence</h4>
        <dl>
          <Row label="Package">
            {pkg.name}
            {pkg.arch ? ` (${pkg.arch})` : ''}
          </Row>
          <Row label="Installed">{pkg.installed_version ?? 'unknown'}</Row>
          <Row label="Candidate in repositories">
            {pkg.candidate_version ?? 'none offered by a fresh listing'}
          </Row>
          <Row label="Fixed version">{pkg.fixed_version ?? 'no vendor fix published'}</Row>
          <Row label="Installed inventory">
            {finding.evidence.installed.state}
            {finding.evidence.installed.observed_at && (
              <>
                {' '}
                (<FormattedTimestamp value={finding.evidence.installed.observed_at} />)
              </>
            )}
          </Row>
          <Row label="Repository listing">
            <span data-testid="repository-evidence">
              {finding.evidence.repository.state ?? 'unknown'}
              {finding.evidence.repository.reason
                ? `: ${finding.evidence.repository.reason}`
                : ''}
              {finding.evidence.repository.observed_at && (
                <>
                  {' '}
                  observed <FormattedTimestamp value={finding.evidence.repository.observed_at} />
                </>
              )}
              {finding.evidence.repository.source
                ? ` from ${finding.evidence.repository.source}`
                : ''}
            </span>
          </Row>
          {finding.vendor && (
            <Row label="Vendor advisory">
              {finding.vendor.source_advisory_id} ({finding.vendor.severity}), vendor state{' '}
              {finding.vendor.state}
              {finding.backport_released && (
                <Badge variant="success" className="ml-2">
                  Backport released
                </Badge>
              )}
              {finding.vendor.superseded && (
                <Badge variant="warning" className="ml-2">
                  Pending reassessment
                </Badge>
              )}
            </Row>
          )}
          {finding.exploitation && (
            <Row label="Known exploitation">
              {finding.exploitation.status.replace('_', ' ')}
              {finding.exploitation.catalog_freshness
                ? ` (catalog ${finding.exploitation.catalog_freshness})`
                : ''}
            </Row>
          )}
          <Row label="Next action">
            {finding.next_action.label}. {finding.next_action.why}
          </Row>
          <Row label="Last changed">
            {finding.last_change_at ? <FormattedTimestamp value={finding.last_change_at} /> : 'unknown'}
          </Row>
        </dl>
        <ul className="mt-1 flex flex-wrap gap-3">
          {finding.links.cve && (
            <li>
              <a
                className="text-link hover:text-link-hover"
                href={finding.links.cve}
                target="_blank"
                rel="noreferrer"
              >
                CVE record
              </a>
            </li>
          )}
          {finding.advisories.map((a) => (
            <li key={a.id}>
              <a className="text-link hover:text-link-hover" href={`/patch-advisories/${a.id}`}>
                {a.source_advisory_id}
              </a>
            </li>
          ))}
        </ul>
      </section>

      {finding.potential && (
        <section aria-label="Why this is only potential">
          <h4 className="mb-1 font-medium text-content">Why this is only potential</h4>
          <dl>
            <Row label="Matched product or alias">
              {finding.potential.matched_value ?? finding.potential.product ?? 'unknown'}
              {finding.potential.identity_level ? ` (${finding.potential.identity_level})` : ''}
            </Row>
            <Row label="Reported affected range">
              {finding.potential.affected_ranges.length
                ? finding.potential.affected_ranges
                    .map((r) => JSON.stringify(r))
                    .join('; ')
                : 'no range reported'}
            </Row>
          </dl>
          <p className="mt-1 text-content-subtle">Remaining uncertainty:</p>
          <ul className="list-disc pl-5 text-content-muted">
            {finding.potential.uncertainty.map((u) => (
              <li key={u}>{u}</li>
            ))}
          </ul>
        </section>
      )}

      {finding.missing_evidence.length > 0 && (
        <section aria-label="Missing evidence">
          <h4 className="mb-1 font-medium text-content">Missing or stale evidence</h4>
          <ul className="list-disc pl-5 text-content-muted">
            {finding.missing_evidence.map((m) => (
              <li key={m}>{m}</li>
            ))}
          </ul>
        </section>
      )}

      <section aria-label="Timeline">
        <h4 className="mb-1 font-medium text-content">Observed by Praxis</h4>
        <dl>
          <Row label="First detected on this host and CVE">
            <Moment moment={timeline.first_detected} />
          </Row>
          <Row label="This package and architecture first detected">
            <Moment moment={timeline.package.first_detected} />
          </Row>
          <Row label="Fix first observed available (host and CVE)">
            <Moment moment={timeline.fix_first_available} />
            {timeline.fix_first_available.version
              ? `: ${timeline.fix_first_available.version}`
              : ''}
            {timeline.fix_first_available.package
              ? ` (${timeline.fix_first_available.package})`
              : ''}
          </Row>
          <Row label="Fix first observed for this package">
            <Moment moment={timeline.package.fix_first_available} />
            {timeline.package.fix_first_available.version
              ? `: ${timeline.package.fix_first_available.version}`
              : ''}
          </Row>
          {timeline.episode !== null && timeline.episode > 1 && (
            <>
              <Row label={`Current episode (${timeline.episode}) began`}>
                <Moment moment={timeline.episode_detail.started} />
                {' '}(the finding was resolved and returned)
              </Row>
              <Row label="Fix first observed in this episode">
                <Moment moment={timeline.episode_detail.fix_first_available} />
              </Row>
            </>
          )}
        </dl>
        <p className="text-content-subtle">
          Both times are when Praxis observed them from this host&apos;s own inventory and
          configured repositories, not the vendor&apos;s publication date.
        </p>
      </section>

      <section aria-label="Remediation">
        <h4 className="mb-1 font-medium text-content">Remediation progress</h4>
        <Badge variant={REMEDIATION_TONE[remediation.status]}>
          {REMEDIATION_LABELS[remediation.status]}
        </Badge>
        {remediation.reason && <span className="ml-2 text-content-muted">{remediation.reason}</span>}
        <p className="mt-1 text-content-muted" data-testid="activation">
          {activation.installed === true
            ? 'Installed: yes, shown by the current inventory and evaluation. '
            : activation.installed === false
              ? 'Installed: no, the installed version is below the fixed version. '
              : 'Installed: not proven by current evidence. '}
          {activation.installed === true && (
            <>
              Active:{' '}
              {activation.active === null ? 'not reported' : activation.active ? 'yes' : 'no'}.{' '}
            </>
          )}
          {activation.note}
        </p>
        <p className="mt-1 text-content-subtle">
          Patch approval and execution policy decide what is applied. This view never
          authorizes remediation.
        </p>
        {finding.verdict === 'confirmed_affected' && (
          <WhyWaiting
            systemId={finding.system_id}
            findingKey={finding.finding_key}
            packageName={finding.package.name}
            arch={finding.package.arch ?? ''}
          />
        )}
      </section>

      {finding.verdict === 'potentially_vulnerable' && (
        <section aria-label="Review">
          <h4 className="mb-1 font-medium text-content">Review</h4>
          {review.status !== 'none' && (
            <p
              className="mb-2 text-content-muted"
              data-testid="review-status"
            >
              {review.status === 'reopened' ? (
                <Badge variant="warning" className="mr-2">
                  Reopened
                </Badge>
              ) : (
                <Badge variant="info" className="mr-2">
                  Reviewed
                </Badge>
              )}
              {review.decision ? REVIEW_DECISION_LABELS[review.decision] : ''} by{' '}
              {review.reviewed_by ?? 'unknown'}: {review.reason}
              {review.note ? ` ${review.note}` : ''}
              {review.reopened_because?.length
                ? ` Changed: ${review.reopened_because.join(', ')}.`
                : ''}
            </p>
          )}
          {review.history && review.history.length > 1 && (
            <details className="mb-2" data-testid="review-history">
              <summary className="cursor-pointer text-content-subtle">
                Review history ({review.history.length})
              </summary>
              <ul className="mt-1 space-y-1 text-content-muted">
                {review.history.map((h) => (
                  <li key={h.id}>
                    {REVIEW_DECISION_LABELS[h.decision]} by {h.reviewed_by ?? 'unknown'} on{' '}
                    <FormattedTimestamp value={h.reviewed_at} />: {h.reason}{' '}
                    <span className="text-content-subtle">
                      ({h.applies_now ? 'applies to current evidence' : 'earlier evidence'})
                    </span>
                  </li>
                ))}
              </ul>
            </details>
          )}
          {canReview ? (
            <div className="max-w-xl space-y-2">
              <label className="block">
                <span className="text-content-subtle">Assessment</span>
                <select
                  className={`mt-1 block w-full ${nativeSelectClass}`}
                  value={decision}
                  onChange={(e) => setDecision(e.target.value as ReviewDecision)}
                >
                  {REVIEW_DECISION_VALUES.map((d) => (
                    <option key={d} value={d}>
                      {REVIEW_DECISION_LABELS[d]}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block">
                <span className="text-content-subtle">Reason (10 to 1000 characters)</span>
                <textarea
                  className="mt-1 block w-full rounded border border-border bg-surface px-2 py-1 text-content"
                  rows={3}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                />
              </label>
              {error && (
                <p role="alert" className="text-danger">
                  {error}
                </p>
              )}
              <Button
                size="sm"
                onClick={submit}
                disabled={saving || reason.trim().length < 10}
              >
                Record review
              </Button>
              <p className="text-content-subtle">
                A review is scoped to the evidence above and reopens if the package, the CVE
                record, a vendor advisory or the host configuration changes. It cannot mark
                the package fixed or authorize remediation.
              </p>
            </div>
          ) : (
            <p className="text-content-subtle">
              Reviewing a potential match needs the maintainer or admin role.
            </p>
          )}
        </section>
      )}

      {priority && (
        <p className="text-content-subtle">
          <Badge variant={BAND_TONE[priority.band]}>{BAND_LABELS[priority.band]}</Badge>
        </p>
      )}
    </div>
  );
};

export default FindingDetail;
