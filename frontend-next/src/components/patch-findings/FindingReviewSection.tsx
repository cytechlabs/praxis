/**
 * The reasoned review of a potential match. A review annotates; it never changes
 * the verdict. The draft is held by the caller so that it lives as long as the
 * finding detail does.
 */
import React, { useState } from 'react';
import { toast } from 'sonner';
import { Badge, Button, nativeSelectClass } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import {
  type Finding,
  type FindingReview,
  PatchFindingApiError,
  REVIEW_DECISION_LABELS,
  REVIEW_DECISION_VALUES,
  type ReviewDecision,
  type ReviewHistoryEntry,
  reviewPotentialMatch,
} from '@/services/patchFindingService';

export function useReviewDraft(finding: Finding, onReviewed?: () => void) {
  const { package: pkg, review } = finding;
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

  return { decision, setDecision, reason, setReason, saving, error, submit };
}

type ReviewDraft = ReturnType<typeof useReviewDraft>;

const ReviewBadge: React.FC<{ reopened: boolean }> = ({ reopened }) => (
  <Badge variant={reopened ? 'warning' : 'info'} className="mr-2">
    {reopened ? 'Reopened' : 'Reviewed'}
  </Badge>
);

const ReviewStatusNote: React.FC<{ review: FindingReview }> = ({ review }) => {
  if (review.status === 'none') return null;
  return (
    <p
      className="mb-2 text-content-muted"
      data-testid="review-status"
    >
      <ReviewBadge reopened={review.status === 'reopened'} />
      {review.decision ? REVIEW_DECISION_LABELS[review.decision] : ''} by{' '}
      {review.reviewed_by ?? 'unknown'}: {review.reason}
      {review.note ? ` ${review.note}` : ''}
      {review.reopened_because?.length
        ? ` Changed: ${review.reopened_because.join(', ')}.`
        : ''}
    </p>
  );
};

const ReviewHistoryItem: React.FC<{ entry: ReviewHistoryEntry }> = ({ entry }) => (
  <li>
    {REVIEW_DECISION_LABELS[entry.decision]} by {entry.reviewed_by ?? 'unknown'} on{' '}
    <FormattedTimestamp value={entry.reviewed_at} />: {entry.reason}{' '}
    <span className="text-content-subtle">
      ({entry.applies_now ? 'applies to current evidence' : 'earlier evidence'})
    </span>
  </li>
);

/** Listed only when there is more than the review already shown above. */
const ReviewHistory: React.FC<{ history: FindingReview['history'] }> = ({ history }) => {
  if (!history || history.length <= 1) return null;
  return (
    <details className="mb-2" data-testid="review-history">
      <summary className="cursor-pointer text-content-subtle">
        Review history ({history.length})
      </summary>
      <ul className="mt-1 space-y-1 text-content-muted">
        {history.map((h) => (
          <ReviewHistoryItem key={h.id} entry={h} />
        ))}
      </ul>
    </details>
  );
};

const AssessmentSelect: React.FC<{
  value: ReviewDecision;
  onChange: (value: ReviewDecision) => void;
}> = ({ value, onChange }) => (
  <label className="block">
    <span className="text-content-subtle">Assessment</span>
    <select
      className={`mt-1 block w-full ${nativeSelectClass}`}
      value={value}
      onChange={(e) => onChange(e.target.value as ReviewDecision)}
    >
      {REVIEW_DECISION_VALUES.map((d) => (
        <option key={d} value={d}>
          {REVIEW_DECISION_LABELS[d]}
        </option>
      ))}
    </select>
  </label>
);

const ReviewForm: React.FC<{ draft: ReviewDraft }> = ({ draft }) => {
  const { decision, setDecision, reason, setReason, saving, error, submit } = draft;
  return (
    <div className="max-w-xl space-y-2">
      <AssessmentSelect value={decision} onChange={setDecision} />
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
  );
};

const FindingReviewSection: React.FC<{
  review: FindingReview;
  canReview: boolean;
  draft: ReviewDraft;
}> = ({ review, canReview, draft }) => (
  <section aria-label="Review">
    <h4 className="mb-1 font-medium text-content">Review</h4>
    <ReviewStatusNote review={review} />
    <ReviewHistory history={review.history} />
    {canReview ? (
      <ReviewForm draft={draft} />
    ) : (
      <p className="text-content-subtle">
        Reviewing a potential match needs the maintainer or admin role.
      </p>
    )}
  </section>
);

export default FindingReviewSection;
