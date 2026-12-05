/**
 * Everything Praxis holds about one finding: the ranking and why, the evidence
 * and its freshness, what is missing, the two Praxis-observed timestamps,
 * remediation progress (kept apart from the verdict) and, for a potential match,
 * the reasoned review. A review annotates; it never changes the verdict.
 */
import React from 'react';
import { Badge } from '@/components/ui';
import { BAND_LABELS, BAND_TONE, type Finding } from '@/services/patchFindingService';
import FindingEvidence from './FindingEvidence';
import FindingRanking from './FindingRanking';
import FindingRemediationSection from './FindingRemediationSection';
import FindingReviewSection, { useReviewDraft } from './FindingReviewSection';
import FindingStaleEvaluation from './FindingStaleEvaluation';
import FindingTimelineSection from './FindingTimelineSection';
import { FindingMissingEvidence, FindingPotential } from './FindingUncertainty';

interface Props {
  finding: Finding;
  /** Admins and maintainers may review; the backend enforces it too. */
  canReview: boolean;
  onReviewed?: () => void;
}

const FindingDetail: React.FC<Props> = ({ finding, canReview, onReviewed }) => {
  const { priority } = finding;
  const draft = useReviewDraft(finding, onReviewed);

  return (
    <div className="space-y-4 py-2 text-xs" data-testid={`finding-detail-${finding.id}`}>
      <FindingRanking finding={finding} />
      {!finding.evaluation.current && <FindingStaleEvaluation finding={finding} />}
      <FindingEvidence finding={finding} />
      {finding.potential && <FindingPotential potential={finding.potential} />}
      {finding.missing_evidence.length > 0 && (
        <FindingMissingEvidence items={finding.missing_evidence} />
      )}
      <FindingTimelineSection timeline={finding.timeline} />
      <FindingRemediationSection finding={finding} />
      {finding.verdict === 'potentially_vulnerable' && (
        <FindingReviewSection review={finding.review} canReview={canReview} draft={draft} />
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
