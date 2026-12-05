/** What changed since a finding was evaluated, when it is no longer current. */
import React from 'react';
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import { type Finding, VERDICT_LABELS } from '@/services/patchFindingService';
import { BulletList, Row } from './FindingDetailRows';

const EvaluationComparison: React.FC<{ evaluation: Finding['evaluation'] }> = ({ evaluation }) => (
  <dl className="mt-1">
    <Row label="Evaluated installed version">
      {evaluation.evaluated.installed_version ?? 'unknown'}
    </Row>
    <Row label="Current installed version">
      {evaluation.current_evidence.installed_version ?? 'unknown'}
    </Row>
    <Row label="Evaluated fixed version">
      {evaluation.evaluated.fixed_version ?? 'none'}
    </Row>
    <Row label="Current fixed version">
      {evaluation.current_evidence.fixed_version ?? 'none'}
    </Row>
  </dl>
);

const FindingStaleEvaluation: React.FC<{ finding: Finding }> = ({ finding }) => (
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
    <BulletList items={finding.evaluation.reasons} />
    <EvaluationComparison evaluation={finding.evaluation} />
  </section>
);

export default FindingStaleEvaluation;
