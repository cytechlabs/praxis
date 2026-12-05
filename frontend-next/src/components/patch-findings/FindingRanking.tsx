/** Why a finding is ranked where it is: the summary and every scored input. */
import React from 'react';
import { Badge } from '@/components/ui';
import { type Finding } from '@/services/patchFindingService';

type Priority = NonNullable<Finding['priority']>;

const ScoreRow: React.FC<{ component: Priority['components'][number] }> = ({ component }) => (
  <tr data-testid={`score-${component.key}`}>
    <td className="w-40 py-1 text-content">{component.label}</td>
    <td className="w-20 py-1 font-mono text-content">
      {component.points}/{component.max_points}
    </td>
    <td className="py-1 text-content-subtle">
      {component.status === 'missing' && (
        <Badge variant="warning" className="mr-2">
          Missing
        </Badge>
      )}
      {component.detail}
    </td>
  </tr>
);

const ScoreTable: React.FC<{ components: Priority['components'] }> = ({ components }) => (
  <table className="w-full max-w-3xl text-left">
    <tbody className="divide-y divide-border">
      {components.map((c) => (
        <ScoreRow key={c.key} component={c} />
      ))}
    </tbody>
  </table>
);

const ConfidenceReasons: React.FC<{ reasons: string[] }> = ({ reasons }) => (
  <ul
    className="mb-1 list-disc pl-5 text-content-muted"
    data-testid="confidence-reasons"
  >
    {reasons.map((r) => (
      <li key={r}>{r}</li>
    ))}
  </ul>
);

const FindingRanking: React.FC<{ finding: Finding }> = ({ finding }) => {
  const { priority } = finding;
  return (
    <section aria-label="Why it is ranked here">
      <h4 className="mb-1 font-medium text-content">Why it is ranked here</h4>
      {priority ? (
        <>
          <p className="mb-1 text-content-muted">
            {priority.summary} Confidence: {priority.confidence}.
          </p>
          {priority.confidence_reasons.length > 0 && (
            <ConfidenceReasons reasons={priority.confidence_reasons} />
          )}
          <ScoreTable components={priority.components} />
        </>
      ) : (
        <p className="text-content-muted">
          Closed findings are not ranked. This one is {finding.verdict.replace('_', ' ')}.
        </p>
      )}
    </section>
  );
};

export default FindingRanking;
