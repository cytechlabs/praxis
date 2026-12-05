/** Host counts per verdict and per group; each one opens that drill-down. */
import React from 'react';
import { Badge } from '@/components/ui';
import {
  type CveLookup,
  FINDING_VERDICT_VALUES,
  VERDICT_LABELS,
  VERDICT_TONE,
} from '@/services/patchFindingService';
import { encodeView, type LookupView } from './cveLookupView';

const CountButton: React.FC<{
  testId: string;
  pressed: boolean;
  onClick: () => void;
  tone: React.ComponentProps<typeof Badge>['variant'];
  label: string;
  hosts: number;
}> = ({ testId, pressed, onClick, tone, label, hosts }) => (
  <button
    type="button"
    onClick={onClick}
    className="rounded border border-border px-3 py-2 text-left"
    aria-pressed={pressed}
    data-testid={testId}
  >
    <Badge variant={tone}>{label}</Badge>
    <div className="mt-1 text-lg font-semibold text-content">
      {hosts}
    </div>
    <div className="text-xs text-content-subtle">hosts</div>
  </button>
);

const CveCountsSection: React.FC<{
  data: CveLookup;
  view: LookupView;
  onToggle: (view: LookupView) => void;
}> = ({ data, view, onToggle }) => (
  <section aria-label="Counts" data-testid="cve-counts">
    <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
      {FINDING_VERDICT_VALUES.map((v) => (
        <CountButton
          key={v}
          testId={`cve-count-${v}`}
          pressed={encodeView(view) === `verdict:${v}`}
          onClick={() => onToggle({ kind: 'verdict', value: v })}
          tone={VERDICT_TONE[v]}
          label={VERDICT_LABELS[v]}
          hosts={data.counts.hosts[v]}
        />
      ))}
      <CountButton
        testId="cve-count-no-finding"
        pressed={encodeView(view) === 'group:assessed_no_finding'}
        onClick={() => onToggle({ kind: 'group', value: 'assessed_no_finding' })}
        tone="neutral"
        label="Assessed and current, no finding"
        hosts={data.counts.assessed_hosts_without_finding}
      />
      <CountButton
        testId="cve-count-not-current"
        pressed={encodeView(view) === 'group:not_current'}
        onClick={() => onToggle({ kind: 'group', value: 'not_current' })}
        tone="warning"
        label="Assessment not current"
        hosts={data.counts.not_current_hosts_without_finding}
      />
      <CountButton
        testId="cve-count-unassessed"
        pressed={encodeView(view) === 'group:unassessed'}
        onClick={() => onToggle({ kind: 'group', value: 'unassessed' })}
        tone="neutral"
        label="Unassessed"
        hosts={data.counts.unassessed_hosts}
      />
    </div>
    <p className="mt-2 text-xs text-content-subtle">
      A host counts once per verdict. Potential matches are never added to confirmed
      ones.
    </p>
  </section>
);

export default CveCountsSection;
