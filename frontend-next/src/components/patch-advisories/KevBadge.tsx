/**
 * CISA KEV standing of an advisory or finding.
 *
 * Shows a badge only when the standing carries a signal an operator acts on
 * (listed, or delisted). `detailed` also shows "Not on KEV" and "KEV unknown"
 * so a detail view never leaves exploitation status unstated. A listing informs
 * priority only; it never changes what a host's vendor evidence says.
 */
import React from 'react';
import { Badge } from '@/components/ui';
import { describeKev, type Prioritization } from '@/services/patchAdvisoryService';

interface Props {
  prioritization: Prioritization | null | undefined;
  detailed?: boolean;
  className?: string;
}

const KevBadge: React.FC<Props> = ({ prioritization, detailed = false, className }) => {
  const view = describeKev(prioritization);
  if (!view) return null;
  const status = prioritization?.kev.status;
  if (!detailed && status !== 'listed' && status !== 'removed') return null;
  return (
    <span title={view.detail} data-testid="kev-badge" className={className}>
      <Badge variant={view.tone}>{view.label}</Badge>
    </span>
  );
};

export default KevBadge;
