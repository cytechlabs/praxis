/** Where the CVE stands for the viewer's hosts, stated before any counts. */
import React from 'react';
import { Badge } from '@/components/ui';
import { CVE_LOOKUP_STATUS_LABELS, type CveLookup } from '@/services/patchFindingService';

const STATUS_EXPLANATIONS: Record<CveLookup['status'], string> = {
  not_in_catalog:
    'No advisory, CVE record or exploitation catalog entry Praxis holds names this CVE. That is different from a CVE that was assessed and affects nothing here.',
  assessed_no_affected_hosts:
    'Praxis holds evidence for this CVE, every host in your scope has a current assessment, and none is affected or potentially vulnerable.',
  incomplete_assessment:
    'No host is known to be affected, but some hosts are not assessed, are waiting for a recompute, have stale evidence or have findings the evidence cannot decide. They are unknown, not clear.',
  no_hosts_in_scope:
    'There are no hosts in your scope to assess for this CVE.',
  affected_hosts:
    'At least one host in your scope is confirmed or potentially affected.',
};

const CveStatusSection: React.FC<{ data: CveLookup }> = ({ data }) => (
  <section aria-label="Result" data-testid="cve-status" className="space-y-1">
    <Badge variant={data.status === 'affected_hosts' ? 'danger' : 'neutral'}>
      {CVE_LOOKUP_STATUS_LABELS[data.status]}
    </Badge>
    <p className="text-sm text-content-muted">{STATUS_EXPLANATIONS[data.status]}</p>
    <p className="text-sm text-content-muted">
      Known exploitation: {data.known_exploited.status.replace('_', ' ')}.{' '}
      <a
        className="text-link hover:text-link-hover"
        href={data.links.cve}
        target="_blank"
        rel="noreferrer"
      >
        CVE record
      </a>
    </p>
  </section>
);

export default CveStatusSection;
