/** Everything shown once a lookup has answered. */
import React from 'react';
import RemediationPanel from '@/components/patch-remediation/RemediationPanel';
import { type CveLookup, type CveLookupHost, type Finding } from '@/services/patchFindingService';
import CveCountsSection from './CveCountsSection';
import { CveCoverageSection, CveDistributionSection } from './CveCoverageSections';
import CveHostItems from './CveHostItems';
import CveStatusSection from './CveStatusSection';
import CveViewControls from './CveViewControls';
import FindingsTable from './FindingsTable';
import { ALL, encodeView, type LookupView } from './cveLookupView';

interface Props {
  data: CveLookup;
  view: LookupView;
  pageSize: number;
  canWrite: boolean;
  onChoose: (view: LookupView) => void;
  onOffset: (offset: number) => void;
  onReviewed: () => void;
}

const CveItems: React.FC<Pick<Props, 'data' | 'canWrite' | 'onReviewed'>> = ({
  data,
  canWrite,
  onReviewed,
}) =>
  data.item_kind === 'host' ? (
    <CveHostItems hosts={data.items as CveLookupHost[]} />
  ) : (
    <FindingsTable
      findings={data.items as Finding[]}
      firstRank={data.offset + 1}
      canReview={canWrite}
      onReviewed={onReviewed}
    />
  );

const CveResult: React.FC<Props> = ({
  data,
  view,
  pageSize,
  canWrite,
  onChoose,
  onOffset,
  onReviewed,
}) => (
  <>
    <CveStatusSection data={data} />
    <CveCountsSection
      data={data}
      view={view}
      onToggle={(next) => onChoose(encodeView(view) === encodeView(next) ? ALL : next)}
    />
    <CveCoverageSection coverage={data.coverage} />
    <CveDistributionSection distributions={data.by_distribution} />
    <CveViewControls
      data={data}
      view={view}
      pageSize={pageSize}
      onChoose={onChoose}
      onOffset={onOffset}
    />
    {data.status !== 'not_in_catalog' && (
      <div className="mb-4">
        <h2 className="mb-2 text-base font-medium text-content">Remediation</h2>
        <RemediationPanel cveId={data.cve_id} canStage={canWrite} />
      </div>
    )}
    <CveItems data={data} canWrite={canWrite} onReviewed={onReviewed} />
  </>
);

export default CveResult;
