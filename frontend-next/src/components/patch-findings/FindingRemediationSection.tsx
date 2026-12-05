/** Remediation progress and activation, reported apart from the verdict. */
import React from 'react';
import WhyWaiting from '@/components/patch-remediation/WhyWaiting';
import { Badge } from '@/components/ui';
import {
  type Finding,
  type FindingActivation,
  REMEDIATION_LABELS,
  REMEDIATION_TONE,
} from '@/services/patchFindingService';

function installedText(installed: boolean | null): string {
  if (installed === true) return 'Installed: yes, shown by the current inventory and evaluation. ';
  if (installed === false) return 'Installed: no, the installed version is below the fixed version. ';
  return 'Installed: not proven by current evidence. ';
}

function activeText(active: boolean | null): string {
  if (active === null) return 'not reported';
  return active ? 'yes' : 'no';
}

const Activation: React.FC<{ activation: FindingActivation }> = ({ activation }) => (
  <p className="mt-1 text-content-muted" data-testid="activation">
    {installedText(activation.installed)}
    {activation.installed === true && <>Active: {activeText(activation.active)}. </>}
    {activation.note}
  </p>
);

const FindingRemediationSection: React.FC<{ finding: Finding }> = ({ finding }) => {
  const { remediation } = finding;
  return (
    <section aria-label="Remediation">
      <h4 className="mb-1 font-medium text-content">Remediation progress</h4>
      <Badge variant={REMEDIATION_TONE[remediation.status]}>
        {REMEDIATION_LABELS[remediation.status]}
      </Badge>
      {remediation.reason && <span className="ml-2 text-content-muted">{remediation.reason}</span>}
      <Activation activation={finding.activation} />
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
  );
};

export default FindingRemediationSection;
