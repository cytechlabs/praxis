/** What keeps a finding uncertain: a potential match's basis and missing evidence. */
import React from 'react';
import { type PotentialBasis } from '@/services/patchFindingService';
import { BulletList, Row } from './FindingDetailRows';

export const FindingPotential: React.FC<{ potential: PotentialBasis }> = ({ potential }) => (
  <section aria-label="Why this is only potential">
    <h4 className="mb-1 font-medium text-content">Why this is only potential</h4>
    <dl>
      <Row label="Matched product or alias">
        {potential.matched_value ?? potential.product ?? 'unknown'}
        {potential.identity_level ? ` (${potential.identity_level})` : ''}
      </Row>
      <Row label="Reported affected range">
        {potential.affected_ranges.length
          ? potential.affected_ranges
              .map((r) => JSON.stringify(r))
              .join('; ')
          : 'no range reported'}
      </Row>
    </dl>
    <p className="mt-1 text-content-subtle">Remaining uncertainty:</p>
    <BulletList items={potential.uncertainty} />
  </section>
);

export const FindingMissingEvidence: React.FC<{ items: string[] }> = ({ items }) => (
  <section aria-label="Missing evidence">
    <h4 className="mb-1 font-medium text-content">Missing or stale evidence</h4>
    <BulletList items={items} />
  </section>
);
