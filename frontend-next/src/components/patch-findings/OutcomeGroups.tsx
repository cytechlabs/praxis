/**
 * Findings grouped by next action with host counts, and the CVEs whose hosts do
 * not share one outcome. Each group and each mixed CVE drills into the list.
 */
import React from 'react';
import Link from 'next/link';
import { Badge } from '@/components/ui';
import {
  NEXT_ACTION_LABELS,
  NEXT_ACTION_TONE,
  type NextAction,
  type OutcomeGroups as Groups,
} from '@/services/patchFindingService';

interface Props {
  groups: Groups;
  active: NextAction | '';
  onSelect: (state: NextAction | '') => void;
}

const OutcomeGroups: React.FC<Props> = ({ groups, active, onSelect }) => (
  <section aria-label="Outcomes" data-testid="outcome-groups">
    <h2 className="mb-2 text-sm font-medium text-content">Outcomes by next action</h2>
    <div className="flex flex-wrap gap-2">
      {groups.groups
        .filter((g) => g.findings > 0 || g.state === active)
        .map((g) => (
          <button
            key={g.state}
            type="button"
            aria-pressed={active === g.state}
            onClick={() => onSelect(active === g.state ? '' : g.state)}
            className={`rounded border px-3 py-1.5 text-left text-xs ${
              active === g.state ? 'border-border-strong bg-surface-raised' : 'border-border'
            }`}
            data-testid={`outcome-${g.state}`}
          >
            <Badge variant={NEXT_ACTION_TONE[g.state]}>{g.label}</Badge>
            <div className="mt-1 text-content">
              {g.hosts} host{g.hosts === 1 ? '' : 's'}, {g.cves} CVE{g.cves === 1 ? '' : 's'}
            </div>
          </button>
        ))}
    </div>
    {groups.mixed_cves.length > 0 && (
      <div className="mt-3" data-testid="mixed-cves">
        <h3 className="mb-1 text-xs font-medium text-content-muted">
          Mixed outcomes across the fleet
        </h3>
        <ul className="space-y-1 text-xs">
          {groups.mixed_cves.slice(0, 10).map((m) => (
            <li key={m.cve_id}>
              <Link
                className="font-mono text-link hover:text-link-hover"
                href={`/patch-priorities/cve/${m.cve_id}`}
              >
                {m.cve_id}
              </Link>{' '}
              <span className="text-content-muted">
                {m.hosts} hosts:{' '}
                {Object.entries(m.outcomes)
                  .map(([s, n]) => `${n} ${NEXT_ACTION_LABELS[s as NextAction] ?? s}`)
                  .join(', ')}
              </span>
            </li>
          ))}
        </ul>
      </div>
    )}
  </section>
);

export default OutcomeGroups;
