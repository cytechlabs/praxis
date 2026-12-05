/** The filters of the ranked findings list. */
import React from 'react';
import { nativeSelectClass } from '@/components/ui';
import {
  BAND_LABELS,
  BAND_VALUES,
  type FindingVerdict,
  type PriorityBand,
  VERDICT_LABELS,
} from '@/services/patchFindingService';

export type VerdictFilter = FindingVerdict | '';
const VERDICT_FILTERS: VerdictFilter[] = [
  '',
  'confirmed_affected',
  'potentially_vulnerable',
  'fixed',
  'not_applicable',
  'unknown',
];

const VerdictSelect: React.FC<{
  value: VerdictFilter;
  onChange: (value: VerdictFilter) => void;
}> = ({ value, onChange }) => (
  <label className="flex items-center gap-2">
    <span className="text-content-subtle">Verdict</span>
    <select
      className={nativeSelectClass}
      value={value}
      onChange={(e) => onChange(e.target.value as VerdictFilter)}
    >
      {VERDICT_FILTERS.map((v) => (
        <option key={v || 'open'} value={v}>
          {v ? VERDICT_LABELS[v] : 'Open findings'}
        </option>
      ))}
    </select>
  </label>
);

const PrioritySelect: React.FC<{
  value: PriorityBand | '';
  onChange: (value: PriorityBand | '') => void;
}> = ({ value, onChange }) => (
  <label className="flex items-center gap-2">
    <span className="text-content-subtle">Priority</span>
    <select
      className={nativeSelectClass}
      value={value}
      onChange={(e) => onChange(e.target.value as PriorityBand | '')}
    >
      <option value="">Any</option>
      {BAND_VALUES.map((b) => (
        <option key={b} value={b}>
          {BAND_LABELS[b]}
        </option>
      ))}
    </select>
  </label>
);

const KnownExploitedOnly: React.FC<{
  checked: boolean;
  onChange: (checked: boolean) => void;
}> = ({ checked, onChange }) => (
  <label className="flex items-center gap-2">
    <input
      type="checkbox"
      checked={checked}
      onChange={(e) => onChange(e.target.checked)}
    />
    Known exploited only
  </label>
);

interface Props {
  verdict: VerdictFilter;
  band: PriorityBand | '';
  kev: boolean;
  onVerdict: (value: VerdictFilter) => void;
  onBand: (value: PriorityBand | '') => void;
  onKev: (value: boolean) => void;
}

const PriorityFilters: React.FC<Props> = ({ verdict, band, kev, onVerdict, onBand, onKev }) => (
  <div className="flex flex-wrap items-center gap-3 text-sm">
    <VerdictSelect value={verdict} onChange={onVerdict} />
    <PrioritySelect value={band} onChange={onBand} />
    <KnownExploitedOnly checked={kev} onChange={onKev} />
    <button
      type="button"
      className="text-link hover:text-link-hover"
      onClick={() => onVerdict('potentially_vulnerable')}
    >
      Show potentially vulnerable
    </button>
  </div>
);

export default PriorityFilters;
