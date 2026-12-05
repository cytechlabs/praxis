/** Chooses what the drill-down shows and pages through it. */
import React from 'react';
import { Button, nativeSelectClass } from '@/components/ui';
import {
  type CveHostGroup,
  type CveLookup,
  FINDING_VERDICT_VALUES,
  NEXT_ACTION_LABELS,
  NEXT_ACTION_VALUES,
  REMEDIATION_LABELS,
  REMEDIATION_VALUES,
  VERDICT_LABELS,
} from '@/services/patchFindingService';
import {
  decodeView,
  encodeView,
  FIX_LABELS,
  type FixFilter,
  GROUP_LABELS,
  type LookupView,
} from './cveLookupView';

const OptionGroup: React.FC<{ label: string; options: Array<[string, string]> }> = ({
  label,
  options,
}) => (
  <optgroup label={label}>
    {options.map(([value, text]) => (
      <option key={value} value={value}>
        {text}
      </option>
    ))}
  </optgroup>
);

const ViewOptions: React.FC = () => (
  <>
    <option value="all">All findings</option>
    <OptionGroup
      label="Verdict"
      options={FINDING_VERDICT_VALUES.map((v) => [`verdict:${v}`, VERDICT_LABELS[v]])}
    />
    <OptionGroup
      label="Outcome"
      options={NEXT_ACTION_VALUES.map((a) => [`outcome:${a}`, NEXT_ACTION_LABELS[a]])}
    />
    <OptionGroup
      label="Remediation"
      options={REMEDIATION_VALUES.filter((r) => r !== 'none').map((r) => [
        `remediation:${r}`,
        REMEDIATION_LABELS[r],
      ])}
    />
    <OptionGroup
      label="Vendor fix"
      options={(Object.keys(FIX_LABELS) as FixFilter[]).map((f) => [`fix:${f}`, FIX_LABELS[f]])}
    />
    <OptionGroup
      label="Hosts"
      options={(Object.keys(GROUP_LABELS) as CveHostGroup[]).map((g) => [
        `group:${g}`,
        GROUP_LABELS[g],
      ])}
    />
  </>
);

const ViewSelect: React.FC<{ view: LookupView; onChoose: (view: LookupView) => void }> = ({
  view,
  onChoose,
}) => (
  <label className="flex items-center gap-2">
    <span className="text-content-subtle">Show</span>
    <select
      aria-label="Show"
      className={nativeSelectClass}
      value={encodeView(view)}
      onChange={(e) => onChoose(decodeView(e.target.value))}
    >
      <ViewOptions />
    </select>
  </label>
);

const ViewRange: React.FC<{ data: CveLookup }> = ({ data }) => {
  const from = data.total > 0 ? data.offset + 1 : 0;
  const to = data.offset + data.items.length;
  return (
    <span className="text-content-muted" data-testid="cve-range">
      {data.total === 0
        ? `0 ${data.item_kind === 'host' ? 'host(s)' : 'finding(s)'}`
        : `${from} to ${to} of ${data.total} ${data.item_kind === 'host' ? 'host(s)' : 'finding(s)'}`}
    </span>
  );
};

const ViewPager: React.FC<{
  data: CveLookup;
  pageSize: number;
  onOffset: (offset: number) => void;
}> = ({ data, pageSize, onOffset }) => (
  <>
    <Button
      size="sm"
      variant="secondary"
      disabled={data.offset <= 0}
      onClick={() => onOffset(Math.max(0, data.offset - pageSize))}
    >
      Previous page
    </Button>
    <Button
      size="sm"
      variant="secondary"
      disabled={data.offset + data.items.length >= data.total}
      onClick={() => onOffset(data.offset + pageSize)}
    >
      Next page
    </Button>
  </>
);

const CveViewControls: React.FC<{
  data: CveLookup;
  view: LookupView;
  pageSize: number;
  onChoose: (view: LookupView) => void;
  onOffset: (offset: number) => void;
}> = ({ data, view, pageSize, onChoose, onOffset }) => (
  <div className="flex flex-wrap items-center gap-3 text-sm">
    <ViewSelect view={view} onChoose={onChoose} />
    <ViewRange data={data} />
    <ViewPager data={data} pageSize={pageSize} onOffset={onOffset} />
  </div>
);

export default CveViewControls;
