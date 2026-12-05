/** The drill-down a CVE lookup shows, and how it is named in a link. */
import {
  type CveHostGroup,
  FINDING_VERDICT_VALUES,
  type FindingVerdict,
  NEXT_ACTION_VALUES,
  type NextAction,
  REMEDIATION_VALUES,
  type RemediationStatus,
} from '@/services/patchFindingService';

/** What the drill-down shows: every finding, one verdict, one outcome, or a
 *  group of hosts. Encoded as `kind:value` for the select. */
export type LookupView =
  | { kind: 'all' }
  | { kind: 'verdict'; value: FindingVerdict }
  | { kind: 'outcome'; value: NextAction }
  | { kind: 'remediation'; value: RemediationStatus }
  | { kind: 'fix'; value: FixFilter }
  | { kind: 'group'; value: CveHostGroup };

/** Hosts for which the vendor names a fixed version. */
export type FixFilter = 'published';
export const FIX_LABELS: Record<FixFilter, string> = { published: 'Vendor fix published' };

export const GROUP_LABELS: Record<CveHostGroup, string> = {
  with_finding: 'Hosts with a finding',
  assessed_no_finding: 'Assessed hosts without a finding',
  not_current: 'Assessed hosts whose assessment is not current',
  unassessed: 'Hosts that are not assessed',
};

export function encodeView(view: LookupView): string {
  return view.kind === 'all' ? 'all' : `${view.kind}:${view.value}`;
}

export function decodeView(text: string): LookupView {
  const [kind, value] = text.split(':');
  if (kind === 'verdict') return { kind, value: value as FindingVerdict };
  if (kind === 'outcome') return { kind, value: value as NextAction };
  if (kind === 'remediation') return { kind, value: value as RemediationStatus };
  if (kind === 'fix') return { kind, value: value as FixFilter };
  if (kind === 'group') return { kind, value: value as CveHostGroup };
  return { kind: 'all' };
}

export const ALL: LookupView = { kind: 'all' };

/** The view named by a `?view=kind:value` link, or every finding when the link
 *  names nothing this page offers. */
export function viewFromQuery(text: string): LookupView {
  const view = decodeView(text);
  if (view.kind === 'verdict' && FINDING_VERDICT_VALUES.includes(view.value)) return view;
  if (view.kind === 'outcome' && NEXT_ACTION_VALUES.includes(view.value)) return view;
  if (view.kind === 'remediation' && REMEDIATION_VALUES.includes(view.value)) return view;
  if (view.kind === 'fix' && view.value in FIX_LABELS) return view;
  if (view.kind === 'group' && view.value in GROUP_LABELS) return view;
  return ALL;
}
