import React from 'react';
import { Badge, statusToBadgeVariant } from '@/components/ui';
import type {
  UpdatePackageRow,
  UpdatePolicyView,
  UpdateRebootBehavior,
  UpdateWindowView,
} from '@/services/packageService';
import { humanizeStatus } from '@/utils/humanize';

export const updateStatusBadge = (status: string) => (
  <Badge variant={statusToBadgeVariant(status)}>{humanizeStatus(status)}</Badge>
);

const REBOOT_POLICY_LABELS: Record<string, string> = {
  never: 'Never reboot',
  if_required: 'Reboot if the host requires it',
  always: 'Always reboot',
};

function windowText(
  window: UpdateWindowView | null,
  absent: string,
  formatTimestamp: (value: string) => string,
): string {
  if (!window) return absent;
  if (window.state === 'absent') return absent;
  const name = window.name || 'Configured window';
  if (window.state === 'open') return `${name} (open now)`;
  if (window.next_open_at) return `${name} (next opens ${formatTimestamp(window.next_open_at)})`;
  return window.message ? `${name}: ${window.message}` : name;
}

interface GovernanceFactsProps {
  policy: UpdatePolicyView | null;
  approvalRequired: boolean;
  maintenanceWindow: UpdateWindowView | null;
  rebootWindow: UpdateWindowView | null;
  reboot: UpdateRebootBehavior | null;
  formatTimestamp: (value: string) => string;
}

/** The policy, approval, windows and reboot handling that govern one host. */
export const GovernanceFacts: React.FC<GovernanceFactsProps> = ({
  policy,
  approvalRequired,
  maintenanceWindow,
  rebootWindow,
  reboot,
  formatTimestamp,
}) => {
  if (!policy) return null;
  return (
    <div className="space-y-2 text-sm">
      <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1">
        <dt className="text-content-subtle">Patch policy</dt>
        <dd className="text-content">{policy.name}</dd>
        <dt className="text-content-subtle">Approval</dt>
        <dd className="text-content">
          {approvalRequired ? `Required (${policy.required_approvals})` : 'Not required'}
        </dd>
        <dt className="text-content-subtle">Maintenance window</dt>
        <dd className="text-content">
          {windowText(maintenanceWindow, 'None, not restricted', formatTimestamp)}
        </dd>
        <dt className="text-content-subtle">Reboot policy</dt>
        <dd className="text-content">
          {REBOOT_POLICY_LABELS[policy.reboot_policy] ?? policy.reboot_policy}
        </dd>
        <dt className="text-content-subtle">Reboot window</dt>
        <dd className="text-content">{windowText(rebootWindow, 'None', formatTimestamp)}</dd>
        <dt className="text-content-subtle">After a failed host</dt>
        <dd className="text-content">
          {policy.failure_policy === 'pause_fleet'
            ? 'The remaining hosts of the plan are paused'
            : 'The remaining hosts continue'}
        </dd>
      </dl>
      {reboot && (
        <div>
          <div className="text-content-subtle">After the update, if the reboot evidence is:</div>
          <ul className="list-disc pl-5 text-content-muted">
            <li>
              <span className="text-content">Positive:</span> {reboot.positive}
            </li>
            <li>
              <span className="text-content">Negative:</span> {reboot.negative}
            </li>
            <li>
              <span className="text-content">Unknown:</span> {reboot.unknown}
            </li>
          </ul>
          {reboot.note && <p className="text-content-muted mt-1">{reboot.note}</p>}
        </div>
      )}
    </div>
  );
};

/** The packages a request concerns on one host, with outcomes once it has run. */
export const UpdatePackageList: React.FC<{ packages: UpdatePackageRow[] }> = ({ packages }) => {
  if (packages.length === 0) return null;
  return (
    <ul className="text-xs font-mono divide-y divide-border border border-border rounded">
      {packages.map((pkg) => (
        <li key={pkg.name} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-2 py-1">
          <span className="text-content">{pkg.name}</span>
          <span className="text-content-muted break-all">
            {pkg.installed_version ?? 'unknown'}
            {pkg.target_version ? ` -> ${pkg.target_version}` : ''}
          </span>
          {pkg.state !== 'selected' && updateStatusBadge(pkg.state)}
          {pkg.outcome && updateStatusBadge(pkg.outcome)}
          {pkg.installed_after && (
            <span className="text-content-muted break-all">now {pkg.installed_after}</span>
          )}
          {pkg.message && <span className="font-sans text-content-subtle">{pkg.message}</span>}
        </li>
      ))}
    </ul>
  );
};
