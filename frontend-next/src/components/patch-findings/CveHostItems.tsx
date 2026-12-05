/** The hosts of a CVE drill-down that lists hosts instead of findings. */
import React from 'react';
import Link from 'next/link';
import { type CveLookupHost } from '@/services/patchFindingService';

const HostItemRow: React.FC<{ host: CveLookupHost }> = ({ host }) => (
  <tr>
    <td className="py-1">
      <Link
        className="text-link hover:text-link-hover"
        href={`/systems/${host.system_id}`}
      >
        {host.hostname}
      </Link>
    </td>
    <td>{host.environment ?? 'unknown'}</td>
    <td>{`${host.distro_id ?? 'unknown'} ${host.release ?? ''}`.trim()}</td>
    <td>{host.inventory_state}</td>
    <td className="text-content-muted">{host.note}</td>
  </tr>
);

const CveHostItems: React.FC<{ hosts: CveLookupHost[] }> = ({ hosts }) =>
  hosts.length === 0 ? (
    <p className="text-sm text-content-muted">No hosts in this group.</p>
  ) : (
    <table className="w-full text-left text-sm" data-testid="cve-host-items">
      <thead className="text-xs text-content-subtle">
        <tr>
          <th className="py-1">Host</th>
          <th>Environment</th>
          <th>Distribution</th>
          <th>Inventory</th>
          <th>Assessment</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-border">
        {hosts.map((h) => (
          <HostItemRow key={h.system_id} host={h} />
        ))}
      </tbody>
    </table>
  );

export default CveHostItems;
