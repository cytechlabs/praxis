/**
 * Upstream CVE record evidence for one host.
 *
 * Each row says what a published CVE record states about an installed package:
 * inside or outside its affected ranges, unknown, or superseded by a
 * distribution verdict for the exact installed build. This is evidence, not a
 * vendor verdict, and the identity, range comparison and missing evidence are
 * shown with it so an operator can see why Praxis reached it.
 */
import { Fragment, useEffect, useState } from 'react';
import { Badge } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import KevBadge from '@/components/patch-advisories/KevBadge';
import {
  CVE_MATCH_STATE_LABELS,
  CVE_MATCH_STATE_TONE,
  type HostCveMatch,
  listHostCveMatches,
  SOURCE_KIND_LABELS,
} from '@/services/patchAdvisoryService';

interface Props {
  systemId: number;
}

const IDENTITY_LABELS: Record<string, string> = {
  package_name: 'Package name in the record',
  cpe_product: 'CPE product in the record',
  product: 'Product name only',
};

const HostCveMatches = ({ systemId }: Props) => {
  const [rows, setRows] = useState<HostCveMatch[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    listHostCveMatches(systemId)
      .then((data) => {
        if (!cancelled) {
          setRows(data);
          setError(null);
        }
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [systemId]);

  return (
    <section className="mt-6" data-testid="host-cve-matches">
      <h3 className="text-sm font-medium text-content">
        Upstream CVE record matches
      </h3>
      <p className="mb-2 text-xs text-content-subtle">
        What published CVE records say about installed packages. This is
        evidence, not a vendor verdict: a distribution verdict for the exact
        installed build takes precedence, and anything that cannot be compared
        credibly stays unknown.
      </p>
      {error && (
        <p role="alert" className="text-xs text-danger">
          Could not load CVE record matches: {error}
        </p>
      )}
      {!error && rows === null && (
        <p className="text-xs text-content-muted">Loading</p>
      )}
      {rows !== null && rows.length === 0 && (
        <p className="text-sm text-content-muted">
          No installed package matches a stored CVE record.
        </p>
      )}
      {rows !== null && rows.length > 0 && (
        <div className="overflow-x-auto rounded border border-border">
          <table className="w-full text-sm">
            <thead className="border-b border-border text-left text-content-muted">
              <tr>
                <th className="px-3 py-2">CVE</th>
                <th className="px-3 py-2">Package</th>
                <th className="px-3 py-2">Installed</th>
                <th className="px-3 py-2">Evidence</th>
                <th className="px-3 py-2">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rows.map((m) => (
                <Fragment key={m.id}>
                  <tr data-testid={`cve-match-${m.cve_id}-${m.package_name}`}>
                    <td className="px-3 py-1.5 font-mono text-content">
                      {m.cve_id}
                      <KevBadge prioritization={m.prioritization} className="ml-2" />
                    </td>
                    <td className="px-3 py-1.5 font-mono text-content">
                      {m.package_name}
                      {m.package_arch ? (
                        <span className="ml-1 text-xs text-content-subtle">
                          {m.package_arch}
                        </span>
                      ) : null}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-content">
                      {m.installed_version ?? '-'}
                    </td>
                    <td className="px-3 py-1.5">
                      <Badge variant={CVE_MATCH_STATE_TONE[m.state]}>
                        {CVE_MATCH_STATE_LABELS[m.state]}
                      </Badge>
                      {m.pending_reassessment && (
                        <div className="mt-1">
                          <Badge variant="warning">Pending reassessment</Badge>
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-1.5 text-xs text-content-subtle">
                      {m.pending_reassessment ?? m.reason ?? ''}
                    </td>
                  </tr>
                  <tr>
                    <td colSpan={5} className="px-3 pb-2 pt-0">
                      <details>
                        <summary className="cursor-pointer text-xs text-content-muted hover:text-content">
                          Evidence for {m.cve_id} / {m.package_name}
                        </summary>
                        <MatchEvidence match={m} />
                      </details>
                    </td>
                  </tr>
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};

const MatchEvidence = ({ match }: { match: HostCveMatch }) => {
  const evidence = match.evidence;
  if (!evidence) {
    return (
      <p className="mt-2 text-xs text-content-subtle">No evidence was recorded.</p>
    );
  }
  return (
    <dl className="mt-2 space-y-2 text-xs text-content">
      <div>
        <dt className="text-content-subtle">Record</dt>
        <dd>
          {evidence.record.cve_id}, revision{' '}
          <span className="font-mono">{evidence.record.revision ?? 'not stated'}</span>
          {evidence.record.observed_at && (
            <>
              , read <FormattedTimestamp value={evidence.record.observed_at} />
            </>
          )}
          {evidence.record.origin === 'import' ? ' (imported)' : ''}
        </dd>
      </div>
      {evidence.entries.map((entry, index) => (
        <div key={index}>
          <dt className="text-content-subtle">
            Statement {index + 1}: {CVE_MATCH_STATE_LABELS[entry.state]}
            {entry.overridden_by_os_statement ? ' (overridden by the distribution statement)' : ''}
          </dt>
          <dd>
            {IDENTITY_LABELS[entry.identity.level] ?? entry.identity.level}
            {entry.identity.matched_value
              ? ` "${entry.identity.matched_value}" matched the installed ${
                  entry.identity.matched_on === 'source_name' ? 'source package' : 'package'
                }`
              : ''}
            {entry.identity.credible ? '' : ' (not a credible identity)'}. {entry.reason}
          </dd>
        </div>
      ))}
      {evidence.distribution && (
        <div>
          <dt className="text-content-subtle">Distribution verdict</dt>
          <dd>
            {evidence.distribution.verdicts.map((v) => (
              <div key={v.source_advisory_id}>
                {SOURCE_KIND_LABELS[v.source_kind]} {v.source_advisory_id}: {v.state}
                {v.required_version ? `, fixed in ${v.required_version}` : ''}
              </div>
            ))}
            <div className="text-content-subtle">
              The upstream result ({CVE_MATCH_STATE_LABELS[evidence.distribution.upstream_state]})
              is kept for reference.
            </div>
          </dd>
        </div>
      )}
      {evidence.missing_evidence.length > 0 && (
        <div>
          <dt className="text-content-subtle">Missing evidence</dt>
          <dd>
            <ul className="list-disc pl-4">
              {evidence.missing_evidence.map((m) => (
                <li key={m}>{m}</li>
              ))}
            </ul>
          </dd>
        </div>
      )}
      {evidence.caveats.length > 0 && (
        <div>
          <dt className="text-content-subtle">Caveats</dt>
          <dd>
            <ul className="list-disc pl-4">
              {evidence.caveats.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
          </dd>
        </div>
      )}
    </dl>
  );
};

export default HostCveMatches;
