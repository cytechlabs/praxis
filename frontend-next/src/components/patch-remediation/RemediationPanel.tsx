/**
 * Package changes that would address one CVE on the hosts the viewer may see.
 *
 * Each row names the CVEs the change is expected to fix and the ones it leaves
 * open, or why nothing can be staged yet. Staging creates ordinary draft patch
 * plans; approval, windows and dispatch stay with the patch policy. Only host
 * and package identity is sent: the backend derives the version and the CVEs.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { toast } from 'sonner';
import { Badge, Button } from '@/components/ui';
import {
  createPlans,
  EXPECTED_LABELS,
  listProposals,
  PatchRemediationApiError,
  type Proposal,
  PROPOSAL_STATE_LABELS,
  PROPOSAL_STATE_TONE,
} from '@/services/patchRemediationService';

interface Props {
  cveId: string;
  /** Admins and maintainers may stage plans; the backend enforces it too. */
  canStage: boolean;
}

const keyOf = (p: Proposal) => `${p.system_id}|${p.package_name}`;

const RemediationPanel: React.FC<Props> = ({ cveId, canStage }) => {
  const [items, setItems] = useState<Proposal[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [staged, setStaged] = useState<Array<{ id: number; name: string }>>([]);
  const latest = useRef(0);

  const load = useCallback(async () => {
    const token = ++latest.current;
    try {
      const data = await listProposals({ cve_id: cveId });
      if (token !== latest.current) return;
      setItems(data.items);
      setPicked(new Set());
      setError(null);
    } catch (err) {
      if (token !== latest.current) return;
      setError(err instanceof Error ? err.message : 'Could not load remediation proposals');
    }
  }, [cveId]);

  useEffect(() => {
    void load();
  }, [load]);

  const toggle = (key: string) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const stage = async () => {
    if (!items) return;
    setBusy(true);
    try {
      const chosen = items.filter((p) => picked.has(keyOf(p)));
      const result = await createPlans({
        selections: chosen.map((p) => ({ system_id: p.system_id, package_name: p.package_name })),
      });
      setStaged(result.plans.map((p) => ({ id: p.id, name: p.name })));
      toast.success(`Staged ${result.plans.length} draft plan(s) for review`);
      await load();
    } catch (err) {
      const message =
        err instanceof PatchRemediationApiError || err instanceof Error
          ? err.message
          : 'Could not stage the plan';
      toast.error(message);
      await load();
    } finally {
      setBusy(false);
    }
  };

  if (error) {
    return (
      <p role="alert" className="text-sm text-danger-fg">
        {error}
      </p>
    );
  }
  if (items === null) return <p className="text-sm text-content-muted">Loading remediation...</p>;
  if (items.length === 0) {
    return (
      <p className="text-sm text-content-muted" data-testid="remediation-empty">
        No package change in your fleet scope addresses {cveId}.
      </p>
    );
  }

  return (
    <section aria-label="Remediation proposals" className="space-y-3 text-sm">
      <p className="text-content-muted">
        Staging creates draft update plans. Approval, maintenance windows and dispatch follow the
        patch policy of each host; nothing is started from this page.
      </p>
      <ul className="divide-y divide-border-subtle rounded-md border border-border-subtle">
        {items.map((p) => {
          const key = keyOf(p);
          const selectable = p.state === 'proposable';
          return (
            <li key={key} className="flex gap-3 p-3" data-testid="proposal-row">
              {canStage && (
                <input
                  type="checkbox"
                  aria-label={`Select ${p.package_name} on ${p.hostname}`}
                  disabled={!selectable}
                  checked={picked.has(key)}
                  onChange={() => toggle(key)}
                  className="mt-1"
                />
              )}
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-content">{p.hostname}</span>
                  <span className="text-content-muted">{p.package_name}</span>
                  <span className="font-mono text-xs text-content-subtle">
                    {p.installed_version ?? 'unknown'} to {p.candidate_version ?? 'no single version'}
                  </span>
                  <Badge variant={PROPOSAL_STATE_TONE[p.state]}>
                    {PROPOSAL_STATE_LABELS[p.state]}
                  </Badge>
                </div>
                <ul className="mt-1 space-y-0.5" aria-label="CVE outcomes">
                  {p.cves.map((c) => (
                    <li key={c.finding_key} className="text-content-muted">
                      <span className="font-mono">{c.cve_id ?? c.finding_key}</span>{' '}
                      <Badge variant={c.expected === 'fixed' ? 'success' : 'warning'}>
                        {EXPECTED_LABELS[c.expected]}
                      </Badge>
                      {c.known_exploited && (
                        <Badge variant="danger" className="ml-1">
                          Known exploited
                        </Badge>
                      )}
                      {c.expected === 'remains' && c.reason && (
                        <span className="ml-2">{c.reason}</span>
                      )}
                    </li>
                  ))}
                </ul>
                {p.blocking.map((b) => (
                  <p key={b.code} className="mt-1 text-content-muted" data-testid="proposal-block">
                    {b.message}
                  </p>
                ))}
                {p.item?.plan_id != null && (
                  <p className="mt-1">
                    <Link
                      href={`/patch-update-plans/${p.item.plan_id}`}
                      className="text-accent-fg underline"
                    >
                      Open plan {p.item.plan_id}
                    </Link>
                  </p>
                )}
              </div>
            </li>
          );
        })}
      </ul>
      {canStage && (
        <div className="flex items-center gap-3">
          <Button size="sm" disabled={busy || picked.size === 0} onClick={() => void stage()}>
            Stage update plan{picked.size > 1 ? 's' : ''} ({picked.size})
          </Button>
          {staged.map((s) => (
            <Link
              key={s.id}
              href={`/patch-update-plans/${s.id}`}
              className="text-accent-fg underline"
            >
              {s.name}
            </Link>
          ))}
        </div>
      )}
    </section>
  );
};

export default RemediationPanel;
