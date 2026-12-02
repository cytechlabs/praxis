/**
 * A host's ranked findings, next actions and an inventory recheck. The recheck
 * collects the host's packages again; it changes evidence, not verdicts, and
 * never starts a remediation.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { toast } from 'sonner';
import { Badge, Button } from '@/components/ui';
import FindingsTable from '@/components/patch-findings/FindingsTable';
import { useAuth } from '@/context/AuthContext';
import {
  getHostFindings,
  type HostFindings,
  recheckHostInventory,
  VERDICT_LABELS,
} from '@/services/patchFindingService';

const HostPatchFindings: React.FC<{ systemId: number }> = ({ systemId }) => {
  const { canWrite } = useAuth();
  const [data, setData] = useState<HostFindings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rechecking, setRechecking] = useState(false);

  const latest = useRef(0);

  // A different host is a different page: nothing from the previous one stays.
  useEffect(() => {
    latest.current += 1;
    setData(null);
    setError(null);
  }, [systemId]);

  const load = useCallback(async () => {
    const ticket = ++latest.current;
    try {
      const result = await getHostFindings(systemId);
      // A slower, older response never replaces a newer request's result.
      if (ticket !== latest.current) return;
      setData(result);
      setError(null);
    } catch (e) {
      if (ticket !== latest.current) return;
      setData(null);
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [systemId]);

  useEffect(() => {
    void load();
  }, [load]);

  const recheck = async () => {
    setRechecking(true);
    try {
      const result = await recheckHostInventory(systemId);
      toast.success(`Inventory recheck ${result.scan.status}.`);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setRechecking(false);
    }
  };

  return (
    <section className="mt-6" data-testid="host-patch-findings">
      <div className="mb-1 flex items-center justify-between">
        <h3 className="text-sm font-medium text-content">Patch priorities for this host</h3>
        {canWrite && (
          <Button
            variant="ghost"
            size="sm"
            onClick={recheck}
            disabled={rechecking}
            aria-label="Recheck host inventory"
          >
            <RefreshCw size={14} className={rechecking ? 'animate-spin' : ''} />
            <span className="ml-1">Recheck inventory</span>
          </Button>
        )}
      </div>
      <p className="mb-2 text-xs text-content-subtle">
        Ranked by vendor severity, host applicability, known exploitation, criticality, age and
        restart state. A recheck refreshes evidence only.
      </p>
      {error && (
        <p role="alert" className="text-xs text-danger">
          Could not load findings: {error}
        </p>
      )}
      {!error && data === null && <p className="text-xs text-content-muted">Loading</p>}
      {data && (
        <>
          {data.host && !data.host.assessed && (
            <p className="mb-2 text-sm text-content-muted" data-testid="host-unassessed">
              <Badge variant="warning">Unassessed</Badge> This host has no completed assessment, so
              having no findings does not mean it is clear.
            </p>
          )}
          <p className="mb-2 text-xs text-content-muted" data-testid="host-finding-counts">
            {(['confirmed_affected', 'potentially_vulnerable', 'fixed'] as const)
              .map((v) => `${VERDICT_LABELS[v]}: ${data.counts.findings[v]}`)
              .join(' / ')}
          </p>
          <FindingsTable
            findings={data.items}
            canReview={canWrite}
            onReviewed={() => void load()}
            showHost={false}
          />
        </>
      )}
    </section>
  );
};

export default HostPatchFindings;
