/** The result of a CVE lookup and the drill-down it was asked for. */
import { useCallback, useEffect, useRef, useState } from 'react';
import { type CveLookup, lookupCve } from '@/services/patchFindingService';
import { encodeView, type LookupView, viewFromQuery } from './cveLookupView';

export function useCveLookup(cve: string | null, viewParam: string, pageSize: number) {
  const [data, setData] = useState<CveLookup | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<LookupView>(() => viewFromQuery(viewParam));
  const [offset, setOffset] = useState(0);
  const latest = useRef(0);

  // A different CVE is a different page: nothing from the previous one stays.
  useEffect(() => {
    latest.current += 1;
    setData(null);
    setError(null);
    const next = viewFromQuery(viewParam);
    // The same view keeps its identity, so a link that names the view the page
    // already opened on does not repeat the request.
    setView((held) => (encodeView(held) === encodeView(next) ? held : next));
    setOffset(0);
  }, [cve, viewParam]);

  const load = useCallback(async () => {
    if (!cve) return;
    const ticket = ++latest.current;
    try {
      const result = await lookupCve(cve, {
        verdict: view.kind === 'verdict' ? view.value : undefined,
        outcome: view.kind === 'outcome' ? view.value : undefined,
        remediation: view.kind === 'remediation' ? view.value : undefined,
        fix: view.kind === 'fix' ? view.value : undefined,
        host_group: view.kind === 'group' ? view.value : undefined,
        offset,
        limit: pageSize,
      });
      // A slower, older response never replaces a newer request's result.
      if (ticket !== latest.current) return;
      setData(result);
      setError(null);
    } catch (e) {
      if (ticket !== latest.current) return;
      // A failed request clears the old data: it may belong to another CVE,
      // another filter or an earlier scope, and must not read as the answer.
      setData(null);
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [cve, view, offset, pageSize]);

  useEffect(() => {
    void load();
  }, [load]);

  const choose = (next: LookupView) => {
    setView(next);
    setOffset(0);
  };

  return { data, error, view, choose, setOffset, load };
}
