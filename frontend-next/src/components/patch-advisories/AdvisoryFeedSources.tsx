/**
 * Advisory feed sources: one card per vendor feed with its settings, freshness,
 * last refresh outcome, and a recent runs table.
 *
 * Authorization is enforced by the backend. `isAdmin` only decides whether the
 * settings controls are enabled, and `canSync` whether "Sync now" is offered;
 * both exist to explain the limit to the operator, not to enforce it.
 *
 * A refresh runs in the background, so after one is requested the list is
 * polled while any feed reports a running refresh. The poll stops on unmount.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ErrorState, LoadingState } from '@/components/ui';
import {
  type FeedRun,
  type FeedSource,
  listAdvisoryFeedRuns,
  listAdvisoryFeeds,
} from '@/services/patchAdvisoryService';
import FeedCard from './FeedCard';
import FeedRunsCard from './FeedRunsCard';
import { errorText } from './feedFormat';

export { intervalLabel, parseReleases, releaseProblem } from './feedFormat';

export const OFFLINE_BANNER_TEXT =
  'Advisory feed offline mode is on: scheduled and manual refreshes are skipped. Import advisories manually; that still works offline.';

const RUNS_LIMIT = 15;

/** A refresh was requested; follow the feed until a new run is recorded. */
interface AwaitedRun {
  runId: number | null;
  until: number;
}
const AWAIT_RUN_MS = 120_000;

/**
 * Whether the list still has to be polled: a run is visibly running, or a
 * feed that was asked to refresh has not yet shown a new, finished run within
 * the bounded wait. A pure function of the data, so the render and the poll
 * timer reach the same answer from the same data.
 */
function stillFollowing(
  sources: FeedSource[] | null,
  awaiting: Record<string, AwaitedRun>,
  now: number,
): boolean {
  if ((sources ?? []).some((s) => s.running_run_id !== null)) return true;
  return Object.entries(awaiting).some(([kind, wait]) => {
    const src = (sources ?? []).find((s) => s.source_kind === kind);
    const recorded =
      src !== undefined &&
      src.last_run_id !== wait.runId &&
      src.running_run_id === null;
    return !recorded && now < wait.until;
  });
}

interface Props {
  isAdmin: boolean;
  canSync: boolean;
  /** Poll interval while a refresh is running. */
  pollMs?: number;
}

const AdvisoryFeedSources: React.FC<Props> = ({
  isAdmin,
  canSync,
  pollMs = 5000,
}) => {
  const [sources, setSources] = useState<FeedSource[] | null>(null);
  const [offline, setOffline] = useState(false);
  const [runs, setRuns] = useState<FeedRun[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // The newest list and the feeds being awaited, kept where a poll tick can read
  // them without waiting for a render: a tick that fires after an answer has
  // arrived but before React has re-rendered must see that answer.
  const latestSources = useRef<FeedSource[] | null>(null);
  const awaitingRef = useRef<Record<string, AwaitedRun>>({});
  const pollInFlight = useRef(false);
  const [awaiting, setAwaitingState] = useState<Record<string, AwaitedRun>>({});
  const setAwaiting = (next: Record<string, AwaitedRun>) => {
    awaitingRef.current = next;
    setAwaitingState(next);
  };

  const load = useCallback(async () => {
    try {
      const data = await listAdvisoryFeeds();
      if (!mounted.current) return;
      latestSources.current = data.sources;
      setSources(data.sources);
      setOffline(data.offline);
      setError(null);
    } catch (e) {
      if (mounted.current) setError(errorText(e));
      return;
    }
    try {
      const history = await listAdvisoryFeedRuns({ limit: RUNS_LIMIT });
      if (mounted.current) setRuns(history);
    } catch {
      // Run history is secondary; keep whatever was loaded before.
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // A refresh runs in the background and may start after the request returned,
  // so a feed that was just asked to refresh is followed until a new run is
  // recorded (or a bounded time passes), not only while a run is visibly active.
  const markAwaiting = (source: FeedSource) =>
    setAwaiting({
      ...awaitingRef.current,
      [source.source_kind]: {
        runId: source.last_run_id,
        until: Date.now() + AWAIT_RUN_MS,
      },
    });

  // Forget feeds whose wait is over, so the render and the timer stop together.
  useEffect(() => {
    if (!sources) return;
    const now = Date.now();
    const current = awaitingRef.current;
    const next: Record<string, AwaitedRun> = {};
    for (const [kind, wait] of Object.entries(current)) {
      if (stillFollowing(sources, { [kind]: wait }, now)) next[kind] = wait;
    }
    if (Object.keys(next).length !== Object.keys(current).length) setAwaiting(next);
  }, [sources]);

  const following = stillFollowing(sources, awaiting, Date.now());
  useEffect(() => {
    if (!following) return;
    const timer = setInterval(() => {
      // Decided from the newest data, not from what was last rendered, and never
      // while the previous poll is still unanswered.
      if (pollInFlight.current) return;
      if (!stillFollowing(latestSources.current, awaitingRef.current, Date.now())) {
        return;
      }
      pollInFlight.current = true;
      void load().finally(() => {
        pollInFlight.current = false;
      });
    }, pollMs);
    return () => clearInterval(timer);
  }, [following, pollMs, load]);

  const replaceSource = (updated: FeedSource) =>
    setSources((prev) =>
      prev
        ? prev.map((s) => (s.source_kind === updated.source_kind ? updated : s))
        : prev,
    );

  if (error && !sources) {
    return (
      <ErrorState
        title="Could not load advisory feeds"
        description={error}
        onRetry={load}
      />
    );
  }
  if (!sources) return <LoadingState label="Loading advisory feeds" />;

  return (
    <div className="space-y-4">
      {offline && (
        <div
          role="status"
          className="rounded border border-warning/40 bg-warning/10 p-3 text-sm text-warning"
        >
          {OFFLINE_BANNER_TEXT}
        </div>
      )}
      {error && (
        <div role="alert" className="text-sm text-danger">
          Refreshing the feed list failed: {error}
        </div>
      )}

      {sources.map((source) => (
        <FeedCard
          key={source.source_kind}
          source={source}
          pageOffline={offline}
          isAdmin={isAdmin}
          canSync={canSync}
          onChanged={replaceSource}
          onSynced={() => {
            markAwaiting(source);
            void load();
          }}
        />
      ))}

      <FeedRunsCard runs={runs} />
    </div>
  );
};

export default AdvisoryFeedSources;
