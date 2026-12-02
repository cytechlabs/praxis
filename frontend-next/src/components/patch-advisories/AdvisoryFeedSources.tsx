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
import { RefreshCw } from 'lucide-react';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  Input,
  LoadingState,
  nativeSelectClass,
} from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import { humanizeLabel } from '@/utils/humanize';
import {
  FEED_FRESHNESS_LABELS,
  FEED_FRESHNESS_TONE,
  FEED_INTERVAL_MAX_HOURS,
  FEED_INTERVAL_MIN_HOURS,
  FEED_KIND_LABELS,
  FEED_RUN_STATUS_LABELS,
  FEED_RUN_STATUS_TONE,
  type FeedRun,
  type FeedSource,
  type FeedSourceKind,
  importFeedDocument,
  isEnrichmentSource,
  listAdvisoryFeedRuns,
  listAdvisoryFeeds,
  syncAdvisoryFeed,
  updateAdvisoryFeed,
} from '@/services/patchAdvisoryService';

export const OFFLINE_BANNER_TEXT =
  'Advisory feed offline mode is on: scheduled and manual refreshes are skipped. Import advisories manually; that still works offline.';

const ERROR_PREVIEW_CHARS = 300;
const COVERAGE_ENTRY_LIMIT = 6;
const RUNS_LIMIT = 15;
const INTERVAL_PRESETS = [1, 2, 3, 4, 6, 8, 12, 24, 48, 72, 168];
const RELEASE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const MAX_RELEASES = 50;

export function intervalLabel(hours: number): string {
  if (hours === 1) return 'Every hour';
  if (hours % 168 === 0) return hours === 168 ? 'Every week' : `Every ${hours / 168} weeks`;
  if (hours % 24 === 0) return hours === 24 ? 'Every day' : `Every ${hours / 24} days`;
  return `Every ${hours} hours`;
}

function intervalOptions(current: number): number[] {
  const all = new Set(INTERVAL_PRESETS);
  if (current >= FEED_INTERVAL_MIN_HOURS && current <= FEED_INTERVAL_MAX_HOURS) {
    all.add(current);
  }
  return Array.from(all).sort((a, b) => a - b);
}

/** Split a comma or whitespace separated release list, dropping duplicates. */
export function parseReleases(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of text.split(/[\s,]+/)) {
    const value = part.trim();
    if (value && !seen.has(value)) {
      seen.add(value);
      out.push(value);
    }
  }
  return out;
}

/** Returns a plain-language problem with the release list, or null when valid. */
export function releaseProblem(releases: string[]): string | null {
  if (releases.length > MAX_RELEASES) {
    return `At most ${MAX_RELEASES} releases can be listed.`;
  }
  const bad = releases.filter((r) => !RELEASE_PATTERN.test(r));
  if (bad.length > 0) {
    return `Not a valid release name: ${bad.slice(0, 3).join(', ')}. Use letters, digits, dots, dashes, and plus signs.`;
  }
  return null;
}

function bounded(text: string, max = ERROR_PREVIEW_CHARS): string {
  return text.length > max ? `${text.slice(0, max).trimEnd()}...` : text;
}

function coverageEntries(
  coverage: Record<string, unknown> | null,
): Array<[string, string]> {
  if (!coverage) return [];
  return Object.entries(coverage)
    .slice(0, COVERAGE_ENTRY_LIMIT)
    .map(([key, value]) => {
      let text: string;
      if (value === null || value === undefined) text = '-';
      else if (Array.isArray(value)) text = value.map(String).join(', ');
      else if (typeof value === 'object') text = JSON.stringify(value);
      else text = String(value);
      return [humanizeLabel(key), bounded(text, 80)];
    });
}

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

const errorText = (e: unknown): string =>
  e instanceof Error ? e.message : String(e);

function readFileText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () => reject(new Error('The file could not be read.'));
    reader.readAsText(file);
  });
}

/** What a source's records are called, and what leaving the source is called. */
const RECORD_NOUNS: Record<
  FeedSourceKind,
  { records: string; withdrawn: string }
> = {
  ubuntu_usn: { records: 'Advisories', withdrawn: 'withdrawn' },
  debian_security: { records: 'Advisories', withdrawn: 'withdrawn' },
  redhat_updateinfo: { records: 'Advisories', withdrawn: 'withdrawn' },
  cisa_kev: { records: 'Listings', withdrawn: 'delisted' },
  cve_list_v5: { records: 'Records', withdrawn: 'rejected' },
};

/** What an import accepts, shown beside the control. */
const IMPORT_HINTS: Partial<Record<FeedSourceKind, string>> = {
  cisa_kev:
    'Import the catalog file as CISA publishes it (known_exploited_vulnerabilities.json). Works offline.',
  cve_list_v5:
    'Import CVE Record Format 5 JSON: one record, a list of records, or an object with a records list. Works offline.',
};

interface FeedCardProps {
  source: FeedSource;
  pageOffline: boolean;
  isAdmin: boolean;
  canSync: boolean;
  onChanged: (updated: FeedSource) => void;
  onSynced: () => void;
}

const Detail: React.FC<{ label: string; children: React.ReactNode }> = ({
  label,
  children,
}) => (
  <div>
    <dt className="text-xs text-content-subtle">{label}</dt>
    <dd className="text-sm text-content">{children}</dd>
  </div>
);

const FeedCard: React.FC<FeedCardProps> = ({
  source,
  pageOffline,
  isAdmin,
  canSync,
  onChanged,
  onSynced,
}) => {
  const offline = pageOffline || source.offline;
  const [intervalHours, setIntervalHours] = useState(source.interval_hours);
  const [releaseText, setReleaseText] = useState(source.scope.releases.join(', '));
  const [saving, setSaving] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [syncNote, setSyncNote] = useState<string | null>(null);

  // The form follows the saved values only when they change (after a save, or a
  // change made elsewhere). It starts equal to them, so there is nothing to
  // re-sync on mount, and an edit the user has already made is never overwritten
  // by an effect that merely runs late.
  const savedReleases = source.scope.releases.join(', ');
  const syncedWith = useRef({
    interval: source.interval_hours,
    releases: savedReleases,
  });
  useEffect(() => {
    const seen = syncedWith.current;
    if (seen.interval === source.interval_hours && seen.releases === savedReleases) {
      return;
    }
    syncedWith.current = { interval: source.interval_hours, releases: savedReleases };
    setIntervalHours(source.interval_hours);
    setReleaseText(savedReleases);
  }, [source.interval_hours, savedReleases]);

  const enrichment = isEnrichmentSource(source.source_kind);
  const releases = parseReleases(releaseText);
  const problem = enrichment ? null : releaseProblem(releases);
  const dirty =
    intervalHours !== source.interval_hours ||
    (!enrichment && releases.join(',') !== source.scope.releases.join(','));

  const label = FEED_KIND_LABELS[source.source_kind] ?? source.label;
  const nouns = RECORD_NOUNS[source.source_kind];
  const [importing, setImporting] = useState(false);
  const [importNote, setImportNote] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  const importFile = async (file: File | undefined) => {
    if (!file) return;
    setImporting(true);
    setImportNote(null);
    setImportError(null);
    try {
      const result = await importFeedDocument(
        source.source_kind,
        await readFileText(file),
      );
      setImportNote(
        `Imported: ${result.imported} new, ${result.refreshed} updated, ${result.unchanged} unchanged, ${result.withdrawn} ${nouns.withdrawn}${result.errors ? `, ${result.errors} unusable` : ''}.`,
      );
      onSynced();
    } catch (e) {
      setImportError(errorText(e));
    } finally {
      setImporting(false);
    }
  };
  const running = source.running_run_id !== null;
  const syncBlockedReason = !source.enabled
    ? 'Enable this feed to refresh it.'
    : offline
      ? 'Advisory feed offline mode is on, so refreshes are skipped.'
      : null;

  const save = async (body: Parameters<typeof updateAdvisoryFeed>[1]) => {
    setSaving(true);
    setSettingsError(null);
    try {
      onChanged(await updateAdvisoryFeed(source.source_kind, body));
    } catch (e) {
      setSettingsError(errorText(e));
    } finally {
      setSaving(false);
    }
  };

  const requestSync = async () => {
    setSyncing(true);
    setSyncError(null);
    setSyncNote(null);
    try {
      const result = await syncAdvisoryFeed(source.source_kind);
      setSyncNote(
        result.already_running
          ? 'Already running'
          : result.accepted
            ? 'Refresh requested'
            : 'Refresh was not accepted',
      );
      onSynced();
    } catch (e) {
      setSyncError(errorText(e));
    } finally {
      setSyncing(false);
    }
  };

  const coverage = coverageEntries(source.coverage);
  const controlId = `feed-${source.source_kind}`;

  return (
    <div data-testid={`feed-${source.source_kind}`}>
    <Card>
      <CardHeader
        action={
          <div className="flex items-center gap-2">
            {running && <Badge variant="info" pulse>Refresh running</Badge>}
            <Badge variant={FEED_FRESHNESS_TONE[source.freshness.state]}>
              {FEED_FRESHNESS_LABELS[source.freshness.state]}
            </Badge>
          </div>
        }
      >
        <div>
          <div>{label}</div>
          <div className="mt-0.5 text-xs font-normal text-content-subtle">
            {source.publisher} ({source.format})
          </div>
        </div>
      </CardHeader>
      <CardBody>
        <div className="mb-4 grid gap-4 md:grid-cols-3">
          <div>
            <label
              htmlFor={`${controlId}-enabled`}
              className="flex items-center gap-2 text-sm text-content"
            >
              <input
                id={`${controlId}-enabled`}
                type="checkbox"
                role="switch"
                checked={source.enabled}
                disabled={!isAdmin || saving}
                onChange={(e) => save({ enabled: e.target.checked })}
              />
              Enabled
            </label>
            {!isAdmin && (
              <p className="mt-1 text-xs text-content-subtle">
                Only administrators can change feed settings.
              </p>
            )}
          </div>
          <div>
            <label
              htmlFor={`${controlId}-interval`}
              className="block text-xs font-medium uppercase tracking-wider text-content-muted"
            >
              Refresh interval
            </label>
            <select
              id={`${controlId}-interval`}
              className={`mt-1 w-full rounded border border-border px-2 py-1.5 text-sm ${nativeSelectClass}`}
              value={intervalHours}
              disabled={!isAdmin || saving}
              onChange={(e) => setIntervalHours(Number(e.target.value))}
            >
              {intervalOptions(source.interval_hours).map((h) => (
                <option key={h} value={h}>
                  {intervalLabel(h)}
                </option>
              ))}
            </select>
          </div>
          {enrichment ? (
            <div className="text-xs text-content-subtle">
              {source.source_kind === 'cisa_kev'
                ? 'The whole catalog is read on every refresh and a CVE is joined by its exact identifier.'
                : 'Each refresh reads a bounded number of changed records and resumes where it stopped.'}
            </div>
          ) : (
            <div>
              <Input
                label="Release scope"
                id={`${controlId}-releases`}
                value={releaseText}
                disabled={!isAdmin || saving}
                placeholder="e.g. bookworm, trixie"
                error={problem ?? undefined}
                onChange={(e) => setReleaseText(e.target.value)}
              />
              {!problem && (
                <p className="mt-1 text-xs text-content-subtle">
                  Comma separated release names. Leave empty for the default
                  scope.
                </p>
              )}
              {source.scope.releases.length > 0 && (
                <div className="mt-1 flex flex-wrap gap-1" aria-label="Saved releases">
                  {source.scope.releases.map((r) => (
                    <span
                      key={r}
                      className="inline-flex items-center rounded border border-border-strong bg-surface-raised/40 px-1.5 py-0.5 font-mono text-xs text-content"
                    >
                      {r}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {isAdmin && (
          <div className="mb-4 flex items-center gap-3">
            <Button
              size="sm"
              variant="secondary"
              disabled={!dirty || problem !== null || saving}
              onClick={() =>
                save(
                  enrichment
                    ? { interval_hours: intervalHours }
                    : { interval_hours: intervalHours, scope: { releases } },
                )
              }
            >
              Save changes
            </Button>
            {settingsError && (
              <span role="alert" className="text-xs text-danger">
                {settingsError}
              </span>
            )}
          </div>
        )}
        {!isAdmin && settingsError && (
          <p role="alert" className="mb-4 text-xs text-danger">
            {settingsError}
          </p>
        )}

        <dl className="grid grid-cols-2 gap-x-6 gap-y-3 md:grid-cols-4">
          <Detail label="Last successful refresh">
            {source.last_success_at ? (
              <FormattedTimestamp value={source.last_success_at} />
            ) : (
              'Never'
            )}
          </Detail>
          <Detail label="Source timestamp">
            {source.last_source_timestamp ? (
              <FormattedTimestamp value={source.last_source_timestamp} />
            ) : (
              '-'
            )}
          </Detail>
          <Detail label="Revision">
            {source.last_revision ? (
              <span className="break-all font-mono text-xs">
                {source.last_revision}
              </span>
            ) : (
              '-'
            )}
          </Detail>
          <Detail label={nouns.records}>
            {source.counts.advisories} ({source.counts.withdrawn} {nouns.withdrawn})
          </Detail>
          <Detail label="Stale deadline">
            {source.freshness.deadline_at ? (
              <>
                <FormattedTimestamp value={source.freshness.deadline_at} />
                {source.freshness.overdue && (
                  <span className="ml-1 text-xs text-warning">overdue</span>
                )}
              </>
            ) : (
              '-'
            )}
            <div className="text-xs text-content-subtle">
              Stale after {source.freshness.stale_after_hours} hours without a
              refresh
            </div>
          </Detail>
          <Detail label="Next expected refresh">
            {source.schedule.next_expected_at ? (
              <FormattedTimestamp value={source.schedule.next_expected_at} />
            ) : (
              '-'
            )}
          </Detail>
          <Detail label="Last attempt">
            {source.schedule.last_attempt_at ? (
              <FormattedTimestamp value={source.schedule.last_attempt_at} />
            ) : (
              '-'
            )}
            {source.last_status && (
              <div className="mt-0.5">
                <Badge variant={FEED_RUN_STATUS_TONE[source.last_status]}>
                  {FEED_RUN_STATUS_LABELS[source.last_status]}
                </Badge>
              </div>
            )}
          </Detail>
          <Detail label="Backlog">
            {source.backlog > 0
              ? `${source.backlog} awaiting processing`
              : 'None'}
          </Detail>
        </dl>

        {source.freshness.state === 'stale' && source.freshness.stale_since && (
          <p className="mt-3 text-xs text-warning">
            Stale since <FormattedTimestamp value={source.freshness.stale_since} />.
            {enrichment
              ? 'The last loaded data keeps being used, marked with its age, until a refresh succeeds.'
              : 'Hosts are assessed against older advisory data until a refresh succeeds.'}
          </p>
        )}

        {coverage.length > 0 && (
          <div className="mt-3">
            <div className="text-xs text-content-subtle">Coverage</div>
            <ul className="text-sm text-content">
              {coverage.map(([key, value]) => (
                <li key={key}>
                  <span className="text-content-muted">{key}:</span> {value}
                </li>
              ))}
            </ul>
          </div>
        )}

        {source.last_error && (
          <div
            className="mt-3 max-h-24 overflow-auto rounded border border-danger/40 bg-danger/10 p-2 text-xs text-danger"
            data-testid={`${controlId}-last-error`}
          >
            <span className="font-medium">Last error: </span>
            <span className="break-words">{bounded(source.last_error)}</span>
          </div>
        )}

        {offline && source.enabled && (
          <p className="mt-3 text-xs text-content-subtle">
            Advisory feed offline mode is on for this feed.
          </p>
        )}

        {canSync && enrichment && (
          <div className="mt-4" data-testid={`${controlId}-import`}>
            <label
              htmlFor={`${controlId}-import-file`}
              className="block text-xs font-medium uppercase tracking-wider text-content-muted"
            >
              Import from file
            </label>
            <input
              id={`${controlId}-import-file`}
              type="file"
              accept=".json,application/json"
              disabled={importing}
              className="mt-1 block text-sm text-content"
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = '';
                void importFile(file);
              }}
            />
            <p className="mt-1 text-xs text-content-subtle">
              {IMPORT_HINTS[source.source_kind]}
            </p>
            {importNote && (
              <p role="status" className="mt-1 text-xs text-content">
                {importNote}
              </p>
            )}
            {importError && (
              <p role="alert" className="mt-1 text-xs text-danger">
                {importError}
              </p>
            )}
          </div>
        )}

        {canSync && (
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <Button
              size="sm"
              variant="secondary"
              icon={<RefreshCw size={14} />}
              loading={syncing}
              disabled={syncBlockedReason !== null}
              onClick={requestSync}
            >
              Sync now
            </Button>
            {syncBlockedReason && (
              <span className="text-xs text-content-subtle">
                {syncBlockedReason}
              </span>
            )}
            {syncNote && (
              <span role="status" className="text-xs text-content">
                {syncNote}
              </span>
            )}
            {syncError && (
              <span role="alert" className="text-xs text-danger">
                {syncError}
              </span>
            )}
          </div>
        )}
      </CardBody>
    </Card>
    </div>
  );
};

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
      const r = await listAdvisoryFeedRuns({ limit: RUNS_LIMIT });
      if (mounted.current) setRuns(r);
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

      <Card>
        <CardHeader>Recent runs</CardHeader>
        <CardBody>
          {runs === null || runs.length === 0 ? (
            <p className="text-sm text-content-muted">
              No feed refreshes have run yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="border-b border-border text-left text-content-muted">
                  <tr>
                    <th className="px-2 py-2">Started</th>
                    <th className="px-2 py-2">Source</th>
                    <th className="px-2 py-2">Trigger</th>
                    <th className="px-2 py-2">Status</th>
                    <th className="px-2 py-2">New</th>
                    <th className="px-2 py-2">Updated</th>
                    <th className="px-2 py-2">Unchanged</th>
                    <th className="px-2 py-2">Withdrawn</th>
                    <th className="px-2 py-2">Errors</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {runs.map((run) => (
                    <React.Fragment key={run.id}>
                      <tr>
                        <td className="px-2 py-1 text-content">
                          <FormattedTimestamp value={run.started_at} />
                        </td>
                        <td className="px-2 py-1 text-content">
                          {FEED_KIND_LABELS[run.source_kind] ?? run.source_kind}
                        </td>
                        <td className="px-2 py-1 text-content">
                          {humanizeLabel(run.trigger)}
                        </td>
                        <td className="px-2 py-1">
                          <Badge variant={FEED_RUN_STATUS_TONE[run.status]}>
                            {FEED_RUN_STATUS_LABELS[run.status]}
                          </Badge>
                        </td>
                        <td className="px-2 py-1 tabular-nums text-content">
                          {run.imported_count}
                        </td>
                        <td className="px-2 py-1 tabular-nums text-content">
                          {run.refreshed_count}
                        </td>
                        <td className="px-2 py-1 tabular-nums text-content">
                          {run.unchanged_count}
                        </td>
                        <td className="px-2 py-1 tabular-nums text-content">
                          {run.withdrawn_count}
                        </td>
                        <td className="px-2 py-1 tabular-nums text-content">
                          {run.error_count}
                        </td>
                      </tr>
                      {run.error && (
                        <tr>
                          <td
                            colSpan={9}
                            className="break-words px-2 pb-2 text-xs text-danger"
                          >
                            {bounded(run.error)}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardBody>
      </Card>
    </div>
  );
};

export default AdvisoryFeedSources;
