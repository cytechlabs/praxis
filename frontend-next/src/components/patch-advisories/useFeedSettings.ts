/** The editable settings of one feed and the requests that save them. */
import { useEffect, useRef, useState } from 'react';
import { type FeedSource, isEnrichmentSource, updateAdvisoryFeed } from '@/services/patchAdvisoryService';
import { errorText, parseReleases, releaseProblem } from './feedFormat';

export function useFeedSettings(source: FeedSource, onChanged: (updated: FeedSource) => void) {
  const [intervalHours, setIntervalHours] = useState(source.interval_hours);
  const [releaseText, setReleaseText] = useState(source.scope.releases.join(', '));
  const [saving, setSaving] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);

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

  const saveForm = () =>
    save(
      enrichment
        ? { interval_hours: intervalHours }
        : { interval_hours: intervalHours, scope: { releases } },
    );

  return {
    enrichment,
    intervalHours,
    setIntervalHours,
    releaseText,
    setReleaseText,
    problem,
    dirty,
    saving,
    settingsError,
    save,
    saveForm,
  };
}

export type FeedSettingsState = ReturnType<typeof useFeedSettings>;
