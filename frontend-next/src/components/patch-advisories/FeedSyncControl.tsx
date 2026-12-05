/** Requests a refresh of one feed and reports what the request was answered with. */
import React, { useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui';
import { type FeedSource, syncAdvisoryFeed } from '@/services/patchAdvisoryService';
import { errorText } from './feedFormat';

function syncOutcome(result: Awaited<ReturnType<typeof syncAdvisoryFeed>>): string {
  if (result.already_running) return 'Already running';
  return result.accepted ? 'Refresh requested' : 'Refresh was not accepted';
}

function blockedReason(enabled: boolean, offline: boolean): string | null {
  if (!enabled) return 'Enable this feed to refresh it.';
  return offline ? 'Advisory feed offline mode is on, so refreshes are skipped.' : null;
}

function useFeedSync(source: FeedSource, onSynced: () => void) {
  const [syncing, setSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [syncNote, setSyncNote] = useState<string | null>(null);

  const requestSync = async () => {
    setSyncing(true);
    setSyncError(null);
    setSyncNote(null);
    try {
      const result = await syncAdvisoryFeed(source.source_kind);
      setSyncNote(syncOutcome(result));
      onSynced();
    } catch (e) {
      setSyncError(errorText(e));
    } finally {
      setSyncing(false);
    }
  };

  return { syncing, syncError, syncNote, requestSync };
}

const SyncMessages: React.FC<{
  blocked: string | null;
  note: string | null;
  error: string | null;
}> = ({ blocked: syncBlockedReason, note: syncNote, error: syncError }) => (
  <>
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
  </>
);

const FeedSyncControl: React.FC<{
  source: FeedSource;
  offline: boolean;
  onSynced: () => void;
  /** The control is not offered when false; any request in progress is kept. */
  offered: boolean;
}> = ({ source, offline, onSynced, offered }) => {
  const { syncing, syncError, syncNote, requestSync } = useFeedSync(source, onSynced);
  if (!offered) return null;
  const syncBlockedReason = blockedReason(source.enabled, offline);
  return (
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
      <SyncMessages blocked={syncBlockedReason} note={syncNote} error={syncError} />
    </div>
  );
};

export default FeedSyncControl;
