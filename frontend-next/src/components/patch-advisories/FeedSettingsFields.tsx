/**
 * The settings controls of one feed. They are disabled for anyone but an
 * administrator to explain the limit; the backend enforces it.
 */
import React from 'react';
import { Button, Input, nativeSelectClass } from '@/components/ui';
import { type FeedSource } from '@/services/patchAdvisoryService';
import { intervalLabel, intervalOptions } from './feedFormat';
import { type FeedSettingsState } from './useFeedSettings';

interface Props {
  source: FeedSource;
  controlId: string;
  isAdmin: boolean;
  settings: FeedSettingsState;
}

const EnabledSwitch: React.FC<Props> = ({ source, controlId, isAdmin, settings }) => (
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
        disabled={!isAdmin || settings.saving}
        onChange={(e) => settings.save({ enabled: e.target.checked })}
      />
      Enabled
    </label>
    {!isAdmin && (
      <p className="mt-1 text-xs text-content-subtle">
        Only administrators can change feed settings.
      </p>
    )}
  </div>
);

const IntervalOptions: React.FC<{ current: number }> = ({ current }) => (
  <>
    {intervalOptions(current).map((h) => (
      <option key={h} value={h}>
        {intervalLabel(h)}
      </option>
    ))}
  </>
);

const IntervalSelect: React.FC<Props> = ({ source, controlId, isAdmin, settings }) => (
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
      value={settings.intervalHours}
      disabled={!isAdmin || settings.saving}
      onChange={(e) => settings.setIntervalHours(Number(e.target.value))}
    >
      <IntervalOptions current={source.interval_hours} />
    </select>
  </div>
);

const ReleaseChip: React.FC<{ release: string }> = ({ release }) => (
  <span
    className="inline-flex items-center rounded border border-border-strong bg-surface-raised/40 px-1.5 py-0.5 font-mono text-xs text-content"
  >
    {release}
  </span>
);

const SavedReleases: React.FC<{ releases: string[] }> = ({ releases }) => {
  if (releases.length === 0) return null;
  return (
    <div className="mt-1 flex flex-wrap gap-1" aria-label="Saved releases">
      {releases.map((r) => (
        <ReleaseChip key={r} release={r} />
      ))}
    </div>
  );
};

const ReleaseScope: React.FC<Props> = ({ source, controlId, isAdmin, settings }) => (
  <div>
    <Input
      label="Release scope"
      id={`${controlId}-releases`}
      value={settings.releaseText}
      disabled={!isAdmin || settings.saving}
      placeholder="e.g. bookworm, trixie"
      error={settings.problem ?? undefined}
      onChange={(e) => settings.setReleaseText(e.target.value)}
    />
    {!settings.problem && (
      <p className="mt-1 text-xs text-content-subtle">
        Comma separated release names. Leave empty for the default
        scope.
      </p>
    )}
    <SavedReleases releases={source.scope.releases} />
  </div>
);

const EnrichmentNote: React.FC<{ source: FeedSource }> = ({ source }) => (
  <div className="text-xs text-content-subtle">
    {source.source_kind === 'cisa_kev'
      ? 'The whole catalog is read on every refresh and a CVE is joined by its exact identifier.'
      : 'Each refresh reads a bounded number of changed records and resumes where it stopped.'}
  </div>
);

const SaveSettings: React.FC<{ settings: FeedSettingsState }> = ({ settings }) => {
  const { dirty, problem, saving, settingsError, saveForm } = settings;
  return (
    <div className="mb-4 flex items-center gap-3">
      <Button
        size="sm"
        variant="secondary"
        disabled={!dirty || problem !== null || saving}
        onClick={saveForm}
      >
        Save changes
      </Button>
      {settingsError && (
        <span role="alert" className="text-xs text-danger">
          {settingsError}
        </span>
      )}
    </div>
  );
};

const FeedSettingsFields: React.FC<Props> = (props) => {
  const { source, isAdmin, settings } = props;
  return (
    <>
      <div className="mb-4 grid gap-4 md:grid-cols-3">
        <EnabledSwitch {...props} />
        <IntervalSelect {...props} />
        {settings.enrichment ? <EnrichmentNote source={source} /> : <ReleaseScope {...props} />}
      </div>

      {isAdmin && <SaveSettings settings={settings} />}
      {!isAdmin && settings.settingsError && (
        <p role="alert" className="mb-4 text-xs text-danger">
          {settings.settingsError}
        </p>
      )}
    </>
  );
};

export default FeedSettingsFields;
