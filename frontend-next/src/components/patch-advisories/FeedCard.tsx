/** One advisory feed: its settings, freshness, last outcome and manual actions. */
import React from 'react';
import { Badge, Card, CardBody, CardHeader } from '@/components/ui';
import {
  FEED_FRESHNESS_LABELS,
  FEED_FRESHNESS_TONE,
  FEED_KIND_LABELS,
  type FeedSource,
} from '@/services/patchAdvisoryService';
import FeedImportControl from './FeedImportControl';
import FeedSettingsFields from './FeedSettingsFields';
import FeedStatusDetails from './FeedStatusDetails';
import FeedSyncControl from './FeedSyncControl';
import { useFeedSettings } from './useFeedSettings';

interface FeedCardProps {
  source: FeedSource;
  pageOffline: boolean;
  isAdmin: boolean;
  canSync: boolean;
  onChanged: (updated: FeedSource) => void;
  onSynced: () => void;
}

const FreshnessBadges: React.FC<{ source: FeedSource }> = ({ source }) => (
  <div className="flex items-center gap-2">
    {source.running_run_id !== null && <Badge variant="info" pulse>Refresh running</Badge>}
    <Badge variant={FEED_FRESHNESS_TONE[source.freshness.state]}>
      {FEED_FRESHNESS_LABELS[source.freshness.state]}
    </Badge>
  </div>
);

const FeedTitle: React.FC<{ label: string; source: FeedSource }> = ({ label, source }) => (
  <div>
    <div>{label}</div>
    <div className="mt-0.5 text-xs font-normal text-content-subtle">
      {source.publisher} ({source.format})
    </div>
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
  const settings = useFeedSettings(source, onChanged);
  const label = FEED_KIND_LABELS[source.source_kind] ?? source.label;
  const controlId = `feed-${source.source_kind}`;

  return (
    <div data-testid={`feed-${source.source_kind}`}>
      <Card>
        <CardHeader action={<FreshnessBadges source={source} />}>
          <FeedTitle label={label} source={source} />
        </CardHeader>
        <CardBody>
          <FeedSettingsFields
            source={source}
            controlId={controlId}
            isAdmin={isAdmin}
            settings={settings}
          />
          <FeedStatusDetails source={source} controlId={controlId} offline={offline} />
          <FeedImportControl
            source={source}
            controlId={controlId}
            onSynced={onSynced}
            offered={canSync && settings.enrichment}
          />
          <FeedSyncControl source={source} offline={offline} onSynced={onSynced} offered={canSync} />
        </CardBody>
      </Card>
    </div>
  );
};

export default FeedCard;
