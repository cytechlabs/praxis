/** The most recent feed refreshes and why any of them failed. */
import React from 'react';
import { Badge, Card, CardBody, CardHeader } from '@/components/ui';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import { humanizeLabel } from '@/utils/humanize';
import {
  FEED_KIND_LABELS,
  FEED_RUN_STATUS_LABELS,
  FEED_RUN_STATUS_TONE,
  type FeedRun,
} from '@/services/patchAdvisoryService';
import { bounded } from './feedFormat';

const RUN_COLUMNS = [
  'Started',
  'Source',
  'Trigger',
  'Status',
  'New',
  'Updated',
  'Unchanged',
  'Withdrawn',
  'Errors',
];

const FeedRunsHead: React.FC = () => (
  <thead className="border-b border-border text-left text-content-muted">
    <tr>
      {RUN_COLUMNS.map((title) => (
        <th key={title} className="px-2 py-2">{title}</th>
      ))}
    </tr>
  </thead>
);

const CountCell: React.FC<{ count: number }> = ({ count }) => (
  <td className="px-2 py-1 tabular-nums text-content">
    {count}
  </td>
);

const FeedRunRow: React.FC<{ run: FeedRun }> = ({ run }) => (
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
    <CountCell count={run.imported_count} />
    <CountCell count={run.refreshed_count} />
    <CountCell count={run.unchanged_count} />
    <CountCell count={run.withdrawn_count} />
    <CountCell count={run.error_count} />
  </tr>
);

const FeedRunRows: React.FC<{ run: FeedRun }> = ({ run }) => (
  <>
    <FeedRunRow run={run} />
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
  </>
);

const FeedRunsTable: React.FC<{ runs: FeedRun[] }> = ({ runs }) => (
  <div className="overflow-x-auto">
    <table className="w-full text-sm">
      <FeedRunsHead />
      <tbody className="divide-y divide-border">
        {runs.map((run) => (
          <FeedRunRows key={run.id} run={run} />
        ))}
      </tbody>
    </table>
  </div>
);

const FeedRunsCard: React.FC<{ runs: FeedRun[] | null }> = ({ runs }) => (
  <Card>
    <CardHeader>Recent runs</CardHeader>
    <CardBody>
      {runs === null || runs.length === 0 ? (
        <p className="text-sm text-content-muted">
          No feed refreshes have run yet.
        </p>
      ) : (
        <FeedRunsTable runs={runs} />
      )}
    </CardBody>
  </Card>
);

export default FeedRunsCard;
