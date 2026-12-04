import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { Button } from '@/components/ui';
import { findUpdateOperation, UpdateOperation } from '@/services/packageService';
import { forgetSubmission, PendingSubmission, pendingSubmissions } from '@/utils/pendingSubmission';

type Lookup =
  | { state: 'looking' }
  | { state: 'found'; operation: UpdateOperation }
  | { state: 'missing' }
  | { state: 'failed' };

const Entry: React.FC<{ entry: PendingSubmission; onDismiss: () => void }> = ({
  entry,
  onDismiss,
}) => {
  const [lookup, setLookup] = useState<Lookup>({ state: 'looking' });

  const look = useCallback(async () => {
    setLookup({ state: 'looking' });
    try {
      const operation = await findUpdateOperation(entry.requestKey);
      setLookup(operation ? { state: 'found', operation } : { state: 'missing' });
    } catch {
      setLookup({ state: 'failed' });
    }
  }, [entry.requestKey]);

  useEffect(() => {
    look();
  }, [look]);

  return (
    <div
      role="status"
      className="flex flex-wrap items-center gap-3 border border-warning/40 bg-warning/10 rounded p-3 text-sm"
    >
      <span className="text-content">{entry.title}:</span>
      {lookup.state === 'looking' && (
        <span className="text-content-muted">looking for the update operation...</span>
      )}
      {lookup.state === 'found' && (
        <Link
          href={`/package-management/operations/${lookup.operation.id}`}
          onClick={() => forgetSubmission(entry.requestKey)}
          className="text-link hover:text-link-hover"
        >
          accepted as operation {lookup.operation.id}
        </Link>
      )}
      {lookup.state === 'missing' && (
        <span className="text-content-muted">
          no operation is recorded for this confirmation. Check again before submitting it anew.
        </span>
      )}
      {lookup.state === 'failed' && (
        <span className="text-content-muted">the operation could not be looked up.</span>
      )}
      <span className="ml-auto flex gap-2">
        {(lookup.state === 'missing' || lookup.state === 'failed') && (
          <Button variant="secondary" size="sm" onClick={look}>
            Check again
          </Button>
        )}
        {lookup.state !== 'looking' && (
          <Button variant="ghost" size="sm" onClick={onDismiss}>
            Dismiss
          </Button>
        )}
      </span>
    </div>
  );
};

/**
 * Updates that were confirmed without their answer arriving, found again by the
 * key of the confirmation. Nothing is submitted from here.
 */
const PendingSubmissionNotice: React.FC = () => {
  const [entries, setEntries] = useState<PendingSubmission[]>([]);

  useEffect(() => {
    setEntries(pendingSubmissions());
  }, []);

  if (entries.length === 0) return null;
  return (
    <div className="space-y-2 mb-4">
      {entries.map((entry) => (
        <Entry
          key={entry.requestKey}
          entry={entry}
          onDismiss={() => {
            forgetSubmission(entry.requestKey);
            setEntries((current) => current.filter((e) => e.requestKey !== entry.requestKey));
          }}
        />
      ))}
    </div>
  );
};

export default PendingSubmissionNotice;
