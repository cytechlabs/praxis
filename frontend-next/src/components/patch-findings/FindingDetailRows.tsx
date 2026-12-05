/** Definition list rows shared by the sections of a finding's detail view. */
import React from 'react';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';
import { type Finding, formatElapsed } from '@/services/patchFindingService';

export const Row: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <div className="flex gap-3 py-0.5">
    <dt className="w-44 shrink-0 text-content-subtle">{label}</dt>
    <dd className="min-w-0 break-words text-content">{children}</dd>
  </div>
);

export const Moment: React.FC<{ moment: Finding['timeline']['first_detected'] }> = ({ moment }) =>
  moment.at ? (
    <>
      <FormattedTimestamp value={moment.at} /> ({formatElapsed(moment.elapsed_seconds)} ago)
    </>
  ) : (
    <span className="text-content-muted">Not observed: {moment.missing}</span>
  );

export const BulletList: React.FC<{ items: string[] }> = ({ items }) => (
  <ul className="list-disc pl-5 text-content-muted">
    {items.map((item) => (
      <li key={item}>{item}</li>
    ))}
  </ul>
);
