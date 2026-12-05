/** Layout primitives shared by the sections of advisory evidence. */
import React from 'react';
import { FormattedTimestamp } from '@/context/TimestampPreferencesContext';

export const Section: React.FC<{
  title: string;
  testId: string;
  children: React.ReactNode;
}> = ({ title, testId, children }) => (
  <section
    className="rounded border border-border bg-surface-sunken/40 p-3"
    data-testid={testId}
    aria-label={title}
  >
    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-content-subtle">
      {title}
    </h4>
    <dl className="space-y-1 text-sm">{children}</dl>
  </section>
);

export const Field: React.FC<{ label: string; children: React.ReactNode }> = ({
  label,
  children,
}) => (
  <div className="flex flex-wrap gap-x-2">
    <dt className="text-content-subtle">{label}</dt>
    <dd className="text-content">{children}</dd>
  </div>
);

export const Mono: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <span className="font-mono">{children}</span>
);

export const Aside: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <span className="ml-2 text-xs text-content-subtle">{children}</span>
);

export const ObservedAt: React.FC<{ value: string | null | undefined }> = ({ value }) => (
  <Field label="Observed">
    {value ? (
      <FormattedTimestamp value={value} />
    ) : (
      <span className="text-content-muted">Not observed</span>
    )}
  </Field>
);
