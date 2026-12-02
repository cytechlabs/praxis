/**
 * "Why is this waiting?" for one host finding.
 *
 * Shows the backend's current decision: what blocks the work, whether it
 * resumes by itself, the plan, approval, ring and canary position, the
 * maintenance window and the next permitted action. Nothing is computed here.
 */
import React, { useState } from 'react';
import Link from 'next/link';
import { Badge, Button } from '@/components/ui';
import {
  getWaiting,
  RESUME_LABELS,
  type WaitingDetail,
} from '@/services/patchRemediationService';

interface Props {
  systemId: number;
  findingKey: string;
  packageName: string;
  arch?: string;
}

const WhyWaiting: React.FC<Props> = ({ systemId, findingKey, packageName, arch }) => {
  const [detail, setDetail] = useState<WaitingDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);

  const toggle = async () => {
    if (open) {
      setOpen(false);
      return;
    }
    setOpen(true);
    setLoading(true);
    try {
      setDetail(
        await getWaiting({
          system_id: systemId,
          finding_key: findingKey,
          package: packageName,
          arch: arch ?? '',
        }),
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load the waiting detail');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="mt-2">
      <Button size="sm" variant="secondary" aria-expanded={open} onClick={() => void toggle()}>
        Why is this waiting?
      </Button>
      {open && (
        <div className="mt-2 rounded-md border border-border-subtle p-3" data-testid="why-waiting">
          {loading && <p className="text-content-muted">Loading...</p>}
          {error && (
            <p role="alert" className="text-danger-fg">
              {error}
            </p>
          )}
          {detail && (
            <dl className="space-y-1">
              <div>
                <dt className="inline text-content-subtle">Blocking condition: </dt>
                <dd className="inline text-content" data-testid="waiting-condition">
                  {detail.blocking_condition}
                </dd>
              </div>
              <div>
                <dt className="inline text-content-subtle">Resumes: </dt>
                <dd className="inline">
                  <Badge variant={detail.resume === 'automatic' ? 'info' : 'warning'}>
                    {RESUME_LABELS[detail.resume]}
                  </Badge>
                </dd>
              </div>
              <div>
                <dt className="inline text-content-subtle">Next action: </dt>
                <dd className="inline text-content" data-testid="waiting-next">
                  {detail.next_action.label}
                </dd>
              </div>
              {detail.plan && (
                <div>
                  <dt className="inline text-content-subtle">Plan: </dt>
                  <dd className="inline">
                    <Link href={detail.plan.link} className="text-accent-fg underline">
                      {detail.plan.name}
                    </Link>{' '}
                    ({detail.plan.state})
                  </dd>
                </div>
              )}
              {detail.ring && detail.ring.ring && (
                <div>
                  <dt className="inline text-content-subtle">Ring: </dt>
                  <dd className="inline text-content">
                    {detail.ring.ring}, wave {detail.ring.wave_index ?? 0}
                  </dd>
                </div>
              )}
              {detail.window && (
                <div>
                  <dt className="inline text-content-subtle">Maintenance window: </dt>
                  <dd className="inline text-content" data-testid="waiting-window">
                    {detail.window.message}
                    {detail.window.next_open_at
                      ? ` Next opens ${detail.window.next_open_at} (${detail.window.timezone}).`
                      : ''}
                  </dd>
                </div>
              )}
              {detail.scheduled_execution && (
                <div>
                  <dt className="inline text-content-subtle">Scheduled start: </dt>
                  <dd className="inline text-content">
                    {detail.scheduled_execution.scheduled_start_at} (
                    {detail.scheduled_execution.timezone})
                  </dd>
                </div>
              )}
            </dl>
          )}
        </div>
      )}
    </div>
  );
};

export default WhyWaiting;
