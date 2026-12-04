import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { Button, Modal } from '@/components/ui';
import { useFormatTimestamp } from '@/context/TimestampPreferencesContext';
import {
  findUpdateOperation,
  previewUpdates,
  UpdatePreview,
  UpdatePreviewHost,
  UpdateRequestError,
  UpdateRequestSpec,
  UpdateSubmitOptions,
  wasRefused,
} from '@/services/packageService';
import { forgetSubmission, rememberSubmission } from '@/utils/pendingSubmission';
import { GovernanceFacts, UpdatePackageList, updateStatusBadge } from './UpdateGovernance';

const DISPOSITION_TEXT: Record<string, string> = {
  immediate: 'Runs as soon as you confirm.',
  approval_required: 'Waits for approval before anything is sent to the host.',
  waiting_window: 'Queued until the maintenance window opens.',
  waiting_wave: 'Queued behind earlier hosts in this request.',
  blocked: 'Will not be updated.',
  no_changes: 'Nothing to update.',
  already_in_progress: 'Already covered by an open update.',
};

const ACTIONABLE = ['immediate', 'approval_required', 'waiting_window', 'waiting_wave'];

export function confirmLabelFor(hosts: UpdatePreviewHost[]): string {
  const actionable = hosts.filter((h) => ACTIONABLE.includes(h.disposition));
  if (actionable.some((h) => h.disposition === 'immediate')) return 'Update now';
  if (actionable.some((h) => h.disposition === 'approval_required')) return 'Submit for approval';
  if (actionable.length > 0) return 'Queue update';
  return 'Nothing to submit';
}

/** A random key that makes a repeated submission of one confirmation harmless. */
export function newRequestKey(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

interface UpdatePreviewDialogProps {
  /** The update being confirmed, or null when the dialog is closed. */
  spec: UpdateRequestSpec | null;
  title: string;
  onClose: () => void;
  /** Submit the previewed update. A rejection keeps the dialog open. */
  onConfirm: (options: UpdateSubmitOptions) => Promise<void>;
}

const UpdatePreviewDialog: React.FC<UpdatePreviewDialogProps> = ({
  spec,
  title,
  onClose,
  onConfirm,
}) => {
  const formatTimestamp = useFormatTimestamp();
  const [preview, setPreview] = useState<UpdatePreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [recovered, setRecovered] = useState<number | null>(null);
  const requestKey = useRef('');
  const generation = useRef(0);

  const load = useCallback(async (target: UpdateRequestSpec) => {
    const current = ++generation.current;
    setPreview(null);
    setError(null);
    setNotice(null);
    setRecovered(null);
    try {
      const result = await previewUpdates(target);
      if (current === generation.current) setPreview(result);
    } catch (err) {
      if (current === generation.current) {
        setError(err instanceof Error ? err.message : 'Failed to preview the update');
      }
    }
  }, []);

  useEffect(() => {
    if (!spec) {
      generation.current += 1;
      return;
    }
    requestKey.current = newRequestKey();
    setSubmitting(false);
    load(spec);
  }, [spec, load]);

  /** The operation a confirmation created when its answer did not arrive. */
  const recover = async (key: string): Promise<boolean> => {
    try {
      const operation = await findUpdateOperation(key);
      if (!operation) return false;
      forgetSubmission(key);
      setRecovered(operation.id);
      return true;
    } catch {
      return false;
    }
  };

  const confirm = async () => {
    if (!preview || submitting) return;
    setSubmitting(true);
    setError(null);
    const key = requestKey.current;
    rememberSubmission(key, title);
    try {
      await onConfirm({
        previewDigest: preview.preview_digest,
        requestKey: key,
        securityOnly: spec?.securityOnly,
      });
      forgetSubmission(key);
    } catch (err) {
      if (err instanceof UpdateRequestError && err.code === 'preview_stale' && err.preview) {
        forgetSubmission(key);
        setPreview(err.preview);
        setNotice('The hosts or policy changed since this preview. Review it again before confirming.');
      } else if (wasRefused(err)) {
        forgetSubmission(key);
        setError(err instanceof Error ? err.message : 'Failed to submit the update');
      } else if (!(await recover(key))) {
        const reason = err instanceof Error ? err.message : 'Failed to submit the update';
        setError(
          `${reason}. No answer confirmed this update. Confirming again here cannot start it twice.`,
        );
      }
    } finally {
      setSubmitting(false);
    }
  };

  const actionable = preview?.hosts.some((h) => ACTIONABLE.includes(h.disposition)) ?? false;

  return (
    <Modal open={spec !== null} onClose={onClose} title={title} maxWidth="max-w-3xl">
      <div className="max-h-[65vh] overflow-y-auto space-y-4">
        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}
        {notice && (
          <p role="status" className="text-sm text-warning">
            {notice}
          </p>
        )}
        {recovered !== null && (
          <p role="status" className="text-sm text-content">
            The answer was lost, but the update was accepted.{' '}
            <Link
              href={`/package-management/operations/${recovered}`}
              className="text-link hover:text-link-hover"
            >
              View operation {recovered}
            </Link>
          </p>
        )}
        {!preview && !error && <p className="text-sm text-content-muted">Preparing the preview...</p>}
        {preview && preview.hosts.length > 1 && (
          <p className="text-sm text-content-muted">
            {preview.hosts.length} hosts. At most {preview.request.max_parallel} are updated at the same time.
          </p>
        )}
        {preview?.hosts.map((host) => (
          <section
            key={host.system_id}
            aria-label={host.hostname}
            className="border border-border rounded-lg p-3 space-y-3"
          >
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-semibold text-content">{host.hostname}</h3>
              {updateStatusBadge(host.disposition)}
              <span className="text-sm text-content-muted">{DISPOSITION_TEXT[host.disposition]}</span>
            </div>
            {host.message && <p className="text-sm text-content">{host.message}</p>}
            {host.security_only && (
              <p className="text-sm text-content-muted">
                Limited to updates classified as security updates. The classification is checked
                again before anything is sent.
              </p>
            )}
            <UpdatePackageList packages={host.packages} />
            {ACTIONABLE.includes(host.disposition) && (
              <GovernanceFacts
                policy={host.policy}
                approvalRequired={host.approval_required}
                maintenanceWindow={host.maintenance_window}
                rebootWindow={host.reboot_window}
                reboot={host.reboot}
                formatTimestamp={formatTimestamp}
              />
            )}
          </section>
        ))}
      </div>
      <div className="flex justify-end gap-3 mt-5">
        <Button variant="ghost" onClick={onClose} disabled={submitting}>
          {recovered === null ? 'Cancel' : 'Close'}
        </Button>
        {error && !preview && spec && (
          <Button variant="secondary" onClick={() => load(spec)}>
            Retry preview
          </Button>
        )}
        <Button
          variant="primary"
          onClick={confirm}
          loading={submitting}
          disabled={!actionable || submitting || recovered !== null}
        >
          {preview ? confirmLabelFor(preview.hosts) : 'Confirm'}
        </Button>
      </div>
    </Modal>
  );
};

export default UpdatePreviewDialog;
