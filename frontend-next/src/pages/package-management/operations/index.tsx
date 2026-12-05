import React, { useCallback, useEffect, useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import MainLayout from '@/components/MainLayout';
import HelpLink from '@/components/help/HelpLink';
import { Button, Card, CardBody, EmptyState, PageHeader } from '@/components/ui';
import PendingSubmissionNotice from '@/components/packages/PendingSubmissionNotice';
import { updateStatusBadge } from '@/components/packages/UpdateGovernance';
import { useFormatTimestamp } from '@/context/TimestampPreferencesContext';
import { fetchUpdateOperations, UpdateOperation } from '@/services/packageService';

const UpdateOperations = () => {
  const formatTimestamp = useFormatTimestamp();
  const [operations, setOperations] = useState<UpdateOperation[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      setOperations(await fetchUpdateOperations());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to list update operations');
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <MainLayout>
      <Head>
        <title>Update Operations | Praxis</title>
      </Head>
      <PageHeader
        title="Update Operations"
        subtitle="Direct and bulk package updates, with their approval, reboot and verification state."
        actions={
          <>
            <Button variant="secondary" onClick={load}>
              Refresh
            </Button>
            <HelpLink slug="packages" />
          </>
        }
      />
      <PendingSubmissionNotice />
      <Card>
        <CardBody>
          {error && (
            <p role="alert" className="text-sm text-danger mb-3">
              {error}
            </p>
          )}
          {operations === null && !error && (
            <p className="text-content-muted">Loading operations...</p>
          )}
          {operations?.length === 0 && (
            <EmptyState
              title="No update operations"
              description="Updates started from the package pages appear here."
            />
          )}
          {operations && operations.length > 0 && (
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-content-muted border-b border-border">
                  <th className="py-2 pr-3">Operation</th>
                  <th className="py-2 pr-3">Requested</th>
                  <th className="py-2 pr-3">By</th>
                  <th className="py-2 pr-3">Hosts</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody>
                {operations.map((operation) => (
                  <tr key={operation.id} className="border-b border-border last:border-b-0">
                    <td className="py-2 pr-3">
                      <Link
                        href={`/package-management/operations/${operation.id}`}
                        className="text-link hover:text-link-hover"
                      >
                        Operation {operation.id}
                      </Link>
                    </td>
                    <td className="py-2 pr-3 text-content-muted">
                      {formatTimestamp(operation.created_at)}
                    </td>
                    <td className="py-2 pr-3 text-content-muted">
                      {operation.requested_username ?? 'unknown'}
                    </td>
                    <td className="py-2 pr-3 text-content">
                      {operation.hosts.map((h) => h.hostname).join(', ')}
                    </td>
                    <td className="py-2">{updateStatusBadge(operation.status)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardBody>
      </Card>
    </MainLayout>
  );
};

export default UpdateOperations;
