import React from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { useRouter } from 'next/router';
import MainLayout from '@/components/MainLayout';
import HelpLink from '@/components/help/HelpLink';
import { PageHeader } from '@/components/ui';
import UpdateOperationRecord from '@/components/packages/UpdateOperationRecord';
import { useAuth } from '@/context/AuthContext';

const UpdateOperationPage = () => {
  const router = useRouter();
  const { isAdmin } = useAuth();
  const id = Number(router.query.id);
  const valid = Number.isInteger(id) && id > 0;

  return (
    <MainLayout>
      <Head>
        <title>Update Operation | Praxis</title>
      </Head>
      <PageHeader
        title={valid ? `Update Operation ${id}` : 'Update Operation'}
        actions={
          <>
            <Link
              href="/package-management/operations"
              className="text-sm text-link hover:text-link-hover"
            >
              All operations
            </Link>
            <HelpLink slug="packages" />
          </>
        }
      />
      {valid ? (
        <UpdateOperationRecord operationId={id} isAdmin={isAdmin} />
      ) : (
        router.isReady && <p className="text-content-muted">No such update operation.</p>
      )}
    </MainLayout>
  );
};

export default UpdateOperationPage;
