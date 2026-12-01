/**
 * Repository updates page: candidates from trusted third-party repositories,
 * with their origin, freshness, holds and the mappings that qualify them.
 */
import React from 'react';
import Head from 'next/head';
import MainLayout from '@/components/MainLayout';
import RepositoryUpdates from '@/components/packages/RepositoryUpdates';
import { PageHeader } from '@/components/ui';
import { useAuth } from '@/context/AuthContext';

const ThirdPartyUpdatesPage: React.FC = () => {
  const { isAdmin } = useAuth();
  return (
    <MainLayout>
      <Head>
        <title>Repository updates - Praxis</title>
      </Head>
      <div className="p-6">
        <PageHeader
          title="Repository updates"
          subtitle="Updates offered by trusted third-party repositories. A candidate is shown as an update only; no fix is claimed without a vendor record. Administrators decide which repositories are trusted."
        />
        <RepositoryUpdates isAdmin={isAdmin} />
      </div>
    </MainLayout>
  );
};

export default ThirdPartyUpdatesPage;
