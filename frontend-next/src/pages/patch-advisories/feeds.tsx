/**
 * Patch advisory feed sources page.
 *
 * Shows each vendor advisory feed, its freshness, and recent refresh runs.
 * Administrators change feed settings; administrators and maintainers can
 * request an immediate refresh. The backend enforces both.
 */
import React from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { ArrowLeft } from 'lucide-react';
import MainLayout from '@/components/MainLayout';
import AdvisoryAssessmentSummary from '@/components/patch-advisories/AdvisoryAssessmentSummary';
import AdvisoryFeedSources from '@/components/patch-advisories/AdvisoryFeedSources';
import { PageHeader } from '@/components/ui';
import { useAuth } from '@/context/AuthContext';

const PatchAdvisoryFeedsPage: React.FC = () => {
  const { isAdmin, canWrite } = useAuth();

  return (
    <MainLayout>
      <Head>
        <title>Advisory feeds - Praxis</title>
      </Head>
      <div className="p-6">
        <div className="mb-3">
          <Link
            href="/patch-advisories/all"
            className="inline-flex items-center gap-1 text-sm text-link hover:text-link-hover"
          >
            <ArrowLeft size={14} /> Back to advisories
          </Link>
        </div>
        <PageHeader
          title="Advisory feeds"
          subtitle="Vendor security advisory sources, how fresh they are, and when they last refreshed. Advisories can also be imported manually, which works without any network access."
        />
        <AdvisoryAssessmentSummary className="mb-4" />
        <AdvisoryFeedSources isAdmin={isAdmin} canSync={canWrite} />
      </div>
    </MainLayout>
  );
};

export default PatchAdvisoryFeedsPage;
