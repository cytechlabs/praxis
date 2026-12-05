/**
 * Exact CVE lookup. The address is bookmarkable and shareable; the server
 * rechecks the viewer's fleet scope on every request, so a shared link shows
 * only the hosts the viewer may see. A CVE absent from the catalog is reported
 * apart from one that was assessed and affects no host in scope.
 */
import React from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { useRouter } from 'next/router';
import { ArrowLeft } from 'lucide-react';
import MainLayout from '@/components/MainLayout';
import CveLookupBox from '@/components/patch-findings/CveLookupBox';
import CveResult from '@/components/patch-findings/CveResult';
import { useCveLookup } from '@/components/patch-findings/useCveLookup';
import { LoadingState, PageHeader } from '@/components/ui';
import { useAuth } from '@/context/AuthContext';
import { normalizeCveId } from '@/services/patchFindingService';

export { viewFromQuery } from '@/components/patch-findings/cveLookupView';
export type { FixFilter, LookupView } from '@/components/patch-findings/cveLookupView';

const PAGE_SIZE = 50;

const CveLookupPage: React.FC = () => {
  const router = useRouter();
  const { canWrite } = useAuth();
  const raw = typeof router.query.cveId === 'string' ? router.query.cveId : '';
  const cve = normalizeCveId(raw);
  const viewParam = typeof router.query.view === 'string' ? router.query.view : '';
  const { data, error, view, choose, setOffset, load } = useCveLookup(cve, viewParam, PAGE_SIZE);

  return (
    <MainLayout>
      <Head>
        <title>{cve ?? 'CVE lookup'} - Praxis</title>
      </Head>
      <div className="space-y-5 p-6">
        <Link
          href="/patch-priorities"
          className="inline-flex items-center gap-1 text-sm text-link hover:text-link-hover"
        >
          <ArrowLeft size={14} /> Back to patch priorities
        </Link>
        <PageHeader
          title={cve ?? 'CVE lookup'}
          subtitle={data?.title ?? 'Where this CVE stands across the hosts you can see.'}
          actions={<CveLookupBox initial={cve ?? ''} />}
        />
        {router.isReady && !cve && (
          <p role="alert" className="text-sm text-danger">
            &quot;{raw}&quot; is not a CVE identifier. Use the form CVE-2024-12345.
          </p>
        )}
        {error && (
          <p role="alert" className="text-sm text-danger">
            Could not look up {cve}: {error}
          </p>
        )}
        {cve && !data && !error && <LoadingState />}
        {data && (
          <CveResult
            data={data}
            view={view}
            pageSize={PAGE_SIZE}
            canWrite={canWrite}
            onChoose={choose}
            onOffset={setOffset}
            onReviewed={() => void load()}
          />
        )}
      </div>
    </MainLayout>
  );
};

export default CveLookupPage;
