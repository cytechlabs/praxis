/** Exact CVE ID lookup. Validates the identifier, then opens its bookmarkable page. */
import React, { useState } from 'react';
import { useRouter } from 'next/router';
import { Button } from '@/components/ui';
import { normalizeCveId } from '@/services/patchFindingService';

const CveLookupBox: React.FC<{ initial?: string }> = ({ initial = '' }) => {
  const router = useRouter();
  const [value, setValue] = useState(initial);
  const [error, setError] = useState<string | null>(null);

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    const cve = normalizeCveId(value);
    if (!cve) {
      setError('Enter a full CVE identifier such as CVE-2024-12345.');
      return;
    }
    setError(null);
    void router.push(`/patch-priorities/cve/${cve}`);
  };

  return (
    <form onSubmit={submit} className="flex items-start gap-2" role="search" aria-label="CVE lookup">
      <div>
        <label className="sr-only" htmlFor="cve-lookup">
          CVE identifier
        </label>
        <input
          id="cve-lookup"
          className="w-56 rounded border border-border bg-surface px-2 py-1.5 font-mono text-sm text-content"
          placeholder="CVE-2024-12345"
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        {error && (
          <p role="alert" className="mt-1 text-xs text-danger">
            {error}
          </p>
        )}
      </div>
      <Button type="submit" size="sm">
        Look up
      </Button>
    </form>
  );
};

export default CveLookupBox;
