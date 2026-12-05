/** Manual import of a published feed document; it works offline. */
import React, { useState } from 'react';
import { type FeedSource, type FeedSourceKind, importFeedDocument } from '@/services/patchAdvisoryService';
import { errorText, RECORD_NOUNS } from './feedFormat';

function readFileText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () => reject(new Error('The file could not be read.'));
    reader.readAsText(file);
  });
}

/** What an import accepts, shown beside the control. */
const IMPORT_HINTS: Partial<Record<FeedSourceKind, string>> = {
  cisa_kev:
    'Import the catalog file as CISA publishes it (known_exploited_vulnerabilities.json). Works offline.',
  cve_list_v5:
    'Import CVE Record Format 5 JSON: one record, a list of records, or an object with a records list. Works offline.',
};

function useFeedImport(source: FeedSource, onSynced: () => void) {
  const nouns = RECORD_NOUNS[source.source_kind];
  const [importing, setImporting] = useState(false);
  const [importNote, setImportNote] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  const importFile = async (file: File | undefined) => {
    if (!file) return;
    setImporting(true);
    setImportNote(null);
    setImportError(null);
    try {
      const result = await importFeedDocument(
        source.source_kind,
        await readFileText(file),
      );
      setImportNote(
        `Imported: ${result.imported} new, ${result.refreshed} updated, ${result.unchanged} unchanged, ${result.withdrawn} ${nouns.withdrawn}${result.errors ? `, ${result.errors} unusable` : ''}.`,
      );
      onSynced();
    } catch (e) {
      setImportError(errorText(e));
    } finally {
      setImporting(false);
    }
  };

  return { importing, importNote, importError, importFile };
}

const ImportOutcome: React.FC<{ note: string | null; error: string | null }> = ({
  note: importNote,
  error: importError,
}) => (
  <>
    {importNote && (
      <p role="status" className="mt-1 text-xs text-content">
        {importNote}
      </p>
    )}
    {importError && (
      <p role="alert" className="mt-1 text-xs text-danger">
        {importError}
      </p>
    )}
  </>
);

const FeedImportControl: React.FC<{
  source: FeedSource;
  controlId: string;
  onSynced: () => void;
  /** The control is not offered when false; any import in progress is kept. */
  offered: boolean;
}> = ({ source, controlId, onSynced, offered }) => {
  const { importing, importNote, importError, importFile } = useFeedImport(source, onSynced);
  if (!offered) return null;
  return (
    <div className="mt-4" data-testid={`${controlId}-import`}>
      <label
        htmlFor={`${controlId}-import-file`}
        className="block text-xs font-medium uppercase tracking-wider text-content-muted"
      >
        Import from file
      </label>
      <input
        id={`${controlId}-import-file`}
        type="file"
        accept=".json,application/json"
        disabled={importing}
        className="mt-1 block text-sm text-content"
        onChange={(e) => {
          const file = e.target.files?.[0];
          e.target.value = '';
          void importFile(file);
        }}
      />
      <p className="mt-1 text-xs text-content-subtle">
        {IMPORT_HINTS[source.source_kind]}
      </p>
      <ImportOutcome note={importNote} error={importError} />
    </div>
  );
};

export default FeedImportControl;
