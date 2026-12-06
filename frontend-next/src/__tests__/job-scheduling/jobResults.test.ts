import { describe, it, expect } from 'vitest';
import { summarizeJobResult, formatJobResultDetail } from '@/utils/jobResults';
import type { JobResultEntry } from '@/services/jobService';

// The API decodes the stored result payload, so the only shapes these helpers
// ever see are a per-system entry array and null.
const decoded: JobResultEntry[] = [
  {
    system_id: 4,
    hostname: 'web-01.test',
    result: {
      status: 'success',
      packages_updated: 12,
      packages_skipped: 0,
      applied_at: '2026-08-01T10:00:00',
    },
  },
  {
    system_id: 9,
    hostname: 'db-01.test',
    result: { status: 'error', message: 'Security update failed: locked dpkg' },
  },
];

describe('summarizeJobResult', () => {
  it('counts only successful hosts as updated and names failures', () => {
    expect(summarizeJobResult(decoded, 'security_update')).toBe(
      '1 of 2 systems updated, 1 failed'
    );
  });

  it('words a fully successful run by what the job did', () => {
    const ok = (id: number): JobResultEntry => ({
      system_id: id,
      hostname: `h${id}.test`,
      result: { status: 'success' },
    });
    expect(summarizeJobResult([ok(1), ok(2)], 'update')).toBe('2 systems updated');
    expect(summarizeJobResult([ok(1), ok(2)], 'package_scan')).toBe('2 systems scanned');
    expect(summarizeJobResult([ok(1), ok(2)], 'audit')).toBe('2 systems scanned');
    expect(summarizeJobResult([ok(1)])).toBe('1 systems succeeded');
  });

  it('counts a legacy busy host once, as skipped', () => {
    const busy: JobResultEntry = {
      system_id: 3,
      hostname: 'h3.test',
      result: { status: 'already_running', message: 'A package operation is already running' },
    };
    expect(summarizeJobResult([decoded[0], busy], 'update')).toBe('1 of 2 systems updated, 1 skipped');
  });

  it('says how many hosts were updated when some were skipped or not run', () => {
    const entry = (id: number, status: string): JobResultEntry => ({
      system_id: id,
      hostname: `h${id}.test`,
      result: { status },
    });
    expect(
      summarizeJobResult([entry(1, 'success'), entry(2, 'skipped'), entry(3, 'maintenance_skipped')], 'update')
    ).toBe('1 of 3 systems updated, 2 skipped');
    expect(summarizeJobResult([entry(1, 'skipped'), entry(2, 'skipped')], 'update')).toBe(
      '0 of 2 systems updated, 2 skipped'
    );
    expect(summarizeJobResult([entry(1, 'success'), entry(2, 'cancelled')], 'update')).toBe(
      '1 of 2 systems updated, 1 not run'
    );
    // A pre-upgrade cancelled-before-start host is not a busy skip.
    const legacyCancel: JobResultEntry = {
      system_id: 5,
      hostname: 'h5.test',
      result: { status: 'skipped', message: 'Cancelled before execution' },
    };
    expect(summarizeJobResult([entry(1, 'success'), legacyCancel], 'update')).toBe(
      '1 of 2 systems updated, 1 not run'
    );
  });

  it('renders a dash for a run with no recorded result', () => {
    expect(summarizeJobResult(null)).toBe('-');
  });

  it('reports zero for a run that recorded an empty entry list', () => {
    expect(summarizeJobResult([], 'update')).toBe('0 systems updated');
  });
});

describe('formatJobResultDetail', () => {
  it('pretty-prints the decoded entries, preserving per-system detail', () => {
    const detail = formatJobResultDetail(decoded);
    expect(detail).not.toBeNull();
    expect(JSON.parse(detail as string)).toEqual(decoded);
    // Indented, so the expanded detail block stays readable.
    expect(detail).toContain('\n  {');
    expect(detail).toContain('"hostname": "db-01.test"');
    expect(detail).toContain('locked dpkg');
  });

  it('returns null for a run with no recorded result', () => {
    expect(formatJobResultDetail(null)).toBeNull();
  });
});
