/** Pure formatting and validation shared by the advisory feed views. */
import { humanizeLabel } from '@/utils/humanize';
import {
  FEED_INTERVAL_MAX_HOURS,
  FEED_INTERVAL_MIN_HOURS,
  type FeedSourceKind,
} from '@/services/patchAdvisoryService';

const ERROR_PREVIEW_CHARS = 300;
const COVERAGE_ENTRY_LIMIT = 6;
const INTERVAL_PRESETS = [1, 2, 3, 4, 6, 8, 12, 24, 48, 72, 168];
const RELEASE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const MAX_RELEASES = 50;

export function intervalLabel(hours: number): string {
  if (hours === 1) return 'Every hour';
  if (hours % 168 === 0) return hours === 168 ? 'Every week' : `Every ${hours / 168} weeks`;
  if (hours % 24 === 0) return hours === 24 ? 'Every day' : `Every ${hours / 24} days`;
  return `Every ${hours} hours`;
}

export function intervalOptions(current: number): number[] {
  const all = new Set(INTERVAL_PRESETS);
  if (current >= FEED_INTERVAL_MIN_HOURS && current <= FEED_INTERVAL_MAX_HOURS) {
    all.add(current);
  }
  return Array.from(all).sort((a, b) => a - b);
}

/** Split a comma or whitespace separated release list, dropping duplicates. */
export function parseReleases(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of text.split(/[\s,]+/)) {
    const value = part.trim();
    if (value && !seen.has(value)) {
      seen.add(value);
      out.push(value);
    }
  }
  return out;
}

/** Returns a plain-language problem with the release list, or null when valid. */
export function releaseProblem(releases: string[]): string | null {
  if (releases.length > MAX_RELEASES) {
    return `At most ${MAX_RELEASES} releases can be listed.`;
  }
  const bad = releases.filter((r) => !RELEASE_PATTERN.test(r));
  if (bad.length > 0) {
    return `Not a valid release name: ${bad.slice(0, 3).join(', ')}. Use letters, digits, dots, dashes, and plus signs.`;
  }
  return null;
}

export function bounded(text: string, max = ERROR_PREVIEW_CHARS): string {
  return text.length > max ? `${text.slice(0, max).trimEnd()}...` : text;
}

export function coverageEntries(
  coverage: Record<string, unknown> | null,
): Array<[string, string]> {
  if (!coverage) return [];
  return Object.entries(coverage)
    .slice(0, COVERAGE_ENTRY_LIMIT)
    .map(([key, value]) => {
      let text: string;
      if (value === null || value === undefined) text = '-';
      else if (Array.isArray(value)) text = value.map(String).join(', ');
      else if (typeof value === 'object') text = JSON.stringify(value);
      else text = String(value);
      return [humanizeLabel(key), bounded(text, 80)];
    });
}

export const errorText = (e: unknown): string =>
  e instanceof Error ? e.message : String(e);

/** What a source's records are called, and what leaving the source is called. */
export const RECORD_NOUNS: Record<
  FeedSourceKind,
  { records: string; withdrawn: string }
> = {
  ubuntu_usn: { records: 'Advisories', withdrawn: 'withdrawn' },
  debian_security: { records: 'Advisories', withdrawn: 'withdrawn' },
  redhat_updateinfo: { records: 'Advisories', withdrawn: 'withdrawn' },
  cisa_kev: { records: 'Listings', withdrawn: 'delisted' },
  cve_list_v5: { records: 'Records', withdrawn: 'rejected' },
};
