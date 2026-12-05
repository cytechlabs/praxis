// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import FindingsTable from './FindingsTable';
import { finding, potential } from './fixtures';

vi.mock('@/components/patch-findings/FindingDetail', () => ({ default: () => <div data-testid="detail" /> }));

const headings = () => screen.getAllByRole('columnheader').map((th) => th.textContent);

afterEach(cleanup);

describe('FindingsTable', () => {
  it('ranks from the first rank and shows the host column', () => {
    render(<FindingsTable findings={[finding()]} firstRank={51} canReview={false} />);
    expect(headings()).toEqual(['#', 'Priority', 'CVE', 'Host', 'Package', 'Verdict', 'Next action']);
    expect(screen.getByTestId(`finding-${finding().id}`).textContent?.startsWith('51')).toBe(true);
  });

  it('can omit the host column and leaves an unranked finding unnumbered', () => {
    const unranked = potential({ priority: null, cve_id: null });
    render(<FindingsTable findings={[unranked]} canReview={false} showHost={false} />);
    expect(headings()).toEqual(['#', 'Priority', 'CVE', 'Package', 'Verdict', 'Next action']);
    expect(screen.getByTestId(`finding-${unranked.id}`).textContent).toContain('-not ranked');
    const toggle = screen.getByRole('button', { name: /evidence for/ });
    fireEvent.click(toggle);
    expect(screen.getByTestId('detail')).toBeTruthy();
    fireEvent.click(toggle);
    expect(screen.queryByTestId('detail')).toBeNull();
  });
});
