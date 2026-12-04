// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import PendingSubmissionNotice from './PendingSubmissionNotice';
import { findUpdateOperation } from '@/services/packageService';
import { pendingSubmissions, rememberSubmission } from '@/utils/pendingSubmission';

vi.mock('@/services/packageService', () => ({ findUpdateOperation: vi.fn() }));

const mockFind = findUpdateOperation as unknown as ReturnType<typeof vi.fn>;

beforeEach(() => {
  mockFind.mockReset();
  window.sessionStorage.clear();
});
afterEach(cleanup);

describe('PendingSubmissionNotice', () => {
  it('restores the operation of a confirmation whose answer never arrived', async () => {
    rememberSubmission('key-0001', 'Update openssl');
    mockFind.mockResolvedValue({ id: 12 });

    render(<PendingSubmissionNotice />);

    const link = await screen.findByRole('link', { name: 'accepted as operation 12' });
    expect(link.getAttribute('href')).toBe('/package-management/operations/12');
    expect(mockFind).toHaveBeenCalledWith('key-0001');
    fireEvent.click(link);
    expect(pendingSubmissions()).toEqual([]);
  });

  it('can look again when nothing is recorded yet, and be dismissed', async () => {
    rememberSubmission('key-0002', 'Update curl');
    mockFind.mockResolvedValueOnce(null).mockResolvedValue({ id: 13 });

    render(<PendingSubmissionNotice />);

    await screen.findByText(/no operation is recorded for this confirmation/);
    fireEvent.click(screen.getByRole('button', { name: 'Check again' }));
    await screen.findByRole('link', { name: 'accepted as operation 13' });
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));
    expect(screen.queryByRole('link')).toBeNull();
    expect(pendingSubmissions()).toEqual([]);
  });

  it('shows nothing when every confirmation was answered', () => {
    const { container } = render(<PendingSubmissionNotice />);
    expect(container.firstChild).toBeNull();
    expect(mockFind).not.toHaveBeenCalled();
  });
});
