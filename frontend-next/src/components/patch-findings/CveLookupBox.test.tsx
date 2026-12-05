// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import CveLookupBox from './CveLookupBox';

const push = vi.hoisted(() => vi.fn());
vi.mock('next/router', () => ({ useRouter: () => ({ push }) }));

const submit = (value: string) => {
  fireEvent.change(screen.getByLabelText('CVE identifier'), { target: { value } });
  fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
};

/** A navigation that stays pending until the test settles it. */
const holdNextPush = () => {
  let resolve: (opened: boolean) => void = () => undefined;
  let reject: (reason: Error) => void = () => undefined;
  push.mockReturnValueOnce(
    new Promise<boolean>((res, rej) => {
      resolve = res;
      reject = rej;
    }),
  );
  return {
    open: () =>
      act(() => {
        resolve(true);
        return Promise.resolve();
      }),
    fail: () =>
      act(() => {
        reject(new Error('route failed to load'));
        return Promise.resolve();
      }),
  };
};

const alertText = () => screen.queryByRole('alert')?.textContent ?? null;

beforeEach(() => {
  push.mockReset();
  push.mockResolvedValue(true);
});
afterEach(cleanup);

describe('CveLookupBox', () => {
  it('opens the page of a normalized identifier', () => {
    render(<CveLookupBox />);
    submit('  cve-2024-12345 ');
    expect(push).toHaveBeenCalledWith('/patch-priorities/cve/CVE-2024-12345');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('explains an invalid identifier without navigating', () => {
    render(<CveLookupBox />);
    submit('openssl');
    expect(screen.getByRole('alert').textContent).toContain('Enter a full CVE identifier');
    expect(push).not.toHaveBeenCalled();
  });

  it('says so when the page cannot be opened, and clears it on the next try', async () => {
    push.mockRejectedValueOnce(new Error('route failed to load'));
    render(<CveLookupBox />);
    submit('CVE-2024-12345');
    await waitFor(() =>
      expect(screen.getByRole('alert').textContent).toBe(
        'Could not open the page for CVE-2024-12345. Try again.',
      ),
    );
    submit('CVE-2024-12345');
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
    expect(push).toHaveBeenCalledTimes(2);
  });

  it('keeps the invalid-input message when an earlier navigation then fails', async () => {
    const first = holdNextPush();
    render(<CveLookupBox />);
    submit('CVE-2024-11111');
    submit('openssl');
    await first.fail();
    expect(alertText()).toBe('Enter a full CVE identifier such as CVE-2024-12345.');
    expect(push).toHaveBeenCalledTimes(1);
  });

  it('ignores an earlier failure while a newer navigation is pending', async () => {
    const first = holdNextPush();
    const second = holdNextPush();
    render(<CveLookupBox />);
    submit('CVE-2024-11111');
    submit('CVE-2024-22222');
    await first.fail();
    expect(alertText()).toBeNull();
    await second.fail();
    expect(alertText()).toBe('Could not open the page for CVE-2024-22222. Try again.');
  });

  it('ignores an earlier failure after a newer navigation has opened', async () => {
    const first = holdNextPush();
    const second = holdNextPush();
    render(<CveLookupBox />);
    submit('CVE-2024-11111');
    submit('CVE-2024-22222');
    await second.open();
    await first.fail();
    expect(alertText()).toBeNull();
  });

  it('keeps the newer failure when the older navigation fails after it', async () => {
    const first = holdNextPush();
    const second = holdNextPush();
    render(<CveLookupBox />);
    submit('CVE-2024-11111');
    submit('CVE-2024-22222');
    await second.fail();
    await first.fail();
    expect(alertText()).toBe('Could not open the page for CVE-2024-22222. Try again.');
  });
});
