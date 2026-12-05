// @vitest-environment jsdom
/** PRA-407: reboots left by an earlier execution of a plan stay reachable. */
import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import PlanReboots from './PlanReboots';

const fetchMock = vi.fn();
const json = (body: unknown) =>
  new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
const summary = (counts: Record<string, number>) => ({
  row_count: 1,
  state_counts: counts,
  decision_counts: {},
  reconciliation: null,
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('PlanReboots', () => {
  it('offers an earlier execution that queued reboots', async () => {
    fetchMock.mockImplementation(async (url: string) => {
      if (url.endsWith('/update-plans/9/reboots')) {
        return json({
          executions: [
            { execution_id: 5, execution_state: 'succeeded', started_at: '2026-01-02T00:00:00Z', summary: summary({}) },
            { execution_id: 4, execution_state: 'canceled', started_at: '2026-01-01T00:00:00Z', summary: summary({ failed: 1, healthy: 2 }) },
          ],
        });
      }
      if (url.endsWith('/automation')) return new Response('', { status: 503 });
      return json({ execution_id: 5, execution_state: 'succeeded', plan_id: 9, summary: summary({}), rows: [], batch: { state: 'active' } });
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<PlanReboots planId={9} latestExecutionId={5} canWrite reportError={vi.fn()} />);
    const select = await screen.findByLabelText('Reboots of execution');
    expect(select.textContent).toContain('1 unfinished');
    fireEvent.change(select, { target: { value: '4' } });
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([url]) => url === '/api/backend/patch/update-executions/4/reboots')).toBe(true),
    );
  });
});
