/** Badge tones for the states of an update execution and of its hosts. */
import { type ExecutionHostState, type ExecutionState } from '@/services/patchExecutionService';

export const EXECUTION_STATE_BADGE: Record<
  ExecutionState,
  'success' | 'warning' | 'danger' | 'info' | 'neutral'
> = {
  pending: 'neutral',
  running: 'info',
  paused: 'warning',
  succeeded: 'success',
  failed: 'danger',
  canceled: 'neutral',
};

export const EXECUTION_HOST_STATE_BADGE: Record<
  ExecutionHostState,
  'success' | 'warning' | 'danger' | 'info' | 'neutral'
> = {
  pending: 'neutral',
  running: 'info',
  succeeded: 'success',
  failed: 'danger',
  skipped: 'warning',
  paused: 'warning',
  canceled: 'neutral',
};
