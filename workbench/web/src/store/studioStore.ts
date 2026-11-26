import { createStore } from '@tanstack/react-store';
import type { RunLogEntry } from '../api/platformTypes.js';

export interface OperatorAlert {
  id: number;
  kind: 'error' | 'info';
  code?: string;
  message: string;
}

export interface StudioStoreState {
  sseState: 'connecting' | 'live' | 'reconnecting';
  paletteOpen: boolean;
  selectedRunId: string | null;
  compareRunIds: string[];
  logsByRunId: Record<string, RunLogEntry[]>;
  alert: OperatorAlert | null;
}

export const studioStore = createStore<StudioStoreState>({
  sseState: 'connecting',
  paletteOpen: false,
  selectedRunId: null,
  compareRunIds: [],
  logsByRunId: {},
  alert: null,
});

export function pushStudioAlert(kind: 'error' | 'info', message: string, code?: string) {
  const id = Date.now();
  studioStore.setState((prev) => ({
    ...prev,
    alert: { id, kind, code, message },
  }));
  window.setTimeout(() => {
    studioStore.setState((prev) => (prev.alert?.id === id ? { ...prev, alert: null } : prev));
  }, 6000);
}

export function dismissStudioAlert() {
  studioStore.setState((prev) => ({ ...prev, alert: null }));
}

export function appendStreamLog(runId: string, entry: RunLogEntry) {
  studioStore.setState((prev) => {
    const existing = prev.logsByRunId[runId] ?? [];
    if (existing.some((e) => e.id === entry.id)) return prev;
    return {
      ...prev,
      logsByRunId: {
        ...prev.logsByRunId,
        [runId]: [...existing, entry],
      },
    };
  });
}

export function setRunLogsSnapshot(runId: string, logs: RunLogEntry[]) {
  studioStore.setState((prev) => ({
    ...prev,
    logsByRunId: {
      ...prev.logsByRunId,
      [runId]: logs,
    },
  }));
}

export function selectRunId(runId: string | null) {
  studioStore.setState((prev) => ({ ...prev, selectedRunId: runId }));
}

export function toggleCompareRunId(runId: string) {
  studioStore.setState((prev) => {
    const has = prev.compareRunIds.includes(runId);
    const next = has
      ? prev.compareRunIds.filter((x) => x !== runId)
      : [...prev.compareRunIds.slice(-1), runId];
    return { ...prev, compareRunIds: next };
  });
}
