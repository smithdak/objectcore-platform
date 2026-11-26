import { QueryClient, useQuery } from '@tanstack/react-query';
import { fetchSnapshot } from './client.js';
import {
  fetchHarnesses,
  fetchProviders,
  fetchRunDetail,
  fetchRuns,
} from './platformClient.js';

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
});

export function useSnapshotQuery() {
  return useQuery({
    queryKey: ['snapshot'],
    queryFn: fetchSnapshot,
  });
}

export function useProvidersQuery() {
  return useQuery({
    queryKey: ['platform', 'providers'],
    queryFn: fetchProviders,
  });
}

export function useHarnessesQuery() {
  return useQuery({
    queryKey: ['platform', 'harnesses'],
    queryFn: fetchHarnesses,
  });
}

export function useRunsQuery() {
  return useQuery({
    queryKey: ['platform', 'runs'],
    queryFn: fetchRuns,
    refetchInterval: (query) => {
      const data = query.state.data;
      return data && data.active_runs > 0 ? 1500 : false;
    },
  });
}

export function useRunDetailQuery(runId: string | null) {
  return useQuery({
    queryKey: ['platform', 'run', runId],
    queryFn: () => fetchRunDetail(runId!),
    enabled: Boolean(runId),
    refetchInterval: (query) => {
      const st = query.state.data?.run?.status;
      return st === 'RUNNING' || st === 'EVALUATING' || st === 'QUEUED' ? 1000 : false;
    },
  });
}
