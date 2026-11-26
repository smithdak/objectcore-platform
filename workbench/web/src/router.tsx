import {
  createRootRoute,
  createRoute,
  createRouter,
} from '@tanstack/react-router';
import { AppShell } from './App.js';
import { queryClient, useSnapshotQuery } from './api/queries.js';
import type { WorkbenchSnapshot } from './api/types.js';
import { ApprovalsSafetyView } from './views/platform/ApprovalsSafetyView.js';
import { HarnessesView } from './views/platform/HarnessesView.js';
import { LegacyModulesView } from './views/platform/LegacyModulesView.js';
import { ProvidersPluginsView } from './views/platform/ProvidersPluginsView.js';
import { RunsEvalsView } from './views/platform/RunsEvalsView.js';

function ApprovalsRouteComponent() {
  const { data: snapshot } = useSnapshotQuery();
  if (!snapshot) return null;
  return (
    <ApprovalsSafetyView
      snapshot={snapshot}
      onSnapshotUpdate={(next: WorkbenchSnapshot) => queryClient.setQueryData(['snapshot'], next)}
    />
  );
}

function LegacyRouteComponent() {
  const { data: snapshot } = useSnapshotQuery();
  if (!snapshot) return null;
  return (
    <LegacyModulesView
      snapshot={snapshot}
      onSnapshotUpdate={(next: WorkbenchSnapshot) => queryClient.setQueryData(['snapshot'], next)}
    />
  );
}

const rootRoute = createRootRoute({
  component: AppShell,
});

const harnessesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  component: HarnessesView,
});

const runsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/runs',
  component: RunsEvalsView,
});

const providersRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/providers',
  component: ProvidersPluginsView,
});

const approvalsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/approvals',
  component: ApprovalsRouteComponent,
});

const legacyRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/legacy',
  component: LegacyRouteComponent,
});

const routeTree = rootRoute.addChildren([
  harnessesRoute,
  runsRoute,
  providersRoute,
  approvalsRoute,
  legacyRoute,
]);

export const router = createRouter({
  routeTree,
});

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router;
  }
}
