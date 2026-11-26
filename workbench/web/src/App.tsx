import { useCallback, useEffect, useRef, useState } from 'react';
import { Outlet, useNavigate, useRouterState } from '@tanstack/react-router';
import { useSelector } from '@tanstack/react-store';
import { AlertTriangle, RefreshCw, ShieldAlert, X } from 'lucide-react';
import {
  resetBreaker,
  setCoord,
  subscribeEvents,
  tripBreaker,
  WorkbenchApiError,
} from './api/client.js';
import type { RunLogEntry } from './api/platformTypes.js';
import { queryClient, useRunsQuery, useSnapshotQuery } from './api/queries.js';
import type { BrlcCoord, WorkbenchSnapshot, WorkbenchViewId } from './api/types.js';
import { AuditLedgerDrawer } from './components/AuditLedgerDrawer.js';
import { CommandPalette } from './components/CommandPalette.js';
import { SidebarRail, WORKBENCH_NAV_ITEMS } from './components/SidebarRail.js';
import { TopTelemetryRibbon } from './components/TopTelemetryRibbon.js';
import {
  appendStreamLog,
  dismissStudioAlert,
  pushStudioAlert,
  studioStore,
} from './store/studioStore.js';

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return (
    tag === 'INPUT' ||
    tag === 'TEXTAREA' ||
    tag === 'SELECT' ||
    target.isContentEditable
  );
}

const VIEW_TO_PATH: Record<WorkbenchViewId, '/' | '/runs' | '/providers' | '/approvals' | '/legacy'> = {
  harnesses: '/',
  runs: '/runs',
  providers: '/providers',
  approvals: '/approvals',
  legacy: '/legacy',
  overview: '/legacy',
  'mission-control': '/approvals',
  'dual-surface': '/legacy',
  migration: '/legacy',
  company: '/legacy',
  extensions: '/legacy',
};

export function AppShell() {
  const navigate = useNavigate();
  const pathname = useRouterState({ select: (s) => s.location.pathname });

  const snapshotQuery = useSnapshotQuery();
  const runsQuery = useRunsQuery();

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  const sseState = useSelector(studioStore, (s) => s.sseState);
  const alert = useSelector(studioStore, (s) => s.alert);
  const workspaceRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    workspaceRef.current?.scrollTo({ top: 0 });
  }, [pathname]);

  useEffect(() => {
    const unsubscribe = subscribeEvents(
      ({ snapshot: nextSnap }) => {
        studioStore.setState((prev) => ({ ...prev, sseState: 'live' }));
        queryClient.setQueryData(['snapshot'], nextSnap);
      },
      (initialSnap) => {
        studioStore.setState((prev) => ({ ...prev, sseState: 'live' }));
        queryClient.setQueryData(['snapshot'], initialSnap);
      },
      () => {
        studioStore.setState((prev) => ({ ...prev, sseState: 'reconnecting' }));
      },
      () => {
        void queryClient.invalidateQueries({ queryKey: ['platform'] });
      },
      (payload) => {
        if (payload.run_id && payload.entry) {
          appendStreamLog(payload.run_id, payload.entry as RunLogEntry);
        }
      },
    );

    return unsubscribe;
  }, []);

  const handleSelectView = useCallback(
    (view: WorkbenchViewId) => {
      const to = VIEW_TO_PATH[view] ?? '/';
      void navigate({ to });
    },
    [navigate],
  );

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }

      if (paletteOpen || isEditableElement(event.target)) return;
      if (event.ctrlKey || event.metaKey || event.altKey) return;

      const matched = WORKBENCH_NAV_ITEMS.find((item) => item.shortcut === event.key);
      if (matched) {
        event.preventDefault();
        void navigate({ to: matched.path });
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [navigate, paletteOpen]);

  const handleSnapshotUpdate = useCallback((next: WorkbenchSnapshot) => {
    queryClient.setQueryData(['snapshot'], next);
  }, []);

  const handleChangeCoord = useCallback(async (coord: BrlcCoord) => {
    setBusy(true);
    try {
      const updated = await setCoord(coord);
      queryClient.setQueryData(['snapshot'], updated);
      pushStudioAlert(
        'info',
        `Switched coordinate to ${coord.brand} · ${coord.region}/${coord.locale} (${coord.channel}).`,
        'BRLC_UPDATED',
      );
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) queryClient.setQueryData(['snapshot'], err.snapshot);
        pushStudioAlert('error', err.message, err.code);
      } else {
        pushStudioAlert(
          'error',
          err instanceof Error ? err.message : 'Failed to switch BRLC coordinate',
        );
      }
    } finally {
      setBusy(false);
    }
  }, []);

  const handleTripBreaker = useCallback(async (reason?: string) => {
    setBusy(true);
    try {
      const updated = await tripBreaker(reason);
      queryClient.setQueryData(['snapshot'], updated);
      void queryClient.invalidateQueries({ queryKey: ['platform', 'runs'] });
      pushStudioAlert('info', 'Global Kill Switch engaged — autonomy clamped to A0 & active runs halted.');
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) queryClient.setQueryData(['snapshot'], err.snapshot);
        pushStudioAlert('error', err.message, err.code);
      } else {
        pushStudioAlert(
          'error',
          err instanceof Error ? err.message : 'Failed to trip kill switch',
        );
      }
    } finally {
      setBusy(false);
    }
  }, []);

  const handleResetBreaker = useCallback(async () => {
    setBusy(true);
    try {
      const updated = await resetBreaker('human');
      queryClient.setQueryData(['snapshot'], updated);
      pushStudioAlert('info', 'Human quorum verified — Kill Switch restored to ARMED_NOMINAL.');
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) queryClient.setQueryData(['snapshot'], err.snapshot);
        pushStudioAlert('error', err.message, err.code);
      } else {
        pushStudioAlert(
          'error',
          err instanceof Error ? err.message : 'Failed to reset kill switch',
        );
      }
    } finally {
      setBusy(false);
    }
  }, []);

  const snapshot = snapshotQuery.data;
  const fatalError = snapshotQuery.error instanceof Error ? snapshotQuery.error.message : null;

  if (!snapshot) {
    return (
      <div
        className="oc-shell"
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: 32,
          backgroundImage:
            'linear-gradient(to right, rgba(255, 255, 255, 0.025) 1px, transparent 1px), linear-gradient(to bottom, rgba(255, 255, 255, 0.025) 1px, transparent 1px)',
          backgroundSize: '32px 32px',
        }}
      >
        <div
          className="oc-card"
          style={{
            width: 480,
            maxWidth: '100%',
            padding: 24,
            display: 'flex',
            flexDirection: 'column',
            gap: 14,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            {fatalError ? (
              <AlertTriangle size={18} style={{ color: 'var(--status-critical)' }} />
            ) : (
              <span className="oc-live-dot" aria-hidden="true" />
            )}
            <span className="oc-heading" style={{ fontSize: 15 }}>
              {fatalError
                ? 'OBJECTCORE RUNTIME UNREACHABLE'
                : 'INITIALIZING OBJECTCORE STUDIO…'}
            </span>
          </div>

          <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            {fatalError ??
              'Booting 26 ObjectCore subsystems, discovering local subscription CLIs, and opening SQLite store.'}
          </p>

          {fatalError ? (
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="oc-btn oc-btn--primary oc-btn--sm"
                onClick={() => void snapshotQuery.refetch()}
              >
                <RefreshCw size={13} />
                Retry Connection
              </button>
            </div>
          ) : null}
        </div>
      </div>
    );
  }

  return (
    <div className="oc-shell">
      <TopTelemetryRibbon
        snapshot={snapshot}
        onSnapshotUpdate={handleSnapshotUpdate}
        onChangeCoord={handleChangeCoord}
        onTripBreaker={handleTripBreaker}
        onResetBreaker={handleResetBreaker}
        onNavigate={handleSelectView}
        busy={busy}
      />

      <div className="oc-shell-body">
        <SidebarRail
          activePath={pathname}
          onSelectPath={(path) => void navigate({ to: path })}
          onOpenCommandPalette={() => setPaletteOpen(true)}
          subsystems={snapshot.subsystems}
          activeRuns={runsQuery.data?.active_runs ?? 0}
        />

        <main ref={workspaceRef} className="oc-workspace" aria-live="polite">
          {alert ? (
            <div
              role="status"
              style={{
                position: 'fixed',
                bottom: 46,
                right: 20,
                zIndex: 90,
                maxWidth: 460,
                display: 'flex',
                alignItems: 'flex-start',
                gap: 10,
                padding: '10px 12px',
                backgroundColor:
                  alert.kind === 'error'
                    ? 'rgba(24, 14, 16, 0.96)'
                    : 'rgba(15, 17, 21, 0.96)',
                border: `1px solid ${
                  alert.kind === 'error'
                    ? 'var(--status-critical-border)'
                    : 'var(--status-info-border)'
                }`,
                borderRadius: 'var(--radius-sm)',
                boxShadow: '0 14px 36px rgba(0,0,0,0.55)',
              }}
            >
              <ShieldAlert
                size={15}
                style={{
                  color:
                    alert.kind === 'error'
                      ? 'var(--status-critical)'
                      : 'var(--status-info)',
                  marginTop: 2,
                  flexShrink: 0,
                }}
              />
              <div style={{ flex: 1, minWidth: 0 }}>
                {alert.code ? (
                  <div
                    className="oc-mono"
                    style={{
                      fontSize: 10.5,
                      fontWeight: 600,
                      color:
                        alert.kind === 'error'
                          ? 'var(--status-critical)'
                          : 'var(--status-info)',
                      marginBottom: 2,
                    }}
                  >
                    {alert.code}
                  </div>
                ) : null}
                <div style={{ fontSize: 12, color: 'var(--text-primary)', lineHeight: 1.4 }}>
                  {alert.message}
                </div>
              </div>
              <button
                type="button"
                className="oc-btn oc-btn--xs oc-btn--ghost"
                onClick={dismissStudioAlert}
                aria-label="Dismiss notification"
              >
                <X size={12} />
              </button>
            </div>
          ) : null}

          <div className="oc-workspace-inner">
            <Outlet />
          </div>

          {sseState === 'reconnecting' ? (
            <div
              className="oc-mono"
              style={{
                position: 'fixed',
                bottom: alert ? 118 : 46,
                right: 16,
                padding: '4px 9px',
                fontSize: 10.5,
                backgroundColor: 'var(--status-caution-dim)',
                border: '1px solid var(--status-caution-border)',
                color: 'var(--status-caution)',
                borderRadius: 'var(--radius-xs)',
                zIndex: 40,
              }}
            >
              SSE STREAM RECONNECTING…
            </div>
          ) : null}
        </main>
      </div>

      <AuditLedgerDrawer events={snapshot.audit_events} />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onSelectView={handleSelectView}
        onSnapshotUpdate={handleSnapshotUpdate}
        breakerState={snapshot.breaker_state}
        currentCoord={snapshot.coord}
      />
    </div>
  );
}

export { AppShell as App };
