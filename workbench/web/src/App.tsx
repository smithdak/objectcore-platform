import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, RefreshCw, ShieldAlert, X } from 'lucide-react';
import {
  fetchSnapshot,
  resetBreaker,
  setCoord,
  subscribeEvents,
  tripBreaker,
  WorkbenchApiError,
} from './api/client.js';
import type { BrlcCoord, WorkbenchSnapshot, WorkbenchViewId } from './api/types.js';
import { AuditLedgerDrawer } from './components/AuditLedgerDrawer.js';
import { CommandPalette } from './components/CommandPalette.js';
import { SidebarRail, WORKBENCH_NAV_ITEMS } from './components/SidebarRail.js';
import { TopTelemetryRibbon } from './components/TopTelemetryRibbon.js';
import { CommandOverviewView } from './views/command/CommandOverviewView.js';
import { CompanyTeamsView } from './views/company/CompanyTeamsView.js';
import { DualSurfaceView } from './views/dual-surface/DualSurfaceView.js';
import { ExtensionHotSwapView } from './views/extensions/ExtensionHotSwapView.js';
import { MigrationWorkbenchView } from './views/migration/MigrationWorkbenchView.js';
import { MissionControlView } from './views/mission-control/MissionControlView.js';

interface OperatorAlert {
  id: number;
  kind: 'error' | 'info';
  code?: string;
  message: string;
}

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

export function App() {
  const [snapshot, setSnapshot] = useState<WorkbenchSnapshot | null>(null);
  const [activeView, setActiveView] = useState<WorkbenchViewId>('overview');
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [fatalError, setFatalError] = useState<string | null>(null);
  const [sseState, setSseState] = useState<'connecting' | 'live' | 'reconnecting'>('connecting');
  const [showSpecs, setShowSpecs] = useState(false);
  const [alert, setAlert] = useState<OperatorAlert | null>(null);
  const workspaceRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    workspaceRef.current?.scrollTo({ top: 0 });
  }, [activeView]);

  const pushAlert = useCallback((kind: 'error' | 'info', message: string, code?: string) => {
    setAlert({ id: Date.now(), kind, code, message });
  }, []);

  useEffect(() => {
    if (!alert) return;
    const timer = window.setTimeout(() => {
      setAlert((prev) => (prev?.id === alert.id ? null : prev));
    }, 6000);
    return () => window.clearTimeout(timer);
  }, [alert]);

  const loadInitialSnapshot = useCallback(async () => {
    try {
      setFatalError(null);
      const initial = await fetchSnapshot();
      setSnapshot(initial);
    } catch (err) {
      setFatalError(
        err instanceof Error
          ? err.message
          : 'Unable to reach ObjectCore Workbench runtime server.',
      );
    }
  }, []);

  useEffect(() => {
    void loadInitialSnapshot();

    const unsubscribe = subscribeEvents(
      ({ snapshot: nextSnap }) => {
        setSseState('live');
        setSnapshot(nextSnap);
      },
      (initialSnap) => {
        setSseState('live');
        setSnapshot(initialSnap);
      },
      () => {
        setSseState('reconnecting');
      },
    );

    return unsubscribe;
  }, [loadInitialSnapshot]);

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
        setActiveView(matched.id);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [paletteOpen]);

  const handleSnapshotUpdate = useCallback((next: WorkbenchSnapshot) => {
    setSnapshot(next);
  }, []);

  const handleChangeCoord = useCallback(
    async (coord: BrlcCoord) => {
      setBusy(true);
      try {
      const updated = await setCoord(coord);
      setSnapshot(updated);
      pushAlert(
        'info',
        `Switched coordinate to ${coord.brand} · ${coord.region}/${coord.locale} (${coord.channel}).`,
        'BRLC_UPDATED',
      );
      } catch (err) {
        if (err instanceof WorkbenchApiError) {
          if (err.snapshot) setSnapshot(err.snapshot);
          pushAlert('error', err.message, err.code);
        } else {
          pushAlert(
            'error',
            err instanceof Error ? err.message : 'Failed to switch BRLC coordinate',
          );
        }
      } finally {
        setBusy(false);
      }
    },
    [pushAlert],
  );

  const handleTripBreaker = useCallback(
    async (reason?: string) => {
      setBusy(true);
      try {
        const updated = await tripBreaker(reason);
        setSnapshot(updated);
        pushAlert('info', 'Global Circuit Breaker tripped — autonomy clamped to A0.');
      } catch (err) {
        if (err instanceof WorkbenchApiError) {
          if (err.snapshot) setSnapshot(err.snapshot);
          pushAlert('error', err.message, err.code);
        } else {
          pushAlert(
            'error',
            err instanceof Error ? err.message : 'Failed to trip circuit breaker',
          );
        }
      } finally {
        setBusy(false);
      }
    },
    [pushAlert],
  );

  const handleResetBreaker = useCallback(async () => {
    setBusy(true);
    try {
      const updated = await resetBreaker('human');
      setSnapshot(updated);
      pushAlert('info', 'HUMAN_ROOT quorum verified — Circuit Breaker restored to ARMED_NOMINAL.');
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) setSnapshot(err.snapshot);
        pushAlert('error', err.message, err.code);
      } else {
        pushAlert(
          'error',
          err instanceof Error ? err.message : 'Failed to reset circuit breaker',
        );
      }
    } finally {
      setBusy(false);
    }
  }, [pushAlert]);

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
                : 'INITIALIZING OBJECTCORE L0–L4 KERNEL…'}
            </span>
          </div>

          <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            {fatalError ??
              'Executing Genesis Boot Sequence across 26 subsystems, verifying BLAKE3 trust anchors, and hydrating Dual-Surface IR.'}
          </p>

          {fatalError ? (
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="oc-btn oc-btn--primary oc-btn--sm"
                onClick={() => void loadInitialSnapshot()}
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
        onNavigate={setActiveView}
        showSpecs={showSpecs}
        onToggleSpecs={() => setShowSpecs((prev) => !prev)}
        busy={busy}
      />

      <div className="oc-shell-body">
        <SidebarRail
          activeView={activeView}
          onSelectView={setActiveView}
          onOpenCommandPalette={() => setPaletteOpen(true)}
          subsystems={snapshot.subsystems}
          contractCount={46}
          frontierEpoch={snapshot.frontier_epoch}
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
                onClick={() => setAlert(null)}
                aria-label="Dismiss notification"
              >
                <X size={12} />
              </button>
            </div>
          ) : null}

          <div className="oc-workspace-inner">
            {activeView === 'overview' ? (
              <CommandOverviewView
                snapshot={snapshot}
                onSnapshotUpdate={handleSnapshotUpdate}
                onNavigate={setActiveView}
              />
            ) : null}

            {activeView === 'mission-control' ? (
              <MissionControlView
                snapshot={snapshot}
                onSnapshotUpdate={handleSnapshotUpdate}
              />
            ) : null}

            {activeView === 'dual-surface' ? (
              <DualSurfaceView
                snapshot={snapshot}
                onSnapshotUpdate={handleSnapshotUpdate}
                busy={busy}
              />
            ) : null}

            {activeView === 'migration' ? (
              <MigrationWorkbenchView
                snapshot={snapshot}
                onSnapshotUpdate={handleSnapshotUpdate}
              />
            ) : null}

            {activeView === 'company' ? (
              <CompanyTeamsView
                snapshot={snapshot}
                onSnapshotUpdate={handleSnapshotUpdate}
                busy={busy}
              />
            ) : null}

            {activeView === 'extensions' ? (
              <ExtensionHotSwapView
                snapshot={snapshot}
                onSnapshotUpdate={handleSnapshotUpdate}
              />
            ) : null}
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
        onSelectView={setActiveView}
        onSnapshotUpdate={handleSnapshotUpdate}
        breakerState={snapshot.breaker_state}
        currentCoord={snapshot.coord}
      />
    </div>
  );
}
