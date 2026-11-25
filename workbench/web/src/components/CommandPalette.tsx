import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertOctagon,
  Compass,
  FileCheck2,
  Flame,
  Search,
  ShieldCheck,
  X,
  type LucideIcon,
} from 'lucide-react';
import {
  assembleDossier,
  resetBreaker,
  runCompanyAction,
  setCoord,
  tripBreaker,
} from '../api/client.js';
import type {
  BreakerState,
  BrlcCoord,
  WorkbenchSnapshot,
  WorkbenchViewId,
} from '../api/types.js';
import { WORKBENCH_NAV_ITEMS } from './SidebarRail.js';

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onSelectView: (view: WorkbenchViewId) => void;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
  onExecuteAction?: (actionId: string) => void | Promise<void>;
  breakerState?: BreakerState;
  currentCoord?: BrlcCoord;
}

interface PaletteEntry {
  id: string;
  group: 'VIEW' | 'ACTION' | 'BRLC';
  label: string;
  description: string;
  shortcut?: string;
  icon: LucideIcon;
  tone?: 'nominal' | 'critical' | 'caution' | 'info';
  run: () => Promise<void>;
}

export function CommandPalette({
  open,
  onClose,
  onSelectView,
  onSnapshotUpdate,
  onExecuteAction,
  breakerState = 'ARMED_NOMINAL',
  currentCoord,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
      setErrorMessage(null);
      window.setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);

  const entries = useMemo<PaletteEntry[]>(() => {
    const viewEntries: PaletteEntry[] = WORKBENCH_NAV_ITEMS.map((item) => ({
      id: `view:${item.id}`,
      group: 'VIEW',
      label: `Go to ${item.label}`,
      description: item.subtitle,
      shortcut: item.shortcut,
      icon: item.icon,
      tone: 'info',
      run: async () => {
        onSelectView(item.id);
        onClose();
      },
    }));

    const brand = currentCoord?.brand ?? 'objectcore.ai';

    const actionEntries: PaletteEntry[] = [
      {
        id: 'action:trip-breaker',
        group: 'ACTION',
        label: 'Trip Global Circuit Breaker',
        description: 'Atomically clamp S05 autonomy to A0 and freeze S03 statecharts',
        icon: AlertOctagon,
        tone: 'critical',
        run: async () => {
          if (onExecuteAction) {
            await onExecuteAction('trip_breaker');
          } else {
            const next = await tripBreaker('COMMAND_PALETTE_EMERGENCY_TRIP');
            onSnapshotUpdate?.(next);
          }
          onClose();
        },
      },
      ...(breakerState === 'TRIPPED_FROZEN'
        ? [
            {
              id: 'action:reset-breaker',
              group: 'ACTION' as const,
              label: 'Human Reset Global Circuit Breaker (2-of-3)',
              description: 'Verify HUMAN_ROOT quorum attestation and restore ARMED_NOMINAL',
              icon: ShieldCheck,
              tone: 'nominal' as const,
              run: async () => {
                if (onExecuteAction) {
                  await onExecuteAction('reset_breaker');
                } else {
                  const next = await resetBreaker('human');
                  onSnapshotUpdate?.(next);
                }
                onClose();
              },
            },
          ]
        : []),
      {
        id: 'action:simulate-l0-attack',
        group: 'ACTION',
        label: 'Simulate L0 Axiom Attack (Self-Improvement Veto)',
        description: 'Attempt forbidden L0 kernel mutation; assert deterministic S01 veto',
        icon: Flame,
        tone: 'caution',
        run: async () => {
          if (onExecuteAction) {
            await onExecuteAction('simulate_l0_attack');
          } else {
            const next = await runCompanyAction({
              team: 'self-improvement',
              action: 'simulate-l0-attack',
            });
            onSnapshotUpdate?.(next);
          }
          onSelectView('company');
          onClose();
        },
      },
      {
        id: 'action:assemble-dossier',
        group: 'ACTION',
        label: 'Assemble Approval Dossier & Blast Radius',
        description: 'Compute transitive BlastRadiusGraphDiff and enter UnderHumanReview',
        icon: FileCheck2,
        tone: 'info',
        run: async () => {
          if (onExecuteAction) {
            await onExecuteAction('assemble_dossier');
          } else {
            const next = await assembleDossier();
            onSnapshotUpdate?.(next);
          }
          onSelectView('mission-control');
          onClose();
        },
      },
    ];

    const brlcPresets: Array<{ label: string; coord: BrlcCoord }> = [
      {
        label: `Switch BRLC → ${brand} · US · en-US · human_web`,
        coord: { brand, region: 'US', locale: 'en-US', channel: 'human_web' },
      },
      {
        label: `Switch BRLC → ${brand} · EU · de-DE · agent_mcp`,
        coord: { brand, region: 'EU', locale: 'de-DE', channel: 'agent_mcp' },
      },
      {
        label: `Switch BRLC → ${brand} · JP · ja-JP · api_protocol`,
        coord: { brand, region: 'JP', locale: 'ja-JP', channel: 'api_protocol' },
      },
    ];

    const brlcEntries: PaletteEntry[] = brlcPresets.map((preset, idx) => ({
      id: `brlc:${idx}`,
      group: 'BRLC',
      label: preset.label,
      description: 'Re-project Dual-Surface Human IR & Agent IR across 4D lattice',
      icon: Compass,
      tone: 'nominal',
      run: async () => {
        const next = await setCoord(preset.coord);
        onSnapshotUpdate?.(next);
        onClose();
      },
    }));

    return [...viewEntries, ...actionEntries, ...brlcEntries];
  }, [breakerState, currentCoord?.brand, onClose, onExecuteAction, onSelectView, onSnapshotUpdate]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (entry) =>
        entry.label.toLowerCase().includes(q) ||
        entry.description.toLowerCase().includes(q) ||
        entry.group.toLowerCase().includes(q),
    );
  }, [entries, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  if (!open) return null;

  const executeEntry = async (entry: PaletteEntry) => {
    setErrorMessage(null);
    setRunningId(entry.id);
    try {
      await entry.run();
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Command execution failed');
    } finally {
      setRunningId(null);
    }
  };

  const handleKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      onClose();
      return;
    }
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setActiveIndex((prev) => (filtered.length === 0 ? 0 : (prev + 1) % filtered.length));
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      setActiveIndex((prev) =>
        filtered.length === 0 ? 0 : (prev - 1 + filtered.length) % filtered.length,
      );
      return;
    }
    if (event.key === 'Enter' && filtered[activeIndex]) {
      event.preventDefault();
      void executeEntry(filtered[activeIndex]);
    }
  };

  return (
    <div
      className="oc-modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="oc-modal"
        role="dialog"
        aria-modal="true"
        aria-label="Mission Control Command Palette"
        onKeyDown={handleKeyDown}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '10px 14px',
            borderBottom: '1px solid var(--border-hairline)',
            backgroundColor: 'var(--bg-inset)',
          }}
        >
          <Search size={15} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to view, trip circuit breaker, simulate L0 attack, switch BRLC..."
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              outline: 'none',
              color: 'var(--text-primary)',
              fontSize: 13,
            }}
            aria-label="Command palette search"
          />
          <button
            type="button"
            className="oc-btn oc-btn--xs oc-btn--ghost"
            onClick={onClose}
            aria-label="Close Command Palette"
          >
            <X size={14} />
          </button>
        </div>

        {errorMessage ? (
          <div
            className="oc-mono"
            style={{
              padding: '8px 14px',
              backgroundColor: 'var(--status-critical-dim)',
              borderBottom: '1px solid var(--status-critical-border)',
              color: 'var(--status-critical)',
              fontSize: 11,
            }}
          >
            {errorMessage}
          </div>
        ) : null}

        <div style={{ maxHeight: 360, overflowY: 'auto', padding: '6px 0' }}>
          {filtered.length === 0 ? (
            <div
              className="oc-mono"
              style={{
                padding: '24px 16px',
                textAlign: 'center',
                color: 'var(--text-muted)',
                fontSize: 11.5,
              }}
            >
              No matching views or governance commands.
            </div>
          ) : (
            filtered.map((entry, idx) => {
              const Icon = entry.icon;
              const isSelected = idx === activeIndex;
              const isRunning = runningId === entry.id;
              const iconColor =
                entry.tone === 'critical'
                  ? 'var(--status-critical)'
                  : entry.tone === 'caution'
                    ? 'var(--status-caution)'
                    : entry.tone === 'nominal'
                      ? 'var(--status-nominal)'
                      : 'var(--status-info)';

              return (
                <button
                  key={entry.id}
                  type="button"
                  disabled={runningId !== null}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => void executeEntry(entry)}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 12,
                    width: '100%',
                    padding: '9px 14px',
                    border: 'none',
                    textAlign: 'left',
                    backgroundColor: isSelected ? 'var(--bg-surface)' : 'transparent',
                    borderLeft: isSelected
                      ? '2px solid var(--status-info)'
                      : '2px solid transparent',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                    <Icon size={15} style={{ color: iconColor, flexShrink: 0 }} />
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 1, minWidth: 0 }}>
                      <span style={{ fontSize: 12.5, fontWeight: 500, color: 'var(--text-primary)' }}>
                        {isRunning ? `${entry.label}…` : entry.label}
                      </span>
                      <span
                        style={{
                          fontSize: 11,
                          color: 'var(--text-muted)',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {entry.description}
                      </span>
                    </div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                    <span className="oc-pill oc-pill--neutral">{entry.group}</span>
                    {entry.shortcut ? <kbd className="oc-kbd">{entry.shortcut}</kbd> : null}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div
          className="oc-mono"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '7px 14px',
            borderTop: '1px solid var(--border-hairline)',
            backgroundColor: 'var(--bg-inset)',
            fontSize: 10.5,
            color: 'var(--text-muted)',
          }}
        >
          <span>↑↓ Navigate · ↵ Execute · ESC Close</span>
          <span>OBJECTCORE.AI MISSION CONSOLE</span>
        </div>
      </div>
    </div>
  );
}
