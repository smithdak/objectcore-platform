import { useEffect, useMemo, useState } from 'react';
import {
  AlertOctagon,
  ArrowRight,
  Ban,
  CheckCircle2,
  Layers,
  Lock,
  Play,
  Puzzle,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import { stepHotSwap, WorkbenchApiError } from '../../api/client.js';
import type { WorkbenchSnapshot } from '../../api/types.js';
import {
  DigestBadge,
  Disclosure,
  PanelCard,
  StatusPill,
  ViewHeader,
  type StatusTone,
} from '../../components/Primitives.js';

export interface ExtensionHotSwapViewProps {
  snapshot: WorkbenchSnapshot;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
}

const HOTSWAP_PHASES = [
  { id: 'PHASE_1_PREPARE_SHADOW', label: '1. Stage', short: '01 · STAGE' },
  { id: 'PHASE_2_DUAL_EPOCH_DRAIN', label: '2. Drain', short: '02 · DRAIN' },
  { id: 'PHASE_3_ATOMIC_CUTOVER', label: '3. Switch Live', short: '03 · SWITCH LIVE' },
  { id: 'PHASE_4_RETIRE_OLD', label: '4. Cleanup', short: '04 · CLEANUP' },
] as const;

type CategoryFilter =
  | 'ALL'
  | 'OC-REG-DXP-ADAPTER'
  | 'OC-REG-PROOF-RULE'
  | 'OC-REG-PROTOCOL-TRANSPORT';

const CATEGORY_TABS: ReadonlyArray<{ id: CategoryFilter; label: string }> = [
  { id: 'ALL', label: 'All' },
  { id: 'OC-REG-DXP-ADAPTER', label: 'Adapters' },
  { id: 'OC-REG-PROOF-RULE', label: 'Proofs' },
  { id: 'OC-REG-PROTOCOL-TRANSPORT', label: 'Transport' },
];

function friendlyFamilyName(family: string): string {
  switch (family) {
    case 'OC-REG-DXP-ADAPTER':
      return 'DXP Adapter';
    case 'OC-REG-PROOF-RULE':
      return 'Proof Rule';
    case 'OC-REG-PROTOCOL-TRANSPORT':
      return 'MCP Transport';
    case 'OC-REG-SURFACE-COMPILER':
      return 'Surface Compiler';
    case 'OC-REG-CAUSAL-EVAL':
      return 'Causal Evaluator';
    default:
      return family;
  }
}

function resolvePhaseTone(phase: string | null | undefined): StatusTone {
  if (!phase) return 'neutral';
  if (phase === 'ROLLED_BACK') return 'critical';
  if (phase === 'PHASE_4_RETIRE_OLD' || phase === 'PHASE_3_ATOMIC_CUTOVER') return 'nominal';
  if (phase === 'PHASE_2_DUAL_EPOCH_DRAIN') return 'caution';
  if (phase === 'PHASE_1_PREPARE_SHADOW') return 'info';
  return 'neutral';
}

function resolveLayerTone(layer: number): StatusTone {
  if (layer === 0) return 'critical';
  if (layer === 1) return 'info';
  if (layer === 2) return 'caution';
  return 'nominal';
}

export function ExtensionHotSwapView({
  snapshot,
  onSnapshotUpdate,
}: ExtensionHotSwapViewProps) {
  const [liveSnapshot, setLiveSnapshot] = useState<WorkbenchSnapshot>(snapshot);
  const [familyFilter, setFamilyFilter] = useState<CategoryFilter>('ALL');
  const [targetExtId, setTargetExtId] = useState<string>('oc-ext-mcp-transport');
  const [showTechnicalCols, setShowTechnicalCols] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [apiError, setApiError] = useState<{ code: string; message: string } | null>(null);

  useEffect(() => {
    setLiveSnapshot(snapshot);
  }, [snapshot]);

  const applySnapshot = (next: WorkbenchSnapshot) => {
    setLiveSnapshot(next);
    onSnapshotUpdate?.(next);
  };

  const runAction = async (
    action:
      | 'begin'
      | 'drain'
      | 'clear-inflight'
      | 'cutover'
      | 'retire'
      | 'rollback'
      | 'test-l0-forbidden',
    targetLayer?: number,
  ) => {
    setApiError(null);
    setBusyAction(action);
    try {
      const next = await stepHotSwap({
        action,
        ...(typeof targetLayer === 'number' ? { targetLayer } : {}),
        ...(action === 'begin' || action === 'drain' ? { extensionId: targetExtId } : {}),
      });
      applySnapshot(next);
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) applySnapshot(err.snapshot);
        setApiError({ code: err.code, message: err.message });
      } else {
        setApiError({
          code: 'E_EXT_HOTSWAP_ERROR',
          message: err instanceof Error ? err.message : 'Extension upgrade action failed',
        });
      }
    } finally {
      setBusyAction(null);
    }
  };

  const { extensions: extView } = liveSnapshot;
  const activeSwap = extView.active_swap;
  const activeError = apiError ?? extView.last_error ?? null;
  const isBusy = busyAction !== null;

  const phase = activeSwap?.phase ?? null;
  const isRolledBack = phase === 'ROLLED_BACK';
  const activePhaseIdx = HOTSWAP_PHASES.findIndex((p) => p.id === phase);
  const inFlightCount = activeSwap?.in_flight_old_epoch ?? 0;
  const isDrainingWithInFlight = phase === 'PHASE_2_DUAL_EPOCH_DRAIN' && inFlightCount > 0;

  const canBegin =
    !activeSwap || phase === 'PHASE_4_RETIRE_OLD' || phase === 'ROLLED_BACK';
  const canRollback =
    Boolean(activeSwap) && phase !== 'PHASE_4_RETIRE_OLD' && phase !== 'ROLLED_BACK';
  const activeSwapLive = canRollback;

  const filteredExtensions = useMemo(() => {
    if (familyFilter === 'ALL') return extView.extensions;
    return extView.extensions.filter((ext) => ext.family === familyFilter);
  }, [extView.extensions, familyFilter]);

  const targetedExtension =
    extView.extensions.find((e) => e.extension_id === targetExtId) ?? extView.extensions[0];

  const headerPillText =
    phase === 'PHASE_1_PREPARE_SHADOW'
      ? 'Staged'
      : phase === 'PHASE_2_DUAL_EPOCH_DRAIN'
        ? isDrainingWithInFlight
          ? `Draining (${inFlightCount} Active)`
          : 'Drained · Ready'
        : phase === 'PHASE_3_ATOMIC_CUTOVER'
          ? 'Live on New Version'
          : phase === 'PHASE_4_RETIRE_OLD'
            ? 'Upgrade Complete'
            : phase === 'ROLLED_BACK'
              ? 'Rolled Back'
              : 'Ready';

  const primaryAction = canBegin
    ? {
        label: busyAction === 'begin' ? 'Staging…' : `Start Upgrade (${targetExtId})`,
        icon: Play,
        onClick: () => void runAction('begin'),
      }
    : phase === 'PHASE_1_PREPARE_SHADOW'
      ? {
          label: busyAction === 'drain' ? 'Draining…' : 'Drain Old Traffic',
          icon: Layers,
          onClick: () => void runAction('drain'),
        }
      : isDrainingWithInFlight
        ? {
            label:
              busyAction === 'clear-inflight'
                ? 'Clearing…'
                : `Clear Active Requests (${inFlightCount} → 0)`,
            icon: RefreshCw,
            onClick: () => void runAction('clear-inflight'),
          }
        : phase === 'PHASE_2_DUAL_EPOCH_DRAIN'
          ? {
              label: busyAction === 'cutover' ? 'Switching…' : 'Switch Live Now',
              icon: ArrowRight,
              onClick: () => void runAction('cutover'),
            }
          : {
              label: busyAction === 'retire' ? 'Cleaning Up…' : 'Clean Up Old Version',
              icon: CheckCircle2,
              onClick: () => void runAction('retire'),
            };

  const PrimaryIcon = primaryAction.icon;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
      <ViewHeader
        title="Live Plugin Upgrades"
        description="Upgrade running plugins with zero downtime by draining active requests before switching live."
        right={
          <StatusPill
            status={headerPillText}
            tone={resolvePhaseTone(phase)}
            pulse={phase === 'PHASE_2_DUAL_EPOCH_DRAIN' || isRolledBack}
            dot={phase !== 'PHASE_2_DUAL_EPOCH_DRAIN' && !isRolledBack}
          />
        }
      />

      {/* Card 1: Active Upgrade */}
      <PanelCard
        title="Active Upgrade"
        subtitle={
          activeSwap && phase !== 'PHASE_4_RETIRE_OLD' && phase !== 'ROLLED_BACK'
            ? `${activeSwap.extension_id} · Epoch v${activeSwap.old_epoch} → v${activeSwap.new_epoch}`
            : targetedExtension
              ? `Target: ${targetedExtension.extension_id} (v${targetedExtension.semver} · Epoch #${targetedExtension.active_epoch})`
              : 'Select any plugin below to upgrade'
        }
        actions={
          <StatusPill
            status={`Active Requests: ${inFlightCount}`}
            tone={isDrainingWithInFlight ? 'caution' : 'nominal'}
            dot={!isDrainingWithInFlight}
            pulse={isDrainingWithInFlight}
          />
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Clean 4-Step Progress Track */}
          <div className="oc-step-track" aria-label="Upgrade progress">
            {HOTSWAP_PHASES.map((step, idx) => {
              const isDone = !isRolledBack && activePhaseIdx > idx;
              const isActive = !isRolledBack && activePhaseIdx === idx;
              const isBlocked = isActive && idx === 1 && inFlightCount > 0;
              return (
                <div
                  key={step.id}
                  className={`oc-step-node ${
                    isBlocked ? 'is-blocked' : isDone ? 'is-done' : isActive ? 'is-active' : ''
                  }`}
                >
                  <span>{step.label}</span>
                </div>
              );
            })}
          </div>

          {/* Focused Single Primary CTA + Conditional Rollback */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
            <button
              type="button"
              className="oc-btn oc-btn--cta"
              disabled={isBusy}
              onClick={primaryAction.onClick}
            >
              <PrimaryIcon size={13} />
              <span>{primaryAction.label}</span>
            </button>

            {canRollback ? (
              <button
                type="button"
                className="oc-btn oc-btn--danger"
                disabled={isBusy}
                onClick={() => void runAction('rollback')}
              >
                <RotateCcw size={13} />
                <span>{busyAction === 'rollback' ? 'Rolling Back…' : 'Rollback'}</span>
              </button>
            ) : null}
          </div>

          {/* Error / Veto Alert */}
          {activeError ? (
            <div
              role="alert"
              style={{
                display: 'flex',
                alignItems: 'flex-start',
                justifyContent: 'space-between',
                gap: 12,
                padding: '10px 12px',
                backgroundColor: 'var(--status-critical-dim)',
                border: '1px solid var(--status-critical-border)',
                borderRadius: 'var(--radius-xs)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, minWidth: 0 }}>
                <AlertOctagon size={15} style={{ color: 'var(--status-critical)', flexShrink: 0, marginTop: 1 }} />
                <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                  <span className="oc-mono" style={{ fontSize: 11.5, fontWeight: 700, color: 'var(--status-critical)' }}>
                    {activeError.code}
                  </span>
                  <div style={{ fontSize: 12, color: 'var(--text-primary)' }}>{activeError.message}</div>
                </div>
              </div>
              {apiError ? (
                <button
                  type="button"
                  className="oc-btn oc-btn--xs oc-btn--ghost"
                  onClick={() => setApiError(null)}
                >
                  Dismiss
                </button>
              ) : null}
            </div>
          ) : null}

          {/* Disclosure: Security Tests & State Machine */}
          <Disclosure
            label="Security Tests & State Machine"
            summary="Test early-switch barrier, L0 protection & inspect FSM diagram"
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="oc-btn oc-btn--sm oc-btn--danger"
                    disabled={isBusy || !isDrainingWithInFlight}
                    onClick={() => void runAction('cutover')}
                    title="Available during Phase 2 while requests are still draining"
                  >
                    <Ban size={12} />
                    <span>Test Premature Cutover Block</span>
                  </button>
                  <button
                    type="button"
                    className="oc-btn oc-btn--sm oc-btn--danger"
                    disabled={isBusy}
                    onClick={() => void runAction('test-l0-forbidden', 0)}
                  >
                    <ShieldAlert size={12} />
                    <span>
                      {busyAction === 'test-l0-forbidden'
                        ? 'Testing…'
                        : 'Test Core Security Block (L0)'}
                    </span>
                  </button>
                </div>
                {activeSwap ? (
                  <DigestBadge digest={activeSwap.state_digest_hex} label="SWAP" head={6} tail={4} />
                ) : null}
              </div>

              <svg viewBox="0 0 920 124" width="100%" height="120" role="img" aria-label="4-Phase Upgrade State Machine" style={{ display: 'block' }}>
                {HOTSWAP_PHASES.slice(0, -1).map((p, idx) => {
                  const x1 = 212 + idx * 226;
                  const x2 = 238 + idx * 226;
                  const reached = !isRolledBack && activePhaseIdx > idx;
                  return (
                    <line key={p.id} x1={x1} y1="40" x2={x2} y2="40" stroke={reached ? '#10B981' : 'rgba(255,255,255,0.16)'} strokeWidth="1.6" />
                  );
                })}
                {HOTSWAP_PHASES.map((p, idx) => {
                  const x = 12 + idx * 226;
                  const isActive = !isRolledBack && activePhaseIdx === idx;
                  const isCompleted = !isRolledBack && activePhaseIdx > idx;
                  return (
                    <g key={p.id}>
                      <rect
                        x={x}
                        y="14"
                        width="200"
                        height="52"
                        rx="2"
                        fill={isActive ? 'rgba(59,130,246,0.12)' : isCompleted ? 'rgba(16,185,129,0.08)' : '#0F1115'}
                        stroke={isActive ? '#3B82F6' : isCompleted ? '#10B981' : 'rgba(255,255,255,0.12)'}
                      />
                      <text x={x + 12} y="34" fill="#9CA3AF" fontSize="9.5" fontFamily="var(--font-mono)">
                        {p.short}
                      </text>
                      <text x={x + 12} y="52" fill="#F4F4F5" fontSize="11" fontFamily="var(--font-mono)" fontWeight="600">
                        {p.label}
                      </text>
                    </g>
                  );
                })}
                <rect
                  x="280"
                  y="82"
                  width="360"
                  height="34"
                  rx="2"
                  fill={isRolledBack ? 'rgba(239,68,68,0.16)' : '#0F1115'}
                  stroke={isRolledBack ? '#EF4444' : 'rgba(239,68,68,0.32)'}
                />
                <text x="460" y="103" textAnchor="middle" fill={isRolledBack ? '#EF4444' : '#9CA3AF'} fontSize="10" fontFamily="var(--font-mono)" fontWeight="700">
                  ROLLED BACK (Instant Restore to Previous Epoch)
                </text>
              </svg>
            </div>
          </Disclosure>
        </div>
      </PanelCard>

      {/* Card 2: Installed Plugins */}
      <PanelCard
        title="Installed Plugins (Click to Select)"
        subtitle="Core Security (L0) is permanently locked against live swaps"
        noPadding
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <div className="oc-segmented" role="group" aria-label="Plugin categories">
              {CATEGORY_TABS.map((cat) => (
                <button
                  key={cat.id}
                  type="button"
                  className={`oc-segmented-btn ${familyFilter === cat.id ? 'is-active' : ''}`}
                  onClick={() => setFamilyFilter(cat.id)}
                >
                  {cat.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              className={`oc-btn oc-btn--xs ${showTechnicalCols ? 'oc-btn--primary' : 'oc-btn--ghost'}`}
              onClick={() => setShowTechnicalCols((prev) => !prev)}
            >
              {showTechnicalCols ? 'Hide Technical Columns' : 'Technical Columns'}
            </button>
          </div>
        }
      >
        <div className="oc-table-wrap" style={{ border: 'none', borderRadius: 0 }}>
          <table className="oc-table">
            <thead>
              <tr>
                <th>Plugin</th>
                <th>Category</th>
                <th>Version</th>
                {showTechnicalCols ? <th>Layer / Ring</th> : null}
                <th>Status</th>
                {showTechnicalCols ? <th>Manifest Digest</th> : null}
                <th>Target</th>
              </tr>
            </thead>
            <tbody>
              {filteredExtensions.map((ext) => {
                const isBeingSwapped =
                  activeSwap?.extension_id === ext.extension_id &&
                  phase !== 'PHASE_4_RETIRE_OLD' &&
                  phase !== 'ROLLED_BACK';
                const isTargeted = !activeSwapLive && targetExtId === ext.extension_id;
                return (
                  <tr
                    key={`${ext.family}:${ext.extension_id}`}
                    onClick={() => {
                      if (!activeSwapLive) {
                        setTargetExtId(ext.extension_id);
                      }
                    }}
                    style={{
                      cursor: activeSwapLive ? 'default' : 'pointer',
                      backgroundColor: isBeingSwapped
                        ? 'rgba(59, 130, 246, 0.08)'
                        : isTargeted
                          ? 'rgba(255, 255, 255, 0.035)'
                          : undefined,
                    }}
                  >
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                        <Puzzle size={13} style={{ color: isTargeted ? 'var(--text-primary)' : 'var(--text-muted)' }} />
                        <span className="oc-mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                          {ext.extension_id}
                        </span>
                      </div>
                    </td>
                    <td>{friendlyFamilyName(ext.family)}</td>
                    <td className="oc-mono">
                      v{ext.semver} · Epoch #{ext.active_epoch}
                    </td>
                    {showTechnicalCols ? (
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <StatusPill status={`L${ext.target_layer}`} tone={resolveLayerTone(ext.target_layer)} />
                          <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                            {ext.target_ring}
                          </span>
                        </div>
                      </td>
                    ) : null}
                    <td>
                      <StatusPill status={ext.status} dot />
                    </td>
                    {showTechnicalCols ? (
                      <td>
                        <DigestBadge digest={ext.manifest_digest_hex} head={6} tail={4} />
                      </td>
                    ) : null}
                    <td>
                      {isBeingSwapped ? (
                        <StatusPill status="Upgrading" tone="info" dot />
                      ) : isTargeted ? (
                        <StatusPill status="Selected" tone="nominal" />
                      ) : (
                        <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          Select
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div
          style={{
            padding: '8px 14px',
            borderTop: '1px solid var(--border-subtle)',
            fontSize: 11,
            color: 'var(--text-muted)',
            display: 'flex',
            alignItems: 'center',
            gap: 6,
          }}
        >
          <Lock size={11} />
          <span>Core Security modules cannot appear here because L0 is immutable at runtime.</span>
        </div>
      </PanelCard>
    </div>
  );
}

export default ExtensionHotSwapView;
