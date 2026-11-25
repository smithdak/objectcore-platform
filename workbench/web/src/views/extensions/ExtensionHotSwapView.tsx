import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  Ban,
  CheckCircle2,
  Cpu,
  Layers,
  Lock,
  Play,
  Puzzle,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { stepHotSwap, WorkbenchApiError } from '../../api/client.js';
import type { WorkbenchSnapshot } from '../../api/types.js';
import {
  DigestBadge,
  GuideBanner,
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
  {
    id: 'PHASE_1_PREPARE_SHADOW',
    short: '01 · LOAD SHADOW',
    label: '1. Load Shadow',
    sublabel: 'Verify manifest & proof',
  },
  {
    id: 'PHASE_2_DUAL_EPOCH_DRAIN',
    short: '02 · DRAIN REQUESTS',
    label: '2. Drain Requests',
    sublabel: 'Wait for active sessions = 0',
  },
  {
    id: 'PHASE_3_ATOMIC_CUTOVER',
    short: '03 · SWITCH LIVE',
    label: '3. Switch Live',
    sublabel: 'Promote new version pointer',
  },
  {
    id: 'PHASE_4_RETIRE_OLD',
    short: '04 · RETIRE OLD',
    label: '4. Retire Old',
    sublabel: 'Cleanly remove old epoch',
  },
] as const;

const EXTENSION_FAMILIES = [
  'ALL',
  'OC-REG-DXP-ADAPTER',
  'OC-REG-SURFACE-COMPILER',
  'OC-REG-PROOF-RULE',
  'OC-REG-CAUSAL-EVAL',
  'OC-REG-PROTOCOL-TRANSPORT',
] as const;

type FamilyFilter = (typeof EXTENSION_FAMILIES)[number];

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
  const [familyFilter, setFamilyFilter] = useState<FamilyFilter>('ALL');
  const [targetExtId, setTargetExtId] = useState<string>('oc-ext-mcp-transport');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [apiError, setApiError] = useState<{ code: string; message: string } | null>(null);
  const [hoveredPhase, setHoveredPhase] = useState<string | null>(null);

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
          message: err instanceof Error ? err.message : 'Extension hot-swap action failed',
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
  const canDrain = !activeSwap || phase === 'PHASE_1_PREPARE_SHADOW';
  const canClearInFlight = phase === 'PHASE_2_DUAL_EPOCH_DRAIN' && inFlightCount > 0;
  const canCutover = phase === 'PHASE_2_DUAL_EPOCH_DRAIN';
  const canRetire = phase === 'PHASE_3_ATOMIC_CUTOVER';
  const canRollback =
    Boolean(activeSwap) && phase !== 'PHASE_4_RETIRE_OLD' && phase !== 'ROLLED_BACK';

  const familyCounts = useMemo(() => {
    const counts: Record<string, number> = { ALL: extView.extensions.length };
    for (const fam of EXTENSION_FAMILIES) {
      if (fam !== 'ALL') {
        counts[fam] = 0;
      }
    }
    for (const ext of extView.extensions) {
      counts[ext.family] = (counts[ext.family] ?? 0) + 1;
    }
    return counts;
  }, [extView.extensions]);

  const filteredExtensions = useMemo(() => {
    if (familyFilter === 'ALL') return extView.extensions;
    return extView.extensions.filter((ext) => ext.family === familyFilter);
  }, [extView.extensions, familyFilter]);

  const targetedExtension =
    extView.extensions.find((e) => e.extension_id === targetExtId) ?? extView.extensions[0];
  const activeSwapLive =
    Boolean(activeSwap) && phase !== 'PHASE_4_RETIRE_OLD' && phase !== 'ROLLED_BACK';

  const hotSwapGuide = !activeSwap || phase === 'ROLLED_BACK'
    ? {
        step: 'STEP 1 OF 5',
        tone: 'neutral' as const,
        message: `Select any plugin row below (currently ${targetExtId}) and click "1. Begin Shadow Swap" to load the new version without touching live traffic.`,
      }
    : phase === 'PHASE_1_PREPARE_SHADOW'
      ? {
          step: 'STEP 2 OF 5',
          tone: 'neutral' as const,
          message: `New version loaded in shadow for ${activeSwap.extension_id}. Click "2. Enter Dual-Epoch Drain" to start safely routing new traffic away from the old version.`,
        }
      : isDrainingWithInFlight
        ? {
            step: `STEP 3 OF 5 · DRAINING (${inFlightCount} ACTIVE)`,
            tone: 'caution' as const,
            message: `${inFlightCount} requests are still finishing on the old version. Switching early is blocked to prevent errors — click "3. Drain In-Flight → 0" (or click the red barrier test).`,
          }
        : phase === 'PHASE_2_DUAL_EPOCH_DRAIN'
          ? {
              step: 'STEP 4 OF 5 · DRAIN COMPLETE',
              tone: 'nominal' as const,
              message: `Zero active requests remain on the old version! Click "4. Atomic Cutover" to switch all traffic instantaneously.`,
            }
          : phase === 'PHASE_3_ATOMIC_CUTOVER'
            ? {
                step: 'STEP 5 OF 5 · SWITCHED',
                tone: 'nominal' as const,
                message: `${activeSwap.extension_id} is now live on Epoch v${activeSwap.new_epoch}. Click "5. Retire Old Epoch" to finish cleanup.`,
              }
            : {
                step: 'UPGRADE COMPLETE',
                tone: 'nominal' as const,
                message: `${activeSwap.extension_id} is running cleanly on Epoch v${activeSwap.new_epoch}. Click another plugin row below or run another upgrade anytime.`,
              };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)', minWidth: 0 }}>
      <ViewHeader
        index="06"
        category="LIVE PLUGIN UPGRADES"
        title="Live Plugin Upgrades"
        description="Upgrade running platform plugins with zero downtime: stage the new version, drain active requests to zero, switch atomically, and retire the old version."
        right={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <StatusPill
              status={phase ?? 'READY TO UPGRADE'}
              tone={resolvePhaseTone(phase)}
              pulse={phase === 'PHASE_2_DUAL_EPOCH_DRAIN' || isRolledBack}
              dot={phase !== 'PHASE_2_DUAL_EPOCH_DRAIN' && !isRolledBack}
            />
            <span className="oc-pill oc-pill--critical">
              <Lock size={10} />
              <span>CORE SECURITY LOCKED</span>
            </span>
          </div>
        }
      />

      <GuideBanner
        step={hotSwapGuide.step}
        tone={hotSwapGuide.tone}
        message={hotSwapGuide.message}
      />

      {/* Top Strip — Interactive 4-Phase Hot-Swap Stepper */}
      <PanelCard
        title="4-Phase Epoch-Draining Hot-Swap FSM"
        subtitle={
          activeSwap
            ? phase === 'PHASE_4_RETIRE_OLD'
              ? `Completed ${activeSwap.swap_id} · ${activeSwap.extension_id} now live on Epoch v${activeSwap.new_epoch}`
              : phase === 'ROLLED_BACK'
                ? `Rolled back ${activeSwap.swap_id} · ${activeSwap.extension_id} restored to Epoch v${activeSwap.old_epoch}`
                : `Swap ${activeSwap.swap_id} · ${activeSwap.extension_id} (Epoch v${activeSwap.old_epoch} → v${activeSwap.new_epoch})`
            : targetedExtension
              ? `Selected Target: ${targetedExtension.extension_id} (${targetedExtension.family} · ${targetedExtension.target_ring})`
              : 'Select any mounted L1–L3 extension below to hot-swap'
        }
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {activeSwap ? (
              <DigestBadge
                digest={activeSwap.state_digest_hex}
                label="STATE"
                head={6}
                tail={6}
              />
            ) : null}
            <button
              type="button"
              className="oc-btn oc-btn--sm oc-btn--danger"
              disabled={isBusy}
              onClick={() => void runAction('test-l0-forbidden', 0)}
              title="Attempt hot-swap targeting L0 immutable TCB ring; must reject with E_EXT_L0_HOTSWAP_FORBIDDEN"
            >
              {busyAction === 'test-l0-forbidden' ? (
                <RefreshCw size={12} />
              ) : (
                <ShieldAlert size={12} />
              )}
              <span>
                {busyAction === 'test-l0-forbidden'
                  ? 'Testing L0 Guard…'
                  : 'Test L0 Hot-Swap (Must Reject)'}
              </span>
            </button>
          </div>
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Visual 4-Phase SVG Track + In-Flight Readout */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'minmax(0, 1fr) 260px',
              gap: 12,
              alignItems: 'stretch',
            }}
          >
            {/* Custom SVG 4-Phase Stepper + ROLLED_BACK Branch */}
            <div
              style={{
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-hairline)',
                borderRadius: 'var(--radius-xs)',
                padding: '10px 12px',
                minWidth: 0,
              }}
            >
              <svg
                viewBox="0 0 920 146"
                width="100%"
                height="146"
                role="img"
                aria-label="4-Phase Epoch-Draining Hot-Swap State Machine"
                style={{ display: 'block' }}
              >
                {/* Forward arrows */}
                {HOTSWAP_PHASES.slice(0, -1).map((p, idx) => {
                  const x1 = 212 + idx * 226;
                  const x2 = 238 + idx * 226;
                  const reached = !isRolledBack && activePhaseIdx > idx;
                  return (
                    <g key={`arrow-${p.id}`}>
                      <line
                        x1={x1}
                        y1="42"
                        x2={x2}
                        y2="42"
                        stroke={reached ? '#10B981' : 'rgba(255,255,255,0.16)'}
                        strokeWidth="1.6"
                      />
                      <polygon
                        points={`${x2},42 ${x2 - 6},38 ${x2 - 6},46`}
                        fill={reached ? '#10B981' : 'rgba(255,255,255,0.22)'}
                      />
                    </g>
                  );
                })}

                {/* Rollback branch lines from Phases 1–3 */}
                <path
                  d="M 110 70 L 110 116 L 280 116"
                  fill="none"
                  stroke={isRolledBack ? '#EF4444' : 'rgba(239,68,68,0.32)'}
                  strokeWidth={isRolledBack ? '1.8' : '1.1'}
                  strokeDasharray={isRolledBack ? undefined : '4 3'}
                />
                <polygon
                  points="280,116 273,112 273,120"
                  fill={isRolledBack ? '#EF4444' : 'rgba(239,68,68,0.45)'}
                />
                {[336, 562].map((cx, idx) => (
                  <g key={`rb-${idx}`}>
                    <path
                      d={`M ${cx} 70 L ${cx} 94`}
                      fill="none"
                      stroke={isRolledBack ? '#EF4444' : 'rgba(239,68,68,0.32)'}
                      strokeWidth={isRolledBack ? '1.8' : '1.1'}
                      strokeDasharray={isRolledBack ? undefined : '4 3'}
                    />
                    <polygon
                      points={`${cx},94 ${cx - 4},87 ${cx + 4},87`}
                      fill={isRolledBack ? '#EF4444' : 'rgba(239,68,68,0.45)'}
                    />
                  </g>
                ))}

                {/* 4 Phase Nodes */}
                {HOTSWAP_PHASES.map((p, idx) => {
                  const x = 12 + idx * 226;
                  const isActive = !isRolledBack && activePhaseIdx === idx;
                  const isCompleted = !isRolledBack && activePhaseIdx > idx;
                  const isHovered = hoveredPhase === p.id;
                  const isBlockedDrain =
                    isActive &&
                    p.id === 'PHASE_2_DUAL_EPOCH_DRAIN' &&
                    inFlightCount > 0;

                  const strokeColor = isBlockedDrain
                    ? '#F59E0B'
                    : isActive
                      ? '#3B82F6'
                      : isCompleted
                        ? '#10B981'
                        : isHovered
                          ? 'rgba(255,255,255,0.28)'
                          : 'rgba(255,255,255,0.12)';
                  const fillColor = isBlockedDrain
                    ? 'rgba(245,158,11,0.11)'
                    : isActive
                      ? 'rgba(59,130,246,0.12)'
                      : isCompleted
                        ? 'rgba(16,185,129,0.08)'
                        : '#0F1115';

                  return (
                    <g
                      key={p.id}
                      onMouseEnter={() => setHoveredPhase(p.id)}
                      onMouseLeave={() => setHoveredPhase(null)}
                      style={{ cursor: 'default' }}
                    >
                      <rect
                        x={x}
                        y="14"
                        width="200"
                        height="56"
                        rx="2"
                        fill={fillColor}
                        stroke={strokeColor}
                        strokeWidth={isActive ? '1.6' : '1'}
                      />
                      <text
                        x={x + 10}
                        y="31"
                        fill={
                          isBlockedDrain
                            ? '#F59E0B'
                            : isActive
                              ? '#93C5FD'
                              : isCompleted
                                ? '#10B981'
                                : '#9CA3AF'
                        }
                        fontSize="9.5"
                        fontFamily="var(--font-mono)"
                        fontWeight="700"
                      >
                        {p.short}
                      </text>
                      <text
                        x={x + 10}
                        y="47"
                        fill="#F4F4F5"
                        fontSize="10"
                        fontFamily="var(--font-mono)"
                        fontWeight="600"
                      >
                        {p.label}
                      </text>
                      <text
                        x={x + 10}
                        y="61"
                        fill="#6B7280"
                        fontSize="9.5"
                        fontFamily="var(--font-sans)"
                      >
                        {p.sublabel}
                      </text>
                    </g>
                  );
                })}

                {/* ROLLED_BACK Branch Box */}
                <rect
                  x="280"
                  y="94"
                  width="400"
                  height="44"
                  rx="2"
                  fill={isRolledBack ? 'rgba(239,68,68,0.16)' : '#0F1115'}
                  stroke={isRolledBack ? '#EF4444' : 'rgba(239,68,68,0.32)'}
                  strokeWidth={isRolledBack ? '1.6' : '1'}
                />
                <text
                  x="294"
                  y="112"
                  fill={isRolledBack ? '#EF4444' : '#9CA3AF'}
                  fontSize="10.5"
                  fontFamily="var(--font-mono)"
                  fontWeight="700"
                >
                  ROLLED_BACK (ATOMIC EPOCH RESTORE)
                </text>
                <text
                  x="294"
                  y="127"
                  fill="#6B7280"
                  fontSize="9.5"
                  fontFamily="var(--font-mono)"
                >
                  Restores old_epoch pointer prior to PHASE_4_RETIRE_OLD
                </text>
              </svg>
            </div>

            {/* Live in_flight_old_epoch Counter Readout */}
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                gap: 8,
                padding: '12px 14px',
                backgroundColor: 'var(--bg-inset)',
                border: isDrainingWithInFlight
                  ? '1px solid var(--status-caution-border)'
                  : '1px solid var(--border-hairline)',
                borderRadius: 'var(--radius-xs)',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 6,
                }}
              >
                <span className="oc-section-label">Active Requests on Old Version</span>
                <Activity
                  size={13}
                  style={{
                    color: isDrainingWithInFlight
                      ? 'var(--status-caution)'
                      : 'var(--status-nominal)',
                  }}
                />
              </div>

              <div
                style={{
                  display: 'flex',
                  alignItems: 'baseline',
                  justifyContent: 'space-between',
                  gap: 8,
                }}
              >
                <span
                  className="oc-mono oc-tabular"
                  style={{
                    fontSize: 30,
                    fontWeight: 700,
                    lineHeight: 1,
                    color: isDrainingWithInFlight
                      ? 'var(--status-caution)'
                      : 'var(--status-nominal)',
                  }}
                >
                  {inFlightCount}
                </span>
                <StatusPill
                  status={
                    isDrainingWithInFlight
                      ? 'BARRIER LOCKED'
                      : phase === 'PHASE_2_DUAL_EPOCH_DRAIN'
                        ? 'DRAINED · READY'
                        : '0 IN-FLIGHT'
                  }
                  tone={isDrainingWithInFlight ? 'caution' : 'nominal'}
                  pulse={isDrainingWithInFlight}
                  dot={!isDrainingWithInFlight}
                />
              </div>

              <div
                className="oc-mono"
                style={{
                  fontSize: 10.5,
                  color: 'var(--text-muted)',
                  lineHeight: 1.4,
                  paddingTop: 6,
                  borderTop: '1px solid var(--border-subtle)',
                }}
              >
                {isDrainingWithInFlight
                  ? 'Zero-tearing barrier active: cutover rejects until in_flight_old_epoch = 0.'
                  : activeSwap
                    ? phase === 'PHASE_4_RETIRE_OLD'
                      ? `Retired old Epoch v${activeSwap.old_epoch}; live Epoch v${activeSwap.new_epoch}.`
                      : phase === 'ROLLED_BACK'
                        ? `Rolled back cleanly; live Epoch v${activeSwap.old_epoch}.`
                        : `Active Epoch v${activeSwap.old_epoch} → Candidate v${activeSwap.new_epoch}`
                    : 'No swap active. Begin Phase 1 to stage candidate epoch.'}
              </div>
            </div>
          </div>

          {/* Tactile Phase Controls */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              flexWrap: 'wrap',
              paddingTop: 10,
              borderTop: '1px solid var(--border-hairline)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className={`oc-btn ${canBegin ? 'oc-btn--cta' : ''}`}
                disabled={isBusy || !canBegin}
                onClick={() => void runAction('begin')}
              >
                <Play size={12} />
                <span>
                  {busyAction === 'begin' ? 'Staging Shadow…' : '1. Begin Shadow Swap'}
                </span>
              </button>

              <button
                type="button"
                className={`oc-btn ${phase === 'PHASE_1_PREPARE_SHADOW' ? 'oc-btn--cta' : ''}`}
                disabled={isBusy || !canDrain}
                onClick={() => void runAction('drain')}
              >
                <Layers size={12} />
                <span>
                  {busyAction === 'drain'
                    ? 'Entering Drain…'
                    : '2. Enter Dual-Epoch Drain'}
                </span>
              </button>

              <button
                type="button"
                className={`oc-btn ${canClearInFlight ? 'oc-btn--cta' : ''}`}
                disabled={isBusy || !canClearInFlight}
                onClick={() => void runAction('clear-inflight')}
              >
                <RefreshCw size={12} />
                <span>
                  {busyAction === 'clear-inflight'
                    ? 'Draining Sessions…'
                    : '3. Drain In-Flight → 0'}
                </span>
              </button>

              <button
                type="button"
                className={`oc-btn ${
                  isDrainingWithInFlight
                    ? 'oc-btn--danger'
                    : canCutover && inFlightCount === 0
                      ? 'oc-btn--cta'
                      : 'oc-btn--nominal'
                }`}
                disabled={isBusy || !canCutover}
                onClick={() => void runAction('cutover')}
                title={
                  isDrainingWithInFlight
                    ? 'Demonstrates real OC-CTR-EXT-002 zero-tearing barrier rejection (E_EXT_INVALID_PHASE_TRANSITION)'
                    : 'Atomically promote candidate epoch pointer'
                }
              >
                {isDrainingWithInFlight ? <Ban size={12} /> : <ArrowRight size={12} />}
                <span>
                  {busyAction === 'cutover'
                    ? 'Executing Cutover…'
                    : isDrainingWithInFlight
                      ? 'Test Barrier (Premature Cutover)'
                      : '4. Atomic Cutover'}
                </span>
              </button>

              <button
                type="button"
                className={`oc-btn ${canRetire ? 'oc-btn--cta' : 'oc-btn--nominal'}`}
                disabled={isBusy || !canRetire}
                onClick={() => void runAction('retire')}
              >
                <CheckCircle2 size={12} />
                <span>
                  {busyAction === 'retire' ? 'Retiring Old Epoch…' : '5. Retire Old Epoch'}
                </span>
              </button>
            </div>

            <button
              type="button"
              className="oc-btn oc-btn--danger"
              disabled={isBusy || !canRollback}
              onClick={() => void runAction('rollback')}
            >
              <RotateCcw size={12} />
              <span>
                {busyAction === 'rollback' ? 'Rolling Back…' : 'Atomic Rollback'}
              </span>
            </button>
          </div>

          {/* Inline Error / Status Alert Card (OC-CTR-EXT-002) */}
          {activeError ? (
            <div
              role="alert"
              style={{
                display: 'flex',
                alignItems: 'flex-start',
                justifyContent: 'space-between',
                gap: 12,
                padding: '10px 14px',
                backgroundColor: 'var(--status-critical-dim)',
                border: '1px solid var(--status-critical-border)',
                borderRadius: 'var(--radius-xs)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, minWidth: 0 }}>
                <AlertOctagon
                  size={16}
                  style={{ color: 'var(--status-critical)', flexShrink: 0, marginTop: 1 }}
                />
                <div style={{ display: 'flex', flexDirection: 'column', gap: 3, minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <span
                      className="oc-mono"
                      style={{ fontSize: 12, fontWeight: 700, color: 'var(--status-critical)' }}
                    >
                      {activeError.code}
                    </span>
                    <StatusPill status="OC-CTR-EXT-002 VETO" tone="critical" />
                    {activeSwap ? (
                      <DigestBadge
                        digest={activeSwap.state_digest_hex}
                        label="SWAP"
                        head={6}
                        tail={6}
                      />
                    ) : null}
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-primary)', lineHeight: 1.45 }}>
                    {activeError.message}
                  </div>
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
          ) : (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
                padding: '8px 12px',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-subtle)',
                borderRadius: 'var(--radius-xs)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Cpu size={13} style={{ color: 'var(--status-nominal)' }} />
                <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                  {activeSwap
                    ? `OC-CTR-EXT-002 NOMINAL · ${activeSwap.swap_id} · PHASE=${activeSwap.phase}`
                    : 'OC-CTR-EXT-002 NOMINAL · Ring isolation active (L1–L3 swappable, L0 immutable TCB)'}
                </span>
              </div>
              {activeSwap ? (
                <DigestBadge
                  digest={activeSwap.state_digest_hex}
                  label="DIGEST"
                  head={6}
                  tail={6}
                />
              ) : null}
            </div>
          )}
        </div>
      </PanelCard>

      {/* Bottom Table — 5 OC-REG-* Extension Registries Catalog */}
      <PanelCard
        title="Installed Plugins (Click Any Row to Upgrade)"
        subtitle="Decoupled plugins that can be upgraded safely without touching Core Security"
        noPadding
        actions={
          <StatusPill status={`${filteredExtensions.length} SHOWN`} tone="info" />
        }
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
            flexWrap: 'wrap',
            padding: '10px 14px',
            borderBottom: '1px solid var(--border-hairline)',
            backgroundColor: 'var(--bg-inset)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            {EXTENSION_FAMILIES.filter(
              (f) => f === 'ALL' || (familyCounts[f] ?? 0) > 0,
            ).map((family) => {
              const isActive = familyFilter === family;
              const count = familyCounts[family] ?? 0;
              return (
                <button
                  key={family}
                  type="button"
                  className={`oc-btn oc-btn--xs ${
                    isActive ? 'oc-btn--cta' : 'oc-btn--ghost'
                  }`}
                  onClick={() => setFamilyFilter(family)}
                >
                  <span className="oc-mono">{family === 'ALL' ? 'ALL MOUNTED' : family}</span>
                  <span
                    className="oc-mono oc-tabular"
                    style={{
                      opacity: 0.75,
                      fontSize: 10,
                    }}
                  >
                    ({count})
                  </span>
                </button>
              );
            })}
          </div>
          <span className="oc-mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
            2 empty slots ready (SURFACE-COMPILER, CAUSAL-EVAL)
          </span>
        </div>
        <div className="oc-table-wrap">
          <table className="oc-table">
            <thead>
              <tr>
                <th>extension_id</th>
                <th>family</th>
                <th>active_epoch</th>
                <th>semver</th>
                <th>target_layer</th>
                <th>target_ring</th>
                <th>status</th>
                <th>manifest_digest</th>
              </tr>
            </thead>
            <tbody>
              {filteredExtensions.length === 0 ? (
                <tr>
                  <td
                    colSpan={8}
                    className="oc-mono"
                    style={{
                      textAlign: 'center',
                      padding: '24px 12px',
                      color: 'var(--text-muted)',
                      fontSize: 11.5,
                    }}
                  >
                    No extensions mounted in {familyFilter}. Registry slot ready for L1–L3
                    signed manifest registration.
                  </td>
                </tr>
              ) : (
                filteredExtensions.map((ext) => {
                  const isBeingSwapped =
                    activeSwap?.extension_id === ext.extension_id &&
                    phase !== 'PHASE_4_RETIRE_OLD' &&
                    phase !== 'ROLLED_BACK';
                  const isTargeted =
                    !activeSwapLive && targetExtId === ext.extension_id;
                  return (
                    <tr
                      key={`${ext.family}:${ext.extension_id}`}
                      onClick={() => {
                        if (!activeSwapLive) {
                          setTargetExtId(ext.extension_id);
                        }
                      }}
                      title={
                        activeSwapLive
                          ? 'Finish or rollback active swap before switching targets'
                          : `Click to target ${ext.extension_id} in Hot-Swap FSM`
                      }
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
                          <Puzzle
                            size={13}
                            style={{
                              color: isBeingSwapped || isTargeted
                                ? 'var(--text-primary)'
                                : 'var(--text-muted)',
                              flexShrink: 0,
                            }}
                          />
                          <span
                            className="oc-mono"
                            style={{ color: 'var(--text-primary)', fontWeight: 600 }}
                          >
                            {ext.extension_id}
                          </span>
                          {isBeingSwapped ? (
                            <StatusPill status="SWAPPING" tone="info" dot />
                          ) : isTargeted ? (
                            <StatusPill status="TARGETED" tone="neutral" />
                          ) : null}
                        </div>
                      </td>
                      <td className="oc-mono" style={{ fontSize: 11, color: '#93c5fd' }}>
                        {ext.family}
                      </td>
                      <td className="oc-mono oc-tabular" style={{ color: 'var(--text-primary)' }}>
                        epoch #{ext.active_epoch}
                      </td>
                      <td className="oc-mono oc-tabular" style={{ color: 'var(--text-secondary)' }}>
                        v{ext.semver}
                      </td>
                      <td>
                        <StatusPill
                          status={`L${ext.target_layer}`}
                          tone={resolveLayerTone(ext.target_layer)}
                        />
                      </td>
                      <td className="oc-mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                        {ext.target_ring}
                      </td>
                      <td>
                        <StatusPill status={ext.status} dot />
                      </td>
                      <td>
                        <DigestBadge digest={ext.manifest_digest_hex} head={6} tail={6} />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </PanelCard>
    </div>
  );
}

export default ExtensionHotSwapView;
