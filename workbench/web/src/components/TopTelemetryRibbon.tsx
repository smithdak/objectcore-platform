import { useEffect, useRef, useState } from 'react';
import { AlertOctagon, ChevronDown, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import { resetBreaker, setCoord, tripBreaker } from '../api/client.js';
import type { AutonomyTier, BrlcCoord, WorkbenchSnapshot, WorkbenchViewId } from '../api/types.js';
import { DigestBadge, StatusPill } from './Primitives.js';

export interface TopTelemetryRibbonProps {
  snapshot: WorkbenchSnapshot;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
  onChangeCoord?: (coord: BrlcCoord) => void | Promise<void>;
  onTripBreaker?: (reason?: string) => void | Promise<void>;
  onResetBreaker?: () => void | Promise<void>;
  onNavigate?: (view: WorkbenchViewId) => void;
  showSpecs?: boolean;
  onToggleSpecs?: () => void;
  busy?: boolean;
}

const DEFAULT_BRLC_OPTIONS = {
  brand: ['objectcore.ai', 'objectcore-enterprise'],
  region: ['US', 'EU', 'JP', 'GLOBAL'],
  locale: ['en-US', 'de-DE', 'en-GB', 'ja-JP'],
  channel: ['human_web', 'agent_mcp', 'api_protocol'],
} as const;

function withCurrentOption(base: readonly string[], current: string): string[] {
  if (!current || base.includes(current)) return [...base];
  return [current, ...base];
}

function getAutonomyStyle(tier: AutonomyTier): {
  color: string;
  borderColor: string;
  backgroundColor: string;
} {
  switch (tier) {
    case 'A0':
      return {
        color: 'var(--status-critical)',
        borderColor: 'var(--status-critical-border)',
        backgroundColor: 'var(--status-critical-dim)',
      };
    case 'A1':
    case 'A2':
      return {
        color: 'var(--status-caution)',
        borderColor: 'var(--status-caution-border)',
        backgroundColor: 'var(--status-caution-dim)',
      };
    case 'A3':
      return {
        color: 'var(--status-info)',
        borderColor: 'var(--status-info-border)',
        backgroundColor: 'var(--status-info-dim)',
      };
    case 'A4':
      return {
        color: 'var(--status-nominal)',
        borderColor: 'var(--status-nominal-border)',
        backgroundColor: 'var(--status-nominal-dim)',
      };
  }
}

export function TopTelemetryRibbon({
  snapshot,
  onSnapshotUpdate,
  onChangeCoord,
  onTripBreaker,
  onResetBreaker,
  onNavigate,
  showSpecs = false,
  onToggleSpecs,
  busy = false,
}: TopTelemetryRibbonProps) {
  const [openPopover, setOpenPopover] = useState<'tcb' | 'brlc' | 'breaker' | null>(null);
  const [tripReason, setTripReason] = useState('Operator emergency isolation');
  const [pendingAction, setPendingAction] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const tcbRef = useRef<HTMLDivElement>(null);
  const brlcRef = useRef<HTMLDivElement>(null);
  const breakerRef = useRef<HTMLDivElement>(null);

  const isTripped = snapshot.breaker_state === 'TRIPPED_FROZEN';
  const isBusy = busy || pendingAction;

  useEffect(() => {
    if (!openPopover) return;
    const handlePointerDown = (event: MouseEvent) => {
      const target = event.target as Node | null;
      if (!target) return;
      if (openPopover === 'tcb' && tcbRef.current && !tcbRef.current.contains(target)) {
        setOpenPopover(null);
      }
      if (openPopover === 'brlc' && brlcRef.current && !brlcRef.current.contains(target)) {
        setOpenPopover(null);
      }
      if (openPopover === 'breaker' && breakerRef.current && !breakerRef.current.contains(target)) {
        setOpenPopover(null);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpenPopover(null);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [openPopover]);

  const handleAxisChange = async (axis: keyof BrlcCoord, value: string) => {
    const nextCoord: BrlcCoord = {
      ...snapshot.coord,
      [axis]: value,
    };
    setActionError(null);
    if (onChangeCoord) {
      await onChangeCoord(nextCoord);
      return;
    }
    try {
      setPendingAction(true);
      const updated = await setCoord(nextCoord);
      onSnapshotUpdate?.(updated);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to update BRLC coordinate');
    } finally {
      setPendingAction(false);
    }
  };

  const handleConfirmTrip = async () => {
    setActionError(null);
    if (onTripBreaker) {
      await onTripBreaker(tripReason.trim() || undefined);
      setOpenPopover(null);
      return;
    }
    try {
      setPendingAction(true);
      const updated = await tripBreaker(tripReason.trim() || undefined);
      onSnapshotUpdate?.(updated);
      setOpenPopover(null);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to trip circuit breaker');
    } finally {
      setPendingAction(false);
    }
  };

  const handleConfirmReset = async () => {
    setActionError(null);
    if (onResetBreaker) {
      await onResetBreaker();
      setOpenPopover(null);
      return;
    }
    try {
      setPendingAction(true);
      const updated = await resetBreaker('human');
      onSnapshotUpdate?.(updated);
      setOpenPopover(null);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to reset circuit breaker');
    } finally {
      setPendingAction(false);
    }
  };

  const brandOptions = withCurrentOption(DEFAULT_BRLC_OPTIONS.brand, snapshot.coord.brand);
  const regionOptions = withCurrentOption(DEFAULT_BRLC_OPTIONS.region, snapshot.coord.region);
  const localeOptions = withCurrentOption(DEFAULT_BRLC_OPTIONS.locale, snapshot.coord.locale);
  const channelOptions = withCurrentOption(DEFAULT_BRLC_OPTIONS.channel, snapshot.coord.channel);

  const autonomyStyle = getAutonomyStyle(snapshot.autonomy_tier);

  return (
    <header className="oc-ribbon" role="banner">
      {/* Left: Geometric Mark + Wordmark + Clickable L0 TCB Trust Anchor */}
      <div className="oc-ribbon-group">
        <div className="oc-brand-mark">
          <svg
            width="20"
            height="20"
            viewBox="0 0 24 24"
            fill="none"
            aria-hidden="true"
            style={{ flexShrink: 0 }}
          >
            <polygon
              points="12,2 21,7 21,17 12,22 3,17 3,7"
              stroke="#F4F4F5"
              strokeWidth="1.5"
              fill="rgba(255,255,255,0.03)"
            />
            <polygon
              points="12,6.5 16.8,9.25 16.8,14.75 12,17.5 7.2,14.75 7.2,9.25"
              stroke={isTripped ? '#EF4444' : '#10B981'}
              strokeWidth="1.4"
              fill="none"
            />
            <circle cx="12" cy="12" r="1.6" fill="#3B82F6" />
          </svg>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: 6 }}>
            <span className="oc-brand-wordmark">OBJECTCORE</span>
            {showSpecs ? <span className="oc-brand-sub">L0–L4</span> : null}
          </div>
        </div>

        <div ref={tcbRef} style={{ position: 'relative' }}>
          <button
            type="button"
            className={`oc-tcb-trigger ${isTripped ? 'is-frozen' : ''}`}
            onClick={() => setOpenPopover((prev) => (prev === 'tcb' ? null : 'tcb'))}
            aria-expanded={openPopover === 'tcb'}
            title="Inspect Core Security Lock & Cryptographic Anchor"
          >
            <span
              className={`oc-live-dot ${isTripped ? 'oc-live-dot--critical' : ''}`}
              aria-hidden="true"
            />
            <span>{isTripped ? 'Core Frozen' : 'Core Locked'}</span>
            <ChevronDown size={11} strokeWidth={2} />
          </button>

          {openPopover === 'tcb' ? (
            <div
              className="oc-popover oc-popover--left"
              role="dialog"
              aria-label="Trust Anchor and Revocation Frontier"
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: 10,
                  paddingBottom: 8,
                  borderBottom: '1px solid var(--border-hairline)',
                }}
              >
                <span className="oc-section-label">L0 TRUST ANCHOR &amp; FRONTIER</span>
                <StatusPill status={isTripped ? 'FROZEN' : 'FRESH'} dot />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 11.5 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Genesis Root</span>
                  <span className="oc-mono" style={{ color: 'var(--text-primary)' }}>
                    {snapshot.genesis_id} ({snapshot.genesis_stage})
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ color: 'var(--text-muted)' }}>BLAKE3 Anchor</span>
                  <DigestBadge digest={snapshot.tcb_root_anchor_hex} head={6} tail={6} />
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ color: 'var(--text-muted)' }}>RevocationFrontier</span>
                  <span className="oc-mono" style={{ color: 'var(--status-nominal)' }}>
                    EPOCH #{snapshot.frontier_epoch}
                  </span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Frontier Staleness</span>
                  <span className="oc-mono" style={{ color: 'var(--text-secondary)' }}>
                    0ms skew · SEALED
                  </span>
                </div>
              </div>
            </div>
          ) : null}
        </div>
      </div>

      {/* Center: Compact Clickable 4D BRLC Coordinate Pill + Context Popover */}
      <div className="oc-ribbon-group">
        <div ref={brlcRef} style={{ position: 'relative' }}>
          <button
            type="button"
            className="oc-brlc-trigger"
            onClick={() => {
              setActionError(null);
              setOpenPopover((prev) => (prev === 'brlc' ? null : 'brlc'));
            }}
            aria-expanded={openPopover === 'brlc'}
            aria-label="Open 4D BRLC Lattice Coordinate selector"
            title="Switch active market, language, and channel"
          >
            <span style={{ color: 'var(--text-muted)', fontSize: 10, fontWeight: 600 }}>Region</span>
            <span style={{ color: '#93c5fd' }}>
              {snapshot.coord.region} · {snapshot.coord.locale}
            </span>
            <span style={{ color: 'var(--text-muted)' }}>·</span>
            <span style={{ color: 'var(--text-secondary)' }}>
              {snapshot.coord.channel === 'human_web'
                ? 'Web'
                : snapshot.coord.channel === 'agent_mcp'
                  ? 'Agent MCP'
                  : 'API'}
            </span>
            <ChevronDown size={11} style={{ color: 'var(--text-muted)' }} />
          </button>

          {openPopover === 'brlc' ? (
            <div
              className="oc-popover oc-popover--left"
              role="dialog"
              aria-label="4D BRLC Lattice Coordinate Context"
              style={{ width: 392 }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: 8,
                  paddingBottom: 8,
                  borderBottom: '1px solid var(--border-hairline)',
                }}
              >
                <span className="oc-section-label">ACTIVE LATTICE COORDINATE (BRLC)</span>
                <StatusPill status="LIVE CONTEXT" tone="nominal" dot />
              </div>

              <p style={{ fontSize: 11.5, color: 'var(--text-secondary)', lineHeight: 1.45, marginBottom: 10 }}>
                Projected dynamically across Dual-Surface Studio (Human Web UI + Agent Protocols) and
                Autonomous Growth experiments.
              </p>

              {/* Quick Presets */}
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 12 }}>
                {(
                  [
                    {
                      label: 'US · English · Web',
                      coord: { brand: 'objectcore.ai', region: 'US', locale: 'en-US', channel: 'human_web' },
                    },
                    {
                      label: 'EU · German · Agent MCP',
                      coord: { brand: 'objectcore.ai', region: 'EU', locale: 'de-DE', channel: 'agent_mcp' },
                    },
                    {
                      label: 'JP · Japanese · API',
                      coord: { brand: 'objectcore.ai', region: 'JP', locale: 'ja-JP', channel: 'api_protocol' },
                    },
                  ] as const
                ).map((preset) => {
                  const active =
                    snapshot.coord.brand === preset.coord.brand &&
                    snapshot.coord.region === preset.coord.region &&
                    snapshot.coord.locale === preset.coord.locale &&
                    snapshot.coord.channel === preset.coord.channel;
                  return (
                    <button
                      key={preset.label}
                      type="button"
                      disabled={isBusy}
                      className={`oc-btn oc-btn--xs ${active ? 'oc-btn--cta' : ''}`}
                      onClick={() => {
                        void (async () => {
                          if (onChangeCoord) {
                            await onChangeCoord(preset.coord);
                          } else {
                            setPendingAction(true);
                            try {
                              const updated = await setCoord(preset.coord);
                              onSnapshotUpdate?.(updated);
                            } finally {
                              setPendingAction(false);
                            }
                          }
                          setOpenPopover(null);
                        })();
                      }}
                    >
                      {preset.label}
                    </button>
                  );
                })}
              </div>

              {/* 4 Labeled Axes */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                  gap: 8,
                }}
              >
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <span className="oc-section-label">Brand</span>
                  <select
                    className="oc-select"
                    aria-label="Brand"
                    value={snapshot.coord.brand}
                    disabled={isBusy}
                    onChange={(e) => {
                      const val = e.target.value;
                      e.currentTarget.blur();
                      void handleAxisChange('brand', val);
                    }}
                  >
                    {brandOptions.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </label>

                <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <span className="oc-section-label">Region</span>
                  <select
                    className="oc-select"
                    aria-label="Region"
                    value={snapshot.coord.region}
                    disabled={isBusy}
                    onChange={(e) => {
                      const val = e.target.value;
                      e.currentTarget.blur();
                      void handleAxisChange('region', val);
                    }}
                  >
                    {regionOptions.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </label>

                <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <span className="oc-section-label">Locale</span>
                  <select
                    className="oc-select"
                    aria-label="Locale"
                    value={snapshot.coord.locale}
                    disabled={isBusy}
                    onChange={(e) => {
                      const val = e.target.value;
                      e.currentTarget.blur();
                      void handleAxisChange('locale', val);
                    }}
                  >
                    {localeOptions.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </label>

                <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <span className="oc-section-label">Channel</span>
                  <select
                    className="oc-select"
                    aria-label="Channel"
                    value={snapshot.coord.channel}
                    disabled={isBusy}
                    onChange={(e) => {
                      const val = e.target.value;
                      e.currentTarget.blur();
                      void handleAxisChange('channel', val);
                    }}
                  >
                    {channelOptions.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
            </div>
          ) : null}
        </div>
      </div>

      {/* Right: Optional TX Counter + Clickable Autonomy + Kill Switch + Specs Toggle */}
      <div className="oc-ribbon-group">
        {showSpecs ? (
          <div className="oc-tx-counter" title="Monotonic Bitemporal Lattice TX Counter">
            <span style={{ color: 'var(--text-muted)' }}>TX</span>
            <strong>#{String(snapshot.tx_counter).padStart(5, '0')}</strong>
          </div>
        ) : null}

        <button
          type="button"
          className="oc-autonomy-chip"
          style={{ ...autonomyStyle, cursor: onNavigate ? 'pointer' : 'default' }}
          onClick={() => onNavigate?.('mission-control')}
          title={`AI Autonomy Tier ${snapshot.autonomy_tier} (Max Safe Ceiling ${snapshot.autonomy_ceiling}) — click to adjust`}
        >
          <span>Autonomy:</span>
          <span>{snapshot.autonomy_tier}</span>
          {showSpecs ? (
            <span style={{ opacity: 0.65, fontSize: 10 }}>/ {snapshot.autonomy_ceiling}</span>
          ) : null}
        </button>

        <div ref={breakerRef} style={{ position: 'relative' }}>
          <button
            type="button"
            className={`oc-breaker-btn ${isTripped ? 'is-tripped' : 'is-armed'}`}
            onClick={() => {
              setActionError(null);
              setOpenPopover((prev) => (prev === 'breaker' ? null : 'breaker'));
            }}
            aria-expanded={openPopover === 'breaker'}
          >
            {isTripped ? (
              <AlertOctagon size={13} strokeWidth={2.2} />
            ) : (
              <ShieldCheck size={13} strokeWidth={2.2} />
            )}
            <span>{isTripped ? 'Kill Switch: Frozen' : 'Kill Switch: Armed'}</span>
          </button>

          {openPopover === 'breaker' ? (
            <div
              className="oc-popover oc-popover--right"
              role="dialog"
              aria-label="Global Circuit Breaker Control"
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: 10,
                  paddingBottom: 8,
                  borderBottom: '1px solid var(--border-hairline)',
                }}
              >
                <span className="oc-section-label">GLOBAL CIRCUIT BREAKER (S09)</span>
                <StatusPill
                  status={isTripped ? 'TRIPPED_FROZEN' : 'ARMED_NOMINAL'}
                  pulse={isTripped}
                  dot={!isTripped}
                />
              </div>

              {isTripped ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 12 }}>
                  <div
                    style={{
                      padding: '8px 10px',
                      backgroundColor: 'var(--status-critical-dim)',
                      border: '1px solid var(--status-critical-border)',
                      borderRadius: 'var(--radius-xs)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    <div
                      className="oc-mono"
                      style={{ fontSize: 10.5, color: 'var(--status-critical)', marginBottom: 4 }}
                    >
                      AUTONOMY CLAMPED TO A0 · STATECHARTS FROZEN
                    </div>
                    <div style={{ color: 'var(--text-secondary)', fontSize: 11.5 }}>
                      Reason: {snapshot.breaker_reason ?? 'Emergency freeze active'}
                    </div>
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.4 }}>
                    <Lock size={11} style={{ display: 'inline', marginRight: 5, verticalAlign: -1 }} />
                    INV-CTRL-006: Autonomous agents are forbidden from resetting. Requires verified{' '}
                    <span className="oc-mono">HUMAN_ROOT</span> 2-of-3 quorum attestation.
                  </div>
                  {actionError ? (
                    <div className="oc-mono" style={{ fontSize: 11, color: 'var(--status-critical)' }}>
                      {actionError}
                    </div>
                  ) : null}
                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                    <button
                      type="button"
                      className="oc-btn oc-btn--sm oc-btn--ghost"
                      onClick={() => setOpenPopover(null)}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="oc-btn oc-btn--sm oc-btn--nominal"
                      disabled={isBusy}
                      onClick={() => void handleConfirmReset()}
                    >
                      Human Reset (2-of-3 Quorum)
                    </button>
                  </div>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 12 }}>
                  <p style={{ color: 'var(--text-secondary)', fontSize: 11.5, lineHeight: 1.45 }}>
                    Tripping the Global Circuit Breaker atomically clamps autonomy across the
                    lattice to <span className="oc-mono">A0</span> and propagates{' '}
                    <span className="oc-mono">CIRCUIT_BREAK</span> across S03 statecharts.
                  </p>
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <span className="oc-section-label">Freeze Reason</span>
                    <input
                      type="text"
                      className="oc-input"
                      value={tripReason}
                      onChange={(e) => setTripReason(e.target.value)}
                      placeholder="Operator emergency isolation"
                    />
                  </label>
                  {actionError ? (
                    <div className="oc-mono" style={{ fontSize: 11, color: 'var(--status-critical)' }}>
                      {actionError}
                    </div>
                  ) : null}
                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                    <button
                      type="button"
                      className="oc-btn oc-btn--sm oc-btn--ghost"
                      onClick={() => setOpenPopover(null)}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="oc-btn oc-btn--sm oc-btn--danger"
                      disabled={isBusy}
                      onClick={() => void handleConfirmTrip()}
                    >
                      <ShieldAlert size={12} />
                      Confirm Atomic Trip
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : null}
        </div>

        {onToggleSpecs ? (
          <button
            type="button"
            className={`oc-btn oc-btn--xs oc-mono ${showSpecs ? 'oc-btn--cta' : ''}`}
            onClick={onToggleSpecs}
            title="Show or hide protocol transaction counters & engineering codes"
            aria-pressed={showSpecs}
          >
            Specs
          </button>
        ) : null}
      </div>
    </header>
  );
}
