import { useState } from 'react';
import { AlertTriangle, CheckCircle2, Lock, ShieldCheck, Sliders } from 'lucide-react';
import { calibrateAutonomy, WorkbenchApiError } from '../../api/client.js';
import type { AutonomyTier, BreakerState, WorkbenchSnapshot } from '../../api/types.js';
import { PanelCard, StatusPill } from '../../components/Primitives.js';

export interface AutonomyDialProps {
  autonomyTier: AutonomyTier;
  autonomyCeiling: AutonomyTier;
  breakerState: BreakerState;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
}

interface TierSpec {
  tier: AutonomyTier;
  rank: number;
  label: string;
  shortDesc: string;
  accent: string;
}

const TIER_SPECS: readonly TierSpec[] = [
  {
    tier: 'A0',
    rank: 0,
    label: 'Manual',
    shortDesc: 'Zero autonomous writes; breaker floor',
    accent: '#EF4444',
  },
  {
    tier: 'A1',
    rank: 1,
    label: 'Assist',
    shortDesc: 'Read & draft proposals only',
    accent: '#F59E0B',
  },
  {
    tier: 'A2',
    rank: 2,
    label: 'Bounded',
    shortDesc: 'Low-blast proof-carrying execution',
    accent: '#F59E0B',
  },
  {
    tier: 'A3',
    rank: 3,
    label: 'High',
    shortDesc: 'Multi-wave ops (quorum ceiling)',
    accent: '#3B82F6',
  },
  {
    tier: 'A4',
    rank: 4,
    label: 'Full',
    shortDesc: 'Self-host loop max autonomy',
    accent: '#10B981',
  },
];

const TIER_RANK: Record<AutonomyTier, number> = {
  A0: 0,
  A1: 1,
  A2: 2,
  A3: 3,
  A4: 4,
};

export function AutonomyDial({
  autonomyTier,
  autonomyCeiling,
  breakerState,
  onSnapshotUpdate,
}: AutonomyDialProps) {
  const [quorumSigned, setQuorumSigned] = useState(false);
  const [pendingTier, setPendingTier] = useState<AutonomyTier | null>(null);
  const [feedback, setFeedback] = useState<{
    kind: 'error' | 'success';
    code?: string;
    message: string;
  } | null>(null);

  const ceilingRank = TIER_RANK[autonomyCeiling];
  const currentRank = TIER_RANK[autonomyTier];
  const isTripped = breakerState === 'TRIPPED_FROZEN';

  const handleSelectTier = async (targetTier: AutonomyTier) => {
    setPendingTier(targetTier);
    setFeedback(null);
    const isElevation = TIER_RANK[targetTier] > ceilingRank;
    try {
      const updated = await calibrateAutonomy({
        targetTier,
        quorumSigned: isElevation ? quorumSigned : false,
      });
      onSnapshotUpdate?.(updated);
      setFeedback({
        kind: 'success',
        message: isElevation
          ? `Ceiling elevated and calibrated to ${updated.autonomy_tier} via 2-of-3 HUMAN_ROOT quorum.`
          : `Fast-path calibrated to ${updated.autonomy_tier} (within ceiling ${updated.autonomy_ceiling}).`,
      });
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) {
          onSnapshotUpdate?.(err.snapshot);
        }
        setFeedback({
          kind: 'error',
          code: err.code,
          message: err.message,
        });
      } else {
        setFeedback({
          kind: 'error',
          code: 'E_CTRL_CALIBRATION_FAILED',
          message: err instanceof Error ? err.message : 'Autonomy calibration failed.',
        });
      }
    } finally {
      setPendingTier(null);
    }
  };

  return (
    <PanelCard
      title="S05 / S09 Autonomy Dial (A0–A4)"
      subtitle="Asymmetric calibration: fast-path <= ceiling, M-of-N quorum required above ceiling"
      actions={
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span
            className="oc-mono"
            style={{
              padding: '2px 7px',
              borderRadius: 'var(--radius-xs)',
              backgroundColor: 'var(--bg-inset)',
              border: '1px solid var(--border-hairline)',
              fontSize: 11,
              color: 'var(--text-secondary)',
            }}
          >
            CEILING: <strong style={{ color: 'var(--text-primary)' }}>{autonomyCeiling}</strong>
          </span>
          <StatusPill
            status={isTripped ? `${autonomyTier} · FROZEN` : `${autonomyTier} ACTIVE`}
            tone={isTripped ? 'critical' : currentRank >= 3 ? 'info' : 'caution'}
            dot
            pulse={isTripped}
          />
        </div>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {/* Precision Stepped Instrument Bar */}
        <svg
          viewBox="0 0 500 44"
          role="img"
          aria-label={`Autonomy level ${autonomyTier} of ceiling ${autonomyCeiling}`}
          style={{ width: '100%', height: 'auto', display: 'block' }}
        >
          {TIER_SPECS.map((spec, idx) => {
            const segW = 92;
            const gap = 8;
            const x = 4 + idx * (segW + gap);
            const isActiveOrBelow = spec.rank <= currentRank;
            const isCurrent = spec.tier === autonomyTier;
            const isCeiling = spec.tier === autonomyCeiling;
            const aboveCeiling = spec.rank > ceilingRank;

            return (
              <g key={spec.tier}>
                <rect
                  x={x}
                  y={10}
                  width={segW}
                  height={16}
                  rx={2}
                  fill={isActiveOrBelow ? spec.accent : 'rgba(255,255,255,0.04)'}
                  fillOpacity={isActiveOrBelow ? (isCurrent ? 0.34 : 0.16) : 1}
                  stroke={
                    isCurrent
                      ? spec.accent
                      : isCeiling
                        ? '#F59E0B'
                        : 'rgba(255,255,255,0.12)'
                  }
                  strokeWidth={isCurrent ? 1.6 : 1}
                  strokeDasharray={aboveCeiling ? '3 2' : undefined}
                />
                <text
                  x={x + segW / 2}
                  y={21.5}
                  textAnchor="middle"
                  fill={isCurrent ? '#F4F4F5' : aboveCeiling ? '#9CA3AF' : '#D1D5DB'}
                  fontSize={10}
                  fontWeight={isCurrent ? 700 : 600}
                  fontFamily="var(--font-mono)"
                >
                  {spec.tier} · {spec.label.toUpperCase()}
                </text>
                {isCeiling ? (
                  <text
                    x={x + segW / 2}
                    y={39}
                    textAnchor="middle"
                    fill="#F59E0B"
                    fontSize={8.5}
                    fontWeight={600}
                    fontFamily="var(--font-mono)"
                  >
                    ▲ CEILING
                  </text>
                ) : isCurrent ? (
                  <text
                    x={x + segW / 2}
                    y={39}
                    textAnchor="middle"
                    fill={spec.accent}
                    fontSize={8.5}
                    fontWeight={600}
                    fontFamily="var(--font-mono)"
                  >
                    ● LIVE
                  </text>
                ) : null}
              </g>
            );
          })}
        </svg>

        {/* Tactile Stepped Buttons */}
        <div className="oc-dial" role="group" aria-label="Autonomy Tier Selector">
          {TIER_SPECS.map((spec) => {
            const isActive = spec.tier === autonomyTier;
            const requiresQuorum = spec.rank > ceilingRank;
            const isPending = pendingTier === spec.tier;

            return (
              <button
                key={spec.tier}
                type="button"
                className={`oc-dial-step ${isActive ? 'is-active' : ''}`}
                disabled={pendingTier !== null}
                onClick={() => handleSelectTier(spec.tier)}
                title={
                  requiresQuorum
                    ? `${spec.tier} ${spec.label}: exceeds ceiling ${autonomyCeiling} (requires M-of-N quorum)`
                    : `${spec.tier} ${spec.label}: fast-path calibration`
                }
                style={{
                  borderColor: isActive ? spec.accent : undefined,
                  position: 'relative',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                  <span style={{ fontWeight: 700, fontSize: 12, color: isActive ? '#F4F4F5' : spec.accent }}>
                    {spec.tier}
                  </span>
                  {requiresQuorum ? <Lock size={10} style={{ color: 'var(--status-caution)' }} /> : null}
                </div>
                <span style={{ fontSize: 10.5, fontWeight: 600, color: 'var(--text-primary)' }}>
                  {isPending ? 'CALIBRATING…' : spec.label}
                </span>
                <span style={{ fontSize: 9.5, color: 'var(--text-muted)', textAlign: 'center', lineHeight: 1.2 }}>
                  {requiresQuorum ? 'Quorum Req' : 'Fast-Path'}
                </span>
              </button>
            );
          })}
        </div>

        {/* Asymmetric Quorum Calibration Toggle */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 10,
            padding: '8px 10px',
            backgroundColor: 'var(--bg-inset)',
            border: `1px solid ${
              quorumSigned ? 'var(--status-nominal-border)' : 'var(--border-hairline)'
            }`,
            borderRadius: 'var(--radius-xs)',
          }}
        >
          <label
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 8,
              cursor: 'pointer',
              fontSize: 12,
              color: 'var(--text-primary)',
            }}
          >
            <input
              type="checkbox"
              checked={quorumSigned}
              onChange={(e) => {
                setQuorumSigned(e.target.checked);
                setFeedback(null);
              }}
              style={{ accentColor: 'var(--status-nominal)', width: 14, height: 14 }}
            />
            <span className="oc-mono" style={{ fontSize: 11.5 }}>
              Sign Ceiling Elevation with <strong>2-of-3 HUMAN_ROOT Quorum</strong>
            </span>
          </label>

          <span
            className="oc-mono"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 5,
              fontSize: 10.5,
              color: quorumSigned ? 'var(--status-nominal)' : 'var(--status-caution)',
            }}
          >
            {quorumSigned ? <ShieldCheck size={12} /> : <Sliders size={12} />}
            {quorumSigned
              ? 'Quorum attached — A3/A4 elevations authorized'
              : 'Unchecked — clicking > ceiling triggers E_CTRL_AUTONOMY_CEILING_EXCEEDED'}
          </span>
        </div>

        {/* Inline Verdict / Cryptographic Rejection Banner */}
        {feedback ? (
          <div
            role="alert"
            className="oc-mono"
            style={{
              padding: '9px 11px',
              borderRadius: 'var(--radius-xs)',
              border: `1px solid ${
                feedback.kind === 'error'
                  ? 'var(--status-critical-border)'
                  : 'var(--status-nominal-border)'
              }`,
              backgroundColor:
                feedback.kind === 'error'
                  ? 'var(--status-critical-dim)'
                  : 'var(--status-nominal-dim)',
              color:
                feedback.kind === 'error'
                  ? 'var(--status-critical)'
                  : 'var(--status-nominal)',
              fontSize: 11.5,
              display: 'flex',
              alignItems: 'flex-start',
              gap: 8,
            }}
          >
            {feedback.kind === 'error' ? (
              <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
            ) : (
              <CheckCircle2 size={14} style={{ flexShrink: 0, marginTop: 1 }} />
            )}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              {feedback.code ? (
                <strong style={{ fontSize: 11.5 }}>{feedback.code}</strong>
              ) : null}
              <span style={{ color: 'var(--text-primary)', fontSize: 11 }}>{feedback.message}</span>
            </div>
          </div>
        ) : null}
      </div>
    </PanelCard>
  );
}

export default AutonomyDial;
