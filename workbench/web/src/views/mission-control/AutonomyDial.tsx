import { useEffect, useState } from 'react';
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
    label: 'Off',
    shortDesc: 'No AI writes allowed (safe lock)',
    accent: '#EF4444',
  },
  {
    tier: 'A1',
    rank: 1,
    label: 'Draft Only',
    shortDesc: 'AI can read and propose drafts',
    accent: '#F59E0B',
  },
  {
    tier: 'A2',
    rank: 2,
    label: 'Safe Auto',
    shortDesc: 'Low-risk proven changes only',
    accent: '#F59E0B',
  },
  {
    tier: 'A3',
    rank: 3,
    label: 'Multi-Step',
    shortDesc: 'Requires 2-of-3 human ceiling raise',
    accent: '#3B82F6',
  },
  {
    tier: 'A4',
    rank: 4,
    label: 'Full Auto',
    shortDesc: 'Full autonomous company operations',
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

  useEffect(() => {
    setFeedback(null);
  }, [autonomyTier, autonomyCeiling, breakerState]);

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

  const activeSpec = TIER_SPECS.find((s) => s.tier === autonomyTier) ?? TIER_SPECS[2];

  return (
    <PanelCard
      title="AI Autonomy Limit"
      subtitle={`Ceiling ${autonomyCeiling} · Raising above ceiling requires 2-of-3 human quorum`}
      actions={
        <StatusPill
          status={isTripped ? `${autonomyTier} Frozen` : `${autonomyTier} · ${activeSpec.label}`}
          tone={isTripped ? 'critical' : currentRank >= 3 ? 'info' : 'caution'}
          dot
          pulse={isTripped}
        />
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {/* Compact Segmented 5-Tier Control */}
        <div
          className="oc-segmented"
          style={{ width: '100%', display: 'grid', gridTemplateColumns: 'repeat(5, minmax(0, 1fr))' }}
          role="group"
          aria-label="Autonomy Tier Selector"
        >
          {TIER_SPECS.map((spec) => {
            const isActive = spec.tier === autonomyTier;
            const requiresQuorum = spec.rank > ceilingRank;
            const isPending = pendingTier === spec.tier;

            return (
              <button
                key={spec.tier}
                type="button"
                className={`oc-segmented-btn oc-mono ${isActive ? 'is-active' : ''}`}
                style={{
                  height: 30,
                  borderColor: isActive ? spec.accent : undefined,
                  color: isActive ? '#F4F4F5' : undefined,
                }}
                disabled={pendingTier !== null}
                onClick={() => handleSelectTier(spec.tier)}
                title={
                  requiresQuorum
                    ? `${spec.tier} ${spec.label}: exceeds ceiling ${autonomyCeiling} (requires M-of-N quorum)`
                    : `${spec.tier} ${spec.label}: ${spec.shortDesc}`
                }
              >
                <span style={{ color: isActive ? spec.accent : undefined, fontWeight: 700 }}>
                  {isPending ? '…' : spec.tier}
                </span>
                <span style={{ fontSize: 10.5, fontFamily: 'var(--font-sans)' }}>
                  {spec.label}
                </span>
                {requiresQuorum ? <Lock size={10} style={{ color: 'var(--status-caution)' }} /> : null}
              </button>
            );
          })}
        </div>

        <div style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
          <strong style={{ color: 'var(--text-primary)' }}>
            {activeSpec.tier} {activeSpec.label}:
          </strong>{' '}
          {activeSpec.shortDesc}
        </div>

        {/* Asymmetric Quorum Calibration Toggle */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 8,
            padding: '7px 10px',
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
              fontSize: 11.5,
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
            <span>Attach 2-of-3 Human Approval</span>
          </label>

          <span
            className="oc-mono"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 5,
              fontSize: 10.5,
              color: quorumSigned ? 'var(--status-nominal)' : 'var(--text-muted)',
            }}
          >
            {quorumSigned ? <ShieldCheck size={12} /> : <Sliders size={12} />}
            {quorumSigned ? 'A3/A4 unlocked' : 'Above ceiling blocked'}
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
