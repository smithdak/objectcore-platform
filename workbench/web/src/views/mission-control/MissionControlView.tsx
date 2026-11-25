import { useState } from 'react';
import {
  AlertOctagon,
  FilePlus2,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  UserX,
  XCircle,
} from 'lucide-react';
import {
  assembleDossier,
  resetBreaker,
  submitDossierDecision,
  tripBreaker,
  WorkbenchApiError,
} from '../../api/client.js';
import type { WorkbenchSnapshot } from '../../api/types.js';
import { Disclosure, PanelCard, StatusPill, ViewHeader } from '../../components/Primitives.js';
import { AutonomyDial } from './AutonomyDial.js';
import { BlastRadiusGraph } from './BlastRadiusGraph.js';
import { SignOffFsmDiagram } from './SignOffFsmDiagram.js';

export interface MissionControlViewProps {
  snapshot: WorkbenchSnapshot;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
}

function isTerminalFsmState(state: string): boolean {
  const normalized = state.trim();
  return (
    normalized === 'Approved' ||
    normalized === 'Rejected' ||
    normalized === 'Expired' ||
    normalized === 'CircuitBroken'
  );
}

export function MissionControlView({
  snapshot,
  onSnapshotUpdate,
}: MissionControlViewProps) {
  const [assembling, setAssembling] = useState(false);
  const [pendingVote, setPendingVote] = useState<string | null>(null);
  const [voteError, setVoteError] = useState<{ code: string; message: string } | null>(null);

  const [breakerBusy, setBreakerBusy] = useState<string | null>(null);
  const [breakerFeedback, setBreakerFeedback] = useState<{
    kind: 'error' | 'success';
    code?: string;
    message: string;
  } | null>(null);

  const dossier = snapshot.dossier;
  const isTerminal = isTerminalFsmState(dossier.fsm_state);
  const isTripped = snapshot.breaker_state === 'TRIPPED_FROZEN';
  const frozenL4Count = snapshot.subsystems.filter(
    (s) => s.layer === 4 && s.status === 'FROZEN',
  ).length;

  const activeDossierError = voteError ?? dossier.last_decision_error ?? null;

  const handleAssembleFreshDossier = async () => {
    setAssembling(true);
    setVoteError(null);
    try {
      const updated = await assembleDossier();
      onSnapshotUpdate?.(updated);
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) onSnapshotUpdate?.(err.snapshot);
        setVoteError({ code: err.code, message: err.message });
      } else {
        setVoteError({
          code: 'E_CTRL_ASSEMBLE_FAILED',
          message: err instanceof Error ? err.message : 'Failed to create proposal.',
        });
      }
    } finally {
      setAssembling(false);
    }
  };

  const handleVote = async (
    key: string,
    role: 'custodian1' | 'custodian2' | 'proposer',
    decision: 'APPROVE' | 'REJECT',
  ) => {
    setPendingVote(key);
    setVoteError(null);
    try {
      const updated = await submitDossierDecision({ role, decision });
      onSnapshotUpdate?.(updated);
      if (updated.dossier.last_decision_error) {
        setVoteError(updated.dossier.last_decision_error);
      }
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) onSnapshotUpdate?.(err.snapshot);
        setVoteError({ code: err.code, message: err.message });
      } else {
        setVoteError({
          code: 'E_CTRL_VOTE_FAILED',
          message: err instanceof Error ? err.message : 'Approval submission failed.',
        });
      }
    } finally {
      setPendingVote(null);
    }
  };

  const handleTripBreaker = async () => {
    setBreakerBusy('trip');
    setBreakerFeedback(null);
    try {
      const updated = await tripBreaker('OPERATOR_DRIFT_FREEZE');
      onSnapshotUpdate?.(updated);
      setBreakerFeedback({
        kind: 'success',
        message: `Kill switch engaged — AI autonomy clamped to ${updated.autonomy_tier}.`,
      });
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) onSnapshotUpdate?.(err.snapshot);
        setBreakerFeedback({ kind: 'error', code: err.code, message: err.message });
      } else {
        setBreakerFeedback({
          kind: 'error',
          code: 'E_CTRL_BREAKER_TRIP_FAILED',
          message: err instanceof Error ? err.message : 'Failed to trip breaker.',
        });
      }
    } finally {
      setBreakerBusy(null);
    }
  };

  const handleResetBreaker = async (caller: 'human' | 'agent') => {
    setBreakerBusy(caller);
    setBreakerFeedback(null);
    try {
      const updated = await resetBreaker(caller);
      onSnapshotUpdate?.(updated);
      setBreakerFeedback({
        kind: 'success',
        message: `Human quorum verified — system restored to ${updated.breaker_state}.`,
      });
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) onSnapshotUpdate?.(err.snapshot);
        setBreakerFeedback({ kind: 'error', code: err.code, message: err.message });
      } else {
        setBreakerFeedback({
          kind: 'error',
          code: 'E_CTRL_BREAKER_RESET_FAILED',
          message: err instanceof Error ? err.message : 'Breaker reset rejected.',
        });
      }
    } finally {
      setBreakerBusy(null);
    }
  };

  const hasCustodian1 = dossier.collected_signer_ids.some((id) =>
    id.includes('custodian-1'),
  );
  const impactPct = (dossier.blast_radius.impact_score_bps / 100).toFixed(0);
  const stepCue = isTripped
    ? 'Kill switch active — AI autonomy is clamped to A0.'
    : dossier.fsm_state === 'Approved'
      ? 'Approved by 2 independent reviewers. Ready to deploy or create a new proposal.'
      : dossier.fsm_state === 'Rejected'
        ? 'Proposal rejected. Create a new proposal when ready.'
        : dossier.fsm_state === 'CircuitBroken' || dossier.fsm_state === 'Expired'
          ? `Proposal closed (${dossier.fsm_state}). Create a new proposal when ready.`
          : !hasCustodian1
            ? 'Step 1 of 2: Approve as Reviewer 1 to start sign-off.'
            : 'Step 2 of 2: Approve as Reviewer 2 to complete quorum.';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ViewHeader
        title="Approvals & Kill Switch"
        description="Require two human approvals before changes go live, set AI autonomy limits, or freeze AI instantly."
        right={
          <button
            type="button"
            className={`oc-btn oc-btn--sm ${isTerminal ? 'oc-btn--cta' : ''}`}
            onClick={handleAssembleFreshDossier}
            disabled={assembling}
          >
            <FilePlus2 size={13} />
            {assembling ? 'Creating…' : 'New Proposal'}
          </button>
        }
      />

      {/* Main 2-Column Workspace */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(0, 1.05fr) minmax(0, 0.95fr)',
          gap: 16,
          alignItems: 'start',
        }}
      >
        {/* Left: Pending Change Approval */}
        <PanelCard
          title="Pending Change"
          subtitle={dossier.title}
          actions={
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <StatusPill
                status={`${dossier.blast_radius.computed_tier} Impact · ${impactPct}%`}
                tone={dossier.blast_radius.computed_tier === 'LOW' ? 'info' : 'caution'}
              />
              <StatusPill
                status={`${dossier.collected_signer_ids.length}/${dossier.required_quorum_m} Approved`}
                tone={
                  dossier.fsm_state === 'Approved'
                    ? 'nominal'
                    : dossier.fsm_state === 'Rejected' || dossier.fsm_state === 'CircuitBroken'
                      ? 'critical'
                      : 'caution'
                }
                dot
              />
            </div>
          }
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* Next Step Cue */}
            <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{stepCue}</div>

            {/* 2-Step Approval Progress */}
            <div
              style={{
                padding: '10px 12px',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-hairline)',
                borderRadius: 'var(--radius-xs)',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 11.5 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Independent Human Sign-Off</span>
                <span className="oc-mono" style={{ color: 'var(--text-primary)' }}>
                  {dossier.collected_signer_ids.length} of {dossier.required_quorum_m}
                </span>
              </div>

              <div
                style={{
                  height: 6,
                  width: '100%',
                  backgroundColor: 'rgba(255,255,255,0.06)',
                  borderRadius: 1,
                  overflow: 'hidden',
                }}
              >
                <div
                  style={{
                    height: '100%',
                    width: `${Math.min(
                      100,
                      (dossier.collected_signer_ids.length /
                        Math.max(1, dossier.required_quorum_m)) *
                        100,
                    )}%`,
                    backgroundColor:
                      dossier.fsm_state === 'Approved'
                        ? 'var(--status-nominal)'
                        : dossier.fsm_state === 'Rejected' ||
                            dossier.fsm_state === 'CircuitBroken'
                          ? 'var(--status-critical)'
                          : 'var(--status-info)',
                    transition: 'width 180ms ease',
                  }}
                />
              </div>

              {dossier.collected_signer_ids.length > 0 ? (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {dossier.collected_signer_ids.map((sid) => (
                    <span
                      key={sid}
                      className="oc-mono"
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 5,
                        padding: '2px 7px',
                        borderRadius: 'var(--radius-xs)',
                        backgroundColor: 'var(--status-nominal-dim)',
                        border: '1px solid var(--status-nominal-border)',
                        color: 'var(--status-nominal)',
                        fontSize: 10.5,
                      }}
                    >
                      <UserCheck size={11} />
                      {sid}
                    </span>
                  ))}
                </div>
              ) : null}
            </div>

            {/* Single Context-Aware Primary Action + Secondary Reject */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              {isTerminal ? (
                <button
                  type="button"
                  className="oc-btn oc-btn--cta"
                  onClick={handleAssembleFreshDossier}
                  disabled={assembling}
                >
                  <FilePlus2 size={14} />
                  <span>{assembling ? 'Creating Proposal…' : 'Create New Proposal'}</span>
                </button>
              ) : !hasCustodian1 ? (
                <button
                  type="button"
                  className="oc-btn oc-btn--cta"
                  disabled={pendingVote !== null}
                  onClick={() => handleVote('custodian1-approve', 'custodian1', 'APPROVE')}
                >
                  <UserCheck size={14} />
                  <span>
                    {pendingVote === 'custodian1-approve'
                      ? 'Approving…'
                      : 'Approve as Reviewer 1'}
                  </span>
                </button>
              ) : (
                <button
                  type="button"
                  className="oc-btn oc-btn--cta"
                  disabled={pendingVote !== null}
                  onClick={() => handleVote('custodian2-approve', 'custodian2', 'APPROVE')}
                >
                  <ShieldCheck size={14} />
                  <span>
                    {pendingVote === 'custodian2-approve'
                      ? 'Approving…'
                      : 'Approve as Reviewer 2'}
                  </span>
                </button>
              )}

              {!isTerminal ? (
                <button
                  type="button"
                  className="oc-btn oc-btn--danger"
                  disabled={pendingVote !== null}
                  onClick={() => handleVote('custodian1-reject', 'custodian1', 'REJECT')}
                >
                  <XCircle size={14} />
                  <span>{pendingVote === 'custodian1-reject' ? 'Rejecting…' : 'Reject'}</span>
                </button>
              ) : null}
            </div>

            {/* Active Veto Error Banner */}
            {activeDossierError ? (
              <div
                role="alert"
                className="oc-mono"
                style={{
                  padding: '9px 11px',
                  borderRadius: 'var(--radius-xs)',
                  border: '1px solid var(--status-critical-border)',
                  backgroundColor: 'var(--status-critical-dim)',
                  color: 'var(--status-critical)',
                  display: 'flex',
                  alignItems: 'flex-start',
                  gap: 8,
                }}
              >
                <ShieldAlert size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0 }}>
                  <strong style={{ fontSize: 11.5 }}>{activeDossierError.code}</strong>
                  <span style={{ fontSize: 11, color: 'var(--text-primary)', lineHeight: 1.4 }}>
                    {activeDossierError.message}
                  </span>
                </div>
              </div>
            ) : null}

            {/* Progressive Disclosure for Adversarial Self-Approval Test */}
            <Disclosure
              label="Safety Test: Separation of Duties"
              summary="Verify proposers cannot approve their own changes"
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                  Attempts to sign as the original proposer — blocked by INV-CTRL-007.
                </span>
                <button
                  type="button"
                  className="oc-btn oc-btn--sm"
                  style={{
                    borderColor: 'var(--status-caution-border)',
                    backgroundColor: 'var(--status-caution-dim)',
                    color: '#FCD34D',
                  }}
                  disabled={pendingVote !== null}
                  onClick={() => handleVote('proposer-self-approve', 'proposer', 'APPROVE')}
                >
                  <UserX size={13} />
                  <span>
                    {pendingVote === 'proposer-self-approve'
                      ? 'Testing Rule…'
                      : 'Test Blocked Self-Approval'}
                  </span>
                </button>
              </div>
            </Disclosure>
          </div>
        </PanelCard>

        {/* Right Stack: Compact AutonomyDial + Emergency Kill Switch */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <AutonomyDial
            autonomyTier={snapshot.autonomy_tier}
            autonomyCeiling={snapshot.autonomy_ceiling}
            breakerState={snapshot.breaker_state}
            onSnapshotUpdate={onSnapshotUpdate}
          />

          <PanelCard
            title="Emergency Kill Switch"
            subtitle={
              isTripped
                ? `Frozen · ${frozenL4Count} AI divisions halted at A0`
                : 'Instantly freeze all AI divisions & clamp autonomy to A0'
            }
            actions={
              <StatusPill
                status={isTripped ? 'Frozen' : 'Armed'}
                tone={isTripped ? 'critical' : 'nominal'}
                dot
                pulse={isTripped}
              />
            }
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {isTripped ? (
                  <button
                    type="button"
                    className="oc-btn oc-btn--cta"
                    disabled={breakerBusy !== null}
                    onClick={() => handleResetBreaker('human')}
                  >
                    <ShieldCheck size={14} />
                    <span>{breakerBusy === 'human' ? 'Unlocking…' : 'Human Quorum Reset'}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="oc-btn oc-btn--danger"
                    disabled={breakerBusy !== null}
                    onClick={handleTripBreaker}
                  >
                    <AlertOctagon size={14} />
                    <span>{breakerBusy === 'trip' ? 'Freezing AI…' : 'Freeze All AI'}</span>
                  </button>
                )}

                <button
                  type="button"
                  className="oc-btn oc-btn--ghost"
                  disabled={breakerBusy !== null}
                  onClick={() => handleResetBreaker('agent')}
                  title="Proves an AI agent cannot unfreeze the kill switch itself"
                >
                  <ShieldAlert size={13} />
                  <span>
                    {breakerBusy === 'agent' ? 'Testing…' : 'Test AI Self-Reset (Blocked)'}
                  </span>
                </button>
              </div>

              {breakerFeedback ? (
                <div
                  role="alert"
                  className="oc-mono"
                  style={{
                    padding: '8px 10px',
                    borderRadius: 'var(--radius-xs)',
                    border: `1px solid ${
                      breakerFeedback.kind === 'error'
                        ? 'var(--status-critical-border)'
                        : 'var(--status-nominal-border)'
                    }`,
                    backgroundColor:
                      breakerFeedback.kind === 'error'
                        ? 'var(--status-critical-dim)'
                        : 'var(--status-nominal-dim)',
                    color:
                      breakerFeedback.kind === 'error'
                        ? 'var(--status-critical)'
                        : 'var(--status-nominal)',
                    fontSize: 11.5,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 2,
                  }}
                >
                  {breakerFeedback.code ? <strong>{breakerFeedback.code}</strong> : null}
                  <span style={{ color: 'var(--text-primary)', fontSize: 11 }}>
                    {breakerFeedback.message}
                  </span>
                </div>
              ) : null}
            </div>
          </PanelCard>
        </div>
      </div>

      {/* Collapsed Progressive Disclosure: Impact Map & Approval Lifecycle */}
      <Disclosure
        label="Impact Map & Approval Lifecycle"
        summary="Inspect affected routes, claims & sign-off state machine"
      >
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
            gap: 16,
            alignItems: 'stretch',
          }}
        >
          <BlastRadiusGraph blastRadius={dossier.blast_radius} dossierId={dossier.dossier_id} />
          <SignOffFsmDiagram dossier={dossier} />
        </div>
      </Disclosure>
    </div>
  );
}

export default MissionControlView;
