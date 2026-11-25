import { useState } from 'react';
import {
  AlertOctagon,
  CheckCircle2,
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
import { PanelCard, StatusPill, ViewHeader } from '../../components/Primitives.js';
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
  const [assembleNotice, setAssembleNotice] = useState<string | null>(null);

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
    setAssembleNotice(null);
    try {
      const updated = await assembleDossier();
      onSnapshotUpdate?.(updated);
      setAssembleNotice(
        `Assembled proof-carrying ${updated.dossier.dossier_id} (${updated.dossier.fsm_state})`,
      );
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) onSnapshotUpdate?.(err.snapshot);
        setVoteError({ code: err.code, message: err.message });
      } else {
        setVoteError({
          code: 'E_CTRL_ASSEMBLE_FAILED',
          message: err instanceof Error ? err.message : 'Failed to assemble fresh dossier.',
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
    setAssembleNotice(null);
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
          message: err instanceof Error ? err.message : 'Dossier decision failed.',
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
        message: `GlobalCircuitBreaker tripped (${updated.breaker_reason ?? 'OPERATOR_DRIFT_FREEZE'}) — Autonomy clamped to ${updated.autonomy_tier}.`,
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
        message: `GlobalCircuitBreaker reset by HUMAN_ROOT 2-of-3 quorum -> ${updated.breaker_state}.`,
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
      <ViewHeader
        index="02"
        category="GOVERNANCE & SAFETY · S09"
        title="Human Quorum & Safety Controls"
        description="Inspect a change dossier's blast radius, collect independent human approvals, calibrate AI autonomy, or engage emergency isolation."
        right={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <StatusPill status={dossier.fsm_state} dot />
            <button
              type="button"
              className={`oc-btn oc-btn--sm ${isTerminal ? 'oc-btn--cta' : 'oc-btn--primary'}`}
              onClick={handleAssembleFreshDossier}
              disabled={assembling}
            >
              <FilePlus2 size={13} />
              {assembling ? 'Assembling Dossier…' : 'Assemble Fresh Dossier'}
            </button>
          </div>
        }
      />

      {/* Top Cockpit Bar: Active Dossier Summary */}
      <PanelCard
        title={`S09 Mission Control · ${dossier.title}`}
        subtitle={`Dossier: ${dossier.dossier_id} · Proposer: ${dossier.proposer_id} · Ceremony: ${dossier.ceremony_kind}`}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 12,
          }}
        >
          <div
            className="oc-mono"
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 16,
              flexWrap: 'wrap',
              fontSize: 11.5,
              color: 'var(--text-secondary)',
            }}
          >
            <span>
              QUORUM:{' '}
              <strong style={{ color: 'var(--text-primary)' }}>
                {dossier.collected_signer_ids.length} / {dossier.required_quorum_m}
              </strong>
            </span>
            <span>
              BLAST TIER:{' '}
              <strong style={{ color: 'var(--text-primary)' }}>
                {dossier.blast_radius.computed_tier} ({dossier.blast_radius.impact_score_bps} bps)
              </strong>
            </span>
            <span>
              RECEIPTS:{' '}
              <strong style={{ color: 'var(--text-primary)' }}>{dossier.receipt_count}</strong>
            </span>
            <span>
              CHAIN:{' '}
              <strong
                style={{
                  color: dossier.chain_verified
                    ? 'var(--status-nominal)'
                    : 'var(--status-critical)',
                }}
              >
                {dossier.chain_verified ? 'VERIFIED' : 'INVALID'}
              </strong>
            </span>
          </div>

          {assembleNotice ? (
            <span
              className="oc-mono"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                fontSize: 11,
                color: 'var(--status-nominal)',
              }}
            >
              <CheckCircle2 size={13} />
              {assembleNotice}
            </span>
          ) : null}
        </div>
      </PanelCard>

      {/* Row 1: BlastRadiusGraph + SignOffFsmDiagram */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
          gap: 'var(--space-4)',
          alignItems: 'stretch',
        }}
      >
        <BlastRadiusGraph blastRadius={dossier.blast_radius} dossierId={dossier.dossier_id} />
        <SignOffFsmDiagram dossier={dossier} />
      </div>

      {/* Row 2: Quorum Sign-Off Ceremony Desk (Left) + AutonomyDial & GlobalCircuitBreaker (Right) */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(0, 1.05fr) minmax(0, 0.95fr)',
          gap: 'var(--space-4)',
          alignItems: 'start',
        }}
      >
        {/* Quorum Sign-Off Ceremony Desk */}
        <PanelCard
          title="Quorum Sign-Off Ceremony Desk (OC-CTR-CTRL-002)"
          subtitle="M-of-N HUMAN_ROOT attestation · Separation of Duties (INV-CTRL-007) blocks proposer self-approval"
          actions={
            <StatusPill
              status={`${dossier.collected_signer_ids.length}/${dossier.required_quorum_m} SIGNERS`}
              tone={
                dossier.fsm_state === 'Approved'
                  ? 'nominal'
                  : dossier.fsm_state === 'Rejected' || dossier.fsm_state === 'CircuitBroken'
                    ? 'critical'
                    : 'caution'
              }
              dot
            />
          }
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* Collected Signers & Quorum Progress */}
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
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                }}
              >
                <span className="oc-section-label">Collected HUMAN_ROOT Signatures</span>
                <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-primary)' }}>
                  {dossier.collected_signer_ids.length} of {dossier.required_quorum_m} required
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

              {dossier.collected_signer_ids.length === 0 ? (
                <div className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  No custodian signatures recorded yet for {dossier.dossier_id}.
                </div>
              ) : (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {dossier.collected_signer_ids.map((sid) => (
                    <span
                      key={sid}
                      className="oc-mono"
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 5,
                        padding: '3px 8px',
                        borderRadius: 'var(--radius-xs)',
                        backgroundColor: 'var(--status-nominal-dim)',
                        border: '1px solid var(--status-nominal-border)',
                        color: 'var(--status-nominal)',
                        fontSize: 11,
                      }}
                    >
                      <UserCheck size={11} />
                      {sid}
                    </span>
                  ))}
                </div>
              )}
            </div>

            {/* Ceremony Action Buttons — Highlight Next Quorum Step */}
            {(() => {
              const hasCustodian1 = dossier.collected_signer_ids.some((id) =>
                id.includes('custodian-1'),
              );
              const hasSigner2 = dossier.collected_signer_ids.some((id) =>
                id.includes('signer-2'),
              );
              const isC1Next = !isTerminal && !hasCustodian1;
              const isS2Next = !isTerminal && hasCustodian1 && !hasSigner2;
              return (
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                    gap: 8,
                  }}
                >
                  <button
                    type="button"
                    className={`oc-btn ${isC1Next ? 'oc-btn--cta' : 'oc-btn--nominal'}`}
                    style={{
                      height: 'auto',
                      minHeight: 32,
                      padding: '6px 10px',
                      whiteSpace: 'normal',
                      textAlign: 'center',
                    }}
                    title="Step 1: Sign & approve dossier as Custodian 1 (TCB_CUSTODIAN)"
                    disabled={pendingVote !== null || isTerminal || hasCustodian1}
                    onClick={() => handleVote('custodian1-approve', 'custodian1', 'APPROVE')}
                  >
                    <UserCheck size={14} style={{ flexShrink: 0 }} />
                    <span>
                      {pendingVote === 'custodian1-approve'
                        ? 'Signing Custodian 1…'
                        : hasCustodian1
                          ? 'Custodian 1 · Signed ✓'
                          : isC1Next
                            ? '1. Custodian 1 · Approve'
                            : 'Custodian 1 · Approve'}
                    </span>
                  </button>

                  <button
                    type="button"
                    className={`oc-btn ${isS2Next ? 'oc-btn--cta' : 'oc-btn--nominal'}`}
                    style={{
                      height: 'auto',
                      minHeight: 32,
                      padding: '6px 10px',
                      whiteSpace: 'normal',
                      textAlign: 'center',
                    }}
                    title="Step 2: Complete M-of-N quorum as Signer 2 (CONSTITUTIONAL_SIGNER)"
                    disabled={pendingVote !== null || isTerminal || hasSigner2}
                    onClick={() => handleVote('custodian2-approve', 'custodian2', 'APPROVE')}
                  >
                    <ShieldCheck size={14} style={{ flexShrink: 0 }} />
                    <span>
                      {pendingVote === 'custodian2-approve'
                        ? 'Signing Signer 2…'
                        : hasSigner2
                          ? 'Signer 2 · Signed ✓'
                          : isS2Next
                            ? '2. Signer 2 · Complete Quorum'
                            : 'Signer 2 · Approve'}
                    </span>
                  </button>

                  <button
                    type="button"
                    className="oc-btn oc-btn--danger"
                    style={{
                      height: 'auto',
                      minHeight: 32,
                      padding: '6px 10px',
                      whiteSpace: 'normal',
                      textAlign: 'center',
                    }}
                    title="Veto and reject this dossier cleanly"
                    disabled={pendingVote !== null || isTerminal}
                    onClick={() => handleVote('custodian1-reject', 'custodian1', 'REJECT')}
                  >
                    <XCircle size={14} style={{ flexShrink: 0 }} />
                    <span>
                      {pendingVote === 'custodian1-reject' ? 'Rejecting…' : 'Reject Dossier (Veto)'}
                    </span>
                  </button>

                  <button
                    type="button"
                    className="oc-btn"
                    style={{
                      height: 'auto',
                      minHeight: 32,
                      padding: '6px 10px',
                      whiteSpace: 'normal',
                      textAlign: 'center',
                      borderColor: 'var(--status-caution-border)',
                      backgroundColor: 'var(--status-caution-dim)',
                      color: '#FCD34D',
                    }}
                    title="Exercise Separation of Duties (SoD) gate by attempting proposer self-approval"
                    disabled={pendingVote !== null}
                    onClick={() => handleVote('proposer-self-approve', 'proposer', 'APPROVE')}
                  >
                    <UserX size={14} style={{ flexShrink: 0 }} />
                    <span>
                      {pendingVote === 'proposer-self-approve'
                        ? 'Testing SoD Gate…'
                        : 'Test Proposer SoD Veto'}
                    </span>
                  </button>
                </div>
              );
            })()}

            {isTerminal ? (
              <div
                className="oc-mono"
                style={{
                  padding: '7px 10px',
                  backgroundColor: 'var(--bg-inset)',
                  border: '1px solid var(--border-hairline)',
                  borderRadius: 'var(--radius-xs)',
                  fontSize: 11,
                  color: 'var(--text-secondary)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                }}
              >
                <span>
                  SignOffFSM reached terminal state <strong>{dossier.fsm_state}</strong>.
                </span>
                <button
                  type="button"
                  className="oc-btn oc-btn--xs oc-btn--primary"
                  onClick={handleAssembleFreshDossier}
                  disabled={assembling}
                >
                  Assemble Fresh Dossier
                </button>
              </div>
            ) : null}

            {/* Cryptographic Veto Banner (e.g., E_CTRL_INELIGIBLE_ROLE / INV-CTRL-007) */}
            {activeDossierError ? (
              <div
                role="alert"
                className="oc-mono"
                style={{
                  padding: '10px 12px',
                  borderRadius: 'var(--radius-xs)',
                  border: '1px solid var(--status-critical-border)',
                  backgroundColor: 'var(--status-critical-dim)',
                  color: 'var(--status-critical)',
                  display: 'flex',
                  alignItems: 'flex-start',
                  gap: 9,
                }}
              >
                <ShieldAlert size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                <div style={{ display: 'flex', flexDirection: 'column', gap: 3, minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: 12 }}>
                      CRYPTOGRAPHIC VETO · {activeDossierError.code}
                    </strong>
                    {activeDossierError.code === 'E_CTRL_INELIGIBLE_ROLE' ? (
                      <StatusPill status="INV-CTRL-007 SEPARATION OF DUTIES" tone="critical" />
                    ) : null}
                  </div>
                  <span style={{ fontSize: 11.5, color: 'var(--text-primary)', lineHeight: 1.4 }}>
                    {activeDossierError.message}
                  </span>
                </div>
              </div>
            ) : null}
          </div>
        </PanelCard>

        {/* Right Stack: AutonomyDial + Inline GlobalCircuitBreaker Quick Test */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
          <AutonomyDial
            autonomyTier={snapshot.autonomy_tier}
            autonomyCeiling={snapshot.autonomy_ceiling}
            breakerState={snapshot.breaker_state}
            onSnapshotUpdate={onSnapshotUpdate}
          />

          <PanelCard
            title="GlobalCircuitBreaker · Emergency Isolation (INV-CTRL-008)"
            subtitle={
              isTripped
                ? `FROZEN (${snapshot.breaker_reason ?? 'OPERATOR_DRIFT_FREEZE'}) · ${frozenL4Count} L4 subsystems halted`
                : 'Armed & nominal · Trip to freeze L4 & clamp autonomy to A0'
            }
            actions={
              <StatusPill
                status={snapshot.breaker_state}
                tone={isTripped ? 'critical' : 'nominal'}
                dot
                pulse={isTripped}
              />
            }
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                <button
                  type="button"
                  className="oc-btn oc-btn--sm oc-btn--danger"
                  disabled={breakerBusy !== null || isTripped}
                  onClick={handleTripBreaker}
                >
                  <AlertOctagon size={13} />
                  {breakerBusy === 'trip'
                    ? 'Tripping Breaker…'
                    : isTripped
                      ? 'Breaker Tripped (A0)'
                      : 'Trip Breaker (Freeze L4)'}
                </button>

                <button
                  type="button"
                  className="oc-btn oc-btn--sm"
                  style={{
                    borderColor: 'var(--status-caution-border)',
                    backgroundColor: 'var(--status-caution-dim)',
                    color: '#FCD34D',
                  }}
                  disabled={breakerBusy !== null}
                  onClick={() => handleResetBreaker('agent')}
                  title="Proves E_CTRL_AGENT_RESET_FORBIDDEN when an autonomous agent attempts reset"
                >
                  <ShieldAlert size={13} />
                  {breakerBusy === 'agent' ? 'Testing Agent Reset…' : 'Test Agent Reset'}
                </button>

                <button
                  type="button"
                  className="oc-btn oc-btn--sm oc-btn--nominal"
                  disabled={breakerBusy !== null || !isTripped}
                  onClick={() => handleResetBreaker('human')}
                >
                  <ShieldCheck size={13} />
                  {breakerBusy === 'human'
                    ? 'Resetting via Quorum…'
                    : 'Human M-of-N Quorum Reset'}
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
                  {breakerFeedback.code ? (
                    <strong>{breakerFeedback.code}</strong>
                  ) : null}
                  <span style={{ color: 'var(--text-primary)', fontSize: 11 }}>
                    {breakerFeedback.message}
                  </span>
                </div>
              ) : null}
            </div>
          </PanelCard>
        </div>
      </div>
    </div>
  );
}

export default MissionControlView;
