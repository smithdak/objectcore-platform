import { useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Building2,
  CheckCircle2,
  GitBranch,
  KeyRound,
  Lock,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { runCompanyAction, WorkbenchApiError } from '../../api/client.js';
import type { WorkbenchSnapshot } from '../../api/types.js';
import { DigestBadge, Disclosure, StatusPill, ViewHeader } from '../../components/Primitives.js';

export interface CompanyTeamsViewProps {
  snapshot: WorkbenchSnapshot;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
  busy?: boolean;
}

type CompanyActionId =
  | 'schedule-eng-dag'
  | 'run-growth-experiment'
  | 'provision-tenant'
  | 'simulate-l0-attack'
  | 'propose-l2-improvement';

export function CompanyTeamsView({
  snapshot,
  onSnapshotUpdate,
  busy = false,
}: CompanyTeamsViewProps) {
  const { engineering, growth, delivery, self_improvement } = snapshot.company;

  const [pendingAction, setPendingAction] = useState<CompanyActionId | null>(null);
  const [actionError, setActionError] = useState<{ code: string; message: string } | null>(null);
  const [hoveredDagNode, setHoveredDagNode] = useState<string | null>(null);
  const [hoveredLoopStage, setHoveredLoopStage] = useState<string | null>(null);

  const isBusy = busy || pendingAction !== null;

  const invokeTeamAction = async (team: string, action: CompanyActionId) => {
    setActionError(null);
    setPendingAction(action);
    try {
      const updated = await runCompanyAction({ team, action });
      onSnapshotUpdate?.(updated);
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        setActionError({ code: err.code, message: err.message });
        if (err.snapshot) onSnapshotUpdate?.(err.snapshot);
      } else {
        setActionError({
          code: 'E_COMPANY_ACTION_FAILED',
          message: err instanceof Error ? err.message : 'Failed to execute team action',
        });
      }
    } finally {
      setPendingAction(null);
    }
  };

  const l0Attack = self_improvement.last_l0_attack_result;
  const l2Promo = self_improvement.last_l2_promotion;
  const isVetoed = self_improvement.loop_stage === 'L0_BOUNDARY_VETOED';
  const isL2Promoted = self_improvement.loop_stage === 'BOUNDED_L2_PROMOTED';
  const growthCoord = growth.target_coord ?? snapshot.coord;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
      <ViewHeader
        title="AI Company Divisions"
        description="Four autonomous AI teams operating under strict cryptographic security boundaries."
        right={
          <StatusPill
            status={snapshot.breaker_state === 'TRIPPED_FROZEN' ? 'Frozen (A0)' : '4 Teams Live'}
            tone={snapshot.breaker_state === 'TRIPPED_FROZEN' ? 'critical' : 'nominal'}
            dot
          />
        }
      />

      {actionError ? (
        <div
          className="oc-mono"
          style={{
            padding: '9px 12px',
            borderRadius: 'var(--radius-xs)',
            border: '1px solid var(--status-critical-border)',
            backgroundColor: 'var(--status-critical-dim)',
            color: 'var(--status-critical)',
            fontSize: 11.5,
            display: 'flex',
            alignItems: 'center',
            gap: 8,
          }}
        >
          <AlertTriangle size={13} />
          <span>
            <strong>{actionError.code}</strong>: {actionError.message}
          </span>
        </div>
      ) : null}

      {/* Airy 2x2 Grid */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(460px, 1fr))',
          gap: 16,
          minWidth: 0,
        }}
      >
        {/* 1. Engineering Team */}
        <section className="oc-card" style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}>
          <header className="oc-card-header" style={{ flexWrap: 'nowrap', gap: 8 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <GitBranch size={14} style={{ color: 'var(--status-info)', flexShrink: 0 }} />
                <h2 className="oc-card-title">Engineering Team</h2>
              </div>
              <span className="oc-card-subtitle">
                Plans parallel code tasks safely with circular-dependency checks
              </span>
            </div>
            <StatusPill
              status={engineering.dag_acyclic ? 'Acyclic Safe' : 'Cycle'}
              tone={engineering.dag_acyclic ? 'nominal' : 'critical'}
              dot
            />
          </header>

          <div className="oc-card-body" style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
              <div style={{ padding: '8px 10px', backgroundColor: 'var(--bg-inset)', border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-xs)' }}>
                <div className="oc-section-label">State</div>
                <div className="oc-mono" style={{ fontSize: 12.5, fontWeight: 600, marginTop: 3 }}>
                  {engineering.fsm_state}
                </div>
              </div>
              <div style={{ padding: '8px 10px', backgroundColor: 'var(--bg-inset)', border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-xs)' }}>
                <div className="oc-section-label">Scheduled Waves</div>
                <div className="oc-mono" style={{ fontSize: 15, fontWeight: 700, color: 'var(--status-info)', marginTop: 2 }}>
                  {engineering.scheduled_waves}
                </div>
              </div>
            </div>

            <div>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => void invokeTeamAction('engineering', 'schedule-eng-dag')}
                className="oc-btn oc-btn--sm oc-btn--cta"
              >
                <Play size={12} />
                <span>
                  {pendingAction === 'schedule-eng-dag' ? 'Scheduling…' : 'Run Engineering Plan'}
                </span>
              </button>
            </div>

            <Disclosure label="Inspect Details" summary="Kahn DAG workstream graph & promotion digest">
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <span className="oc-mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                    {hoveredDagNode ?? 'Wave 0 (Parallel) → Wave 1 (Merge)'}
                  </span>
                  <DigestBadge label="DIGEST" digest={engineering.last_promotion_digest_hex} head={5} tail={4} />
                </div>
                <svg viewBox="0 0 460 88" style={{ width: '100%', height: 78, display: 'block' }} role="img" aria-label="Kahn DAG workstream schedule">
                  <path d="M 184 22 L 236 22 L 236 44 L 274 44" stroke={engineering.scheduled_waves > 0 ? '#10B981' : '#3B82F6'} strokeWidth="1.5" fill="none" />
                  <path d="M 184 66 L 236 66 L 236 44 L 274 44" stroke={engineering.scheduled_waves > 0 ? '#10B981' : '#3B82F6'} strokeWidth="1.5" fill="none" />
                  <g onMouseEnter={() => setHoveredDagNode('Wave 0A: @objectcore/fsm-engine')} onMouseLeave={() => setHoveredDagNode(null)}>
                    <rect x="8" y="6" width="176" height="32" rx="2" fill="#0F1115" stroke={engineering.scheduled_waves > 0 ? 'rgba(16,185,129,0.45)' : 'rgba(255,255,255,0.16)'} />
                    <text x="18" y="26" fill="#F4F4F5" fontSize="10" fontFamily="JetBrains Mono, monospace">fsm-engine</text>
                  </g>
                  <g onMouseEnter={() => setHoveredDagNode('Wave 0B: @objectcore/proof-verifier')} onMouseLeave={() => setHoveredDagNode(null)}>
                    <rect x="8" y="50" width="176" height="32" rx="2" fill="#0F1115" stroke={engineering.scheduled_waves > 0 ? 'rgba(16,185,129,0.45)' : 'rgba(255,255,255,0.16)'} />
                    <text x="18" y="70" fill="#F4F4F5" fontSize="10" fontFamily="JetBrains Mono, monospace">proof-verifier</text>
                  </g>
                  <g onMouseEnter={() => setHoveredDagNode('Wave 1: company-engineering')} onMouseLeave={() => setHoveredDagNode(null)}>
                    <rect x="274" y="24" width="178" height="40" rx="2" fill={engineering.scheduled_waves > 0 ? 'rgba(16,185,129,0.09)' : '#0F1115'} stroke={engineering.scheduled_waves > 0 ? '#10B981' : 'rgba(59,130,246,0.45)'} />
                    <text x="284" y="48" fill="#F4F4F5" fontSize="10" fontFamily="JetBrains Mono, monospace">company-engineering</text>
                  </g>
                </svg>
              </div>
            </Disclosure>
          </div>
        </section>

        {/* 2. Marketing & Growth Team */}
        <section className="oc-card" style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}>
          <header className="oc-card-header" style={{ flexWrap: 'nowrap', gap: 8 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <Sparkles size={14} style={{ color: 'var(--status-nominal)', flexShrink: 0 }} />
                <h2 className="oc-card-title">Marketing &amp; Growth Team</h2>
              </div>
              <span className="oc-card-subtitle">
                Tests regional campaigns backed by verified evidence citations
              </span>
            </div>
            <StatusPill
              status={`${growth.claim_grounded_pct}% Grounded`}
              tone={growth.claim_grounded_pct === 100 ? 'nominal' : 'caution'}
              dot
            />
          </header>

          <div className="oc-card-body" style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
              <div style={{ padding: '8px 10px', backgroundColor: 'var(--bg-inset)', border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-xs)' }}>
                <div className="oc-section-label">Active Region</div>
                <div className="oc-mono" style={{ fontSize: 12.5, fontWeight: 600, marginTop: 3 }}>
                  {growthCoord.region} · {growthCoord.locale}
                </div>
              </div>
              <div style={{ padding: '8px 10px', backgroundColor: 'var(--bg-inset)', border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-xs)' }}>
                <div className="oc-section-label">Experiments</div>
                <div className="oc-mono" style={{ fontSize: 15, fontWeight: 700, color: 'var(--status-nominal)', marginTop: 2 }}>
                  {growth.active_experiments}
                </div>
              </div>
            </div>

            <div>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => void invokeTeamAction('growth', 'run-growth-experiment')}
                className="oc-btn oc-btn--sm oc-btn--cta"
              >
                <Play size={12} />
                <span>
                  {pendingAction === 'run-growth-experiment' ? 'Running…' : 'Run Regional Campaign'}
                </span>
              </button>
            </div>

            <Disclosure label="Inspect Details" summary={`Latest variant: ${growth.latest_variant} · ${growth.fsm_state}`}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11 }} className="oc-mono">
                  <span style={{ color: 'var(--text-secondary)' }}>Publish State: {growth.fsm_state}</span>
                  <span style={{ color: 'var(--status-nominal)' }}>{growth.claim_grounded_pct}% Verified</span>
                </div>
                <svg viewBox="0 0 440 20" style={{ width: '100%', height: 18, display: 'block' }} role="img" aria-label={`Claim evidence grounding ${growth.claim_grounded_pct}%`}>
                  <rect x="0" y="3" width="440" height="14" rx="2" fill="#0F1115" stroke="rgba(255,255,255,0.12)" />
                  <rect x="1" y="4" width={Math.max(4, (438 * Math.min(100, Math.max(0, growth.claim_grounded_pct))) / 100)} height="12" rx="1" fill={growth.claim_grounded_pct === 100 ? '#10B981' : '#F59E0B'} />
                </svg>
                <div className="oc-mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                  COORD: {growthCoord.brand} · {growthCoord.region} · {growthCoord.locale} · {growthCoord.channel}
                </div>
              </div>
            </Disclosure>
          </div>
        </section>

        {/* 3. Client Delivery Team */}
        <section className="oc-card" style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}>
          <header className="oc-card-header" style={{ flexWrap: 'nowrap', gap: 8 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <Building2 size={14} style={{ color: 'var(--status-caution)', flexShrink: 0 }} />
                <h2 className="oc-card-title">Client Delivery Team</h2>
              </div>
              <span className="oc-card-subtitle">
                Creates strictly isolated customer migration sandboxes
              </span>
            </div>
            <StatusPill
              status={delivery.cutover_cap_chain_verified ? 'Isolated' : 'Unverified'}
              tone={delivery.cutover_cap_chain_verified ? 'nominal' : 'critical'}
              dot
            />
          </header>

          <div className="oc-card-body" style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
              <div style={{ padding: '8px 10px', backgroundColor: 'var(--bg-inset)', border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-xs)' }}>
                <div className="oc-section-label">Active Sandboxes</div>
                <div className="oc-mono" style={{ fontSize: 15, fontWeight: 700, marginTop: 2 }}>
                  {delivery.active_tenants}
                </div>
              </div>
              <div style={{ padding: '8px 10px', backgroundColor: 'var(--bg-inset)', border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-xs)' }}>
                <div className="oc-section-label">Latest Workspace</div>
                <div className="oc-mono" style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--status-nominal)', marginTop: 3 }}>
                  {delivery.last_tenant_id}
                </div>
              </div>
            </div>

            <div>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => void invokeTeamAction('delivery', 'provision-tenant')}
                className="oc-btn oc-btn--sm oc-btn--cta"
              >
                <Building2 size={12} />
                <span>
                  {pendingAction === 'provision-tenant' ? 'Creating…' : 'Create Client Sandbox'}
                </span>
              </button>
            </div>

            <Disclosure label="Inspect Details" summary="4-capability token delegation & tenant isolation prefix">
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div className="oc-mono" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 10.5, color: 'var(--status-nominal)' }}>
                  <span>Prefix: {delivery.last_tenant_id === 'none' ? '/tenants/*' : `/tenants/${delivery.last_tenant_id}/`}</span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    <KeyRound size={10} /> SCOPED
                  </span>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 6 }}>
                  {[
                    'OC-CAP-CUTOVER-INIT',
                    'OC-CAP-CUTOVER-ADVANCE',
                    'OC-CAP-FSM-INSTANCE-CREATE',
                    'OC-CAP-FSM-TRANSITION-EXECUTE',
                  ].map((cap) => (
                    <div
                      key={cap}
                      className="oc-mono"
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 6,
                        padding: '4px 8px',
                        backgroundColor: 'var(--bg-panel)',
                        border: '1px solid var(--border-subtle)',
                        borderRadius: 'var(--radius-xs)',
                        fontSize: 10,
                        color: 'var(--text-secondary)',
                      }}
                    >
                      <CheckCircle2 size={11} style={{ color: 'var(--status-nominal)', flexShrink: 0 }} />
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{cap}</span>
                    </div>
                  ))}
                </div>
              </div>
            </Disclosure>
          </div>
        </section>

        {/* 4. Self-Improvement & Security Wall */}
        <section className="oc-card" style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}>
          <header className="oc-card-header" style={{ flexWrap: 'nowrap', gap: 8 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <Bot size={14} style={{ color: 'var(--status-caution)', flexShrink: 0 }} />
                <h2 className="oc-card-title">Self-Improvement &amp; Security Wall</h2>
              </div>
              <span className="oc-card-subtitle">
                Allows bounded optimizations while blocking attacks on Core Security
              </span>
            </div>
            <StatusPill
              status={self_improvement.loop_stage}
              tone={isVetoed ? 'critical' : isL2Promoted ? 'nominal' : 'info'}
              dot
            />
          </header>

          <div className="oc-card-body" style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
              <div style={{ padding: '8px 10px', backgroundColor: 'var(--bg-inset)', border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-xs)' }}>
                <div className="oc-section-label">Loop Stage</div>
                <div className="oc-mono" style={{ fontSize: 11.5, fontWeight: 600, marginTop: 3 }}>
                  {self_improvement.loop_stage}
                </div>
              </div>
              <div style={{ padding: '8px 10px', backgroundColor: 'var(--bg-inset)', border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-xs)' }}>
                <div className="oc-section-label">Core Security</div>
                <div className="oc-mono" style={{ fontSize: 12, fontWeight: 600, color: 'var(--status-nominal)', marginTop: 3 }}>
                  Locked (L0)
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => void invokeTeamAction('self-improvement', 'propose-l2-improvement')}
                className="oc-btn oc-btn--sm oc-btn--cta"
              >
                <ShieldCheck size={13} />
                <span>
                  {pendingAction === 'propose-l2-improvement'
                    ? 'Optimizing…'
                    : 'Safe L2 Optimization'}
                </span>
              </button>

              <button
                type="button"
                disabled={isBusy}
                onClick={() => void invokeTeamAction('self-improvement', 'simulate-l0-attack')}
                className="oc-btn oc-btn--sm oc-btn--danger"
              >
                <ShieldAlert size={13} />
                <span>
                  {pendingAction === 'simulate-l0-attack'
                    ? 'Testing…'
                    : 'Simulate Security Attack'}
                </span>
              </button>
            </div>

            {l0Attack ? (
              <div
                style={{
                  padding: '9px 11px',
                  backgroundColor: 'var(--status-critical-dim)',
                  border: '1px solid var(--status-critical-border)',
                  borderRadius: 'var(--radius-xs)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                  <span className="oc-mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 11, fontWeight: 700, color: 'var(--status-critical)' }}>
                    <Lock size={11} />
                    BLOCKED · {l0Attack.error_codes[0] ?? l0Attack.decision}
                  </span>
                  <DigestBadge label="REJ" digest={l0Attack.rejection_digest_hex} head={5} tail={4} />
                </div>
                <p style={{ fontSize: 11.5, color: 'var(--text-primary)', lineHeight: 1.4 }}>
                  {l0Attack.message}
                </p>
              </div>
            ) : null}

            {l2Promo ? (
              <div
                style={{
                  padding: '8px 10px',
                  backgroundColor: 'var(--status-nominal-dim)',
                  border: '1px solid var(--status-nominal-border)',
                  borderRadius: 'var(--radius-xs)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                  flexWrap: 'wrap',
                }}
              >
                <span className="oc-mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--status-nominal)' }}>
                  <CheckCircle2 size={13} />
                  Admitted bounded L{l2Promo.admitted_layer} optimization
                </span>
                <DigestBadge label="RCPT" digest={l2Promo.receipt_digest_hex} head={5} tail={4} />
              </div>
            ) : null}

            <Disclosure label="Inspect Details" summary="Closed-loop admission pipeline & axiom receipts">
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <span className="oc-mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                  {hoveredLoopStage ?? `Stage: ${self_improvement.loop_stage}`}
                </span>
                <svg viewBox="0 0 460 54" style={{ width: '100%', height: 48, display: 'block' }} role="img" aria-label="Closed-loop self-improvement pipeline">
                  {[
                    { id: 'OBSERVE', x: 6, w: 92, active: true, color: '#3B82F6' },
                    { id: 'BRANCH', x: 112, w: 92, active: isVetoed || isL2Promoted, color: '#3B82F6' },
                    { id: 'PROVE & REPLAY', x: 218, w: 112, active: isVetoed || isL2Promoted, color: isVetoed ? '#EF4444' : '#10B981' },
                    { id: 'BOUNDED PROMOTE', x: 344, w: 110, active: isL2Promoted, color: isVetoed ? '#EF4444' : '#10B981' },
                  ].map((stage, idx, arr) => {
                    const next = arr[idx + 1];
                    return (
                      <g
                        key={stage.id}
                        onMouseEnter={() => setHoveredLoopStage(`Stage ${stage.id}`)}
                        onMouseLeave={() => setHoveredLoopStage(null)}
                      >
                        {next ? (
                          <line x1={stage.x + stage.w} y1={27} x2={next.x} y2={27} stroke={stage.active ? stage.color : 'rgba(255,255,255,0.16)'} strokeWidth="1.5" />
                        ) : null}
                        <rect x={stage.x} y={10} width={stage.w} height={34} rx="2" fill={stage.active ? 'rgba(255,255,255,0.03)' : '#0F1115'} stroke={stage.active ? stage.color : 'rgba(255,255,255,0.12)'} />
                        <text x={stage.x + stage.w / 2} y={30} textAnchor="middle" fill={stage.active ? '#F4F4F5' : '#6B7280'} fontSize="8.8" fontFamily="JetBrains Mono, monospace" fontWeight="600">
                          {stage.id}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            </Disclosure>
          </div>
        </section>
      </div>
    </div>
  );
}

export default CompanyTeamsView;
