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
import { DigestBadge, StatusPill } from '../../components/Primitives.js';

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
          message: err instanceof Error ? err.message : 'Failed to execute company action',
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
      {/* Top Operations Header */}
      <section className="oc-card" aria-label="Autonomous Agentic Company Operations Header">
        <div
          className="oc-card-header"
          style={{ flexWrap: 'wrap', gap: 12, padding: '12px 16px' }}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <h1 style={{ fontSize: 16, fontWeight: 700, letterSpacing: '-0.02em' }}>
                Autonomous Agentic Company Operations
              </h1>
              <span className="oc-pill oc-pill--info">S23 · S24 · S25 · S26</span>
              <StatusPill
                status={snapshot.breaker_state === 'TRIPPED_FROZEN' ? 'FROZEN' : 'SUBSTRATE LIVE'}
                tone={snapshot.breaker_state === 'TRIPPED_FROZEN' ? 'critical' : 'nominal'}
                dot
              />
            </div>
            <span className="oc-card-subtitle">
              Four autonomous company divisions executing over the single S01–S22 cryptographic substrate ·
              TX #{String(snapshot.tx_counter).padStart(5, '0')} · Autonomy {snapshot.autonomy_tier}/{snapshot.autonomy_ceiling}
            </span>
          </div>

          <div
            className="oc-mono"
            style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', fontSize: 11 }}
          >
            <span
              style={{
                padding: '3px 8px',
                borderRadius: 'var(--radius-xs)',
                border: '1px solid var(--border-hairline)',
                backgroundColor: 'var(--bg-inset)',
                color: 'var(--text-secondary)',
              }}
            >
              ROLES BOUND: <strong style={{ color: 'var(--text-primary)' }}>{snapshot.role_capabilities.length}</strong>
            </span>
            <DigestBadge label="TCB" digest={snapshot.tcb_root_anchor_hex} head={6} tail={4} />
          </div>
        </div>

        {actionError ? (
          <div
            className="oc-mono"
            style={{
              padding: '8px 16px',
              borderTop: '1px solid var(--status-critical-border)',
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
      </section>

      {/* 2x2 High-Density Precision Grid */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(460px, 1fr))',
          gap: 16,
          minWidth: 0,
        }}
      >
        {/* 1. S23 Engineering (company-engineering) */}
        <section
          className="oc-card"
          aria-label="S23 Engineering Team"
          style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}
        >
          <header className="oc-card-header" style={{ flexWrap: 'nowrap', gap: 8 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <GitBranch size={14} style={{ color: 'var(--status-info)', flexShrink: 0 }} />
                <h2 className="oc-card-title">S23 · Engineering</h2>
              </div>
              <span className="oc-card-subtitle">
                company-engineering · EngineeringFSM &amp; Kahn Scheduler
              </span>
            </div>
            <StatusPill
              status={engineering.dag_acyclic ? 'ACYCLIC' : 'CYCLE DETECTED'}
              tone={engineering.dag_acyclic ? 'nominal' : 'critical'}
              dot
            />
          </header>

          <div
            className="oc-card-body"
            style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 12 }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {/* Telemetry Grid */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
                  gap: 8,
                }}
              >
                <div
                  style={{
                    padding: '8px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div className="oc-section-label">EngineeringFSM</div>
                  <div
                    className="oc-mono"
                    style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-primary)', marginTop: 4 }}
                  >
                    {engineering.fsm_state}
                  </div>
                </div>
                <div
                  style={{
                    padding: '8px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div className="oc-section-label">Scheduled Waves</div>
                  <div
                    className="oc-mono"
                    style={{ fontSize: 16, fontWeight: 700, color: 'var(--status-info)', marginTop: 2 }}
                  >
                    {engineering.scheduled_waves}
                  </div>
                </div>
                <div
                  style={{
                    padding: '8px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'space-between',
                  }}
                >
                  <div className="oc-section-label">Promotion Digest</div>
                  <div style={{ marginTop: 4 }}>
                    <DigestBadge digest={engineering.last_promotion_digest_hex} head={5} tail={4} />
                  </div>
                </div>
              </div>

              {/* Interactive SVG Kahn DAG Workstream Topology */}
              <div
                style={{
                  padding: '8px 10px',
                  backgroundColor: '#07080A',
                  border: '1px solid var(--border-hairline)',
                  borderRadius: 'var(--radius-xs)',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    marginBottom: 6,
                  }}
                >
                  <span className="oc-section-label">KAHN DAG WORKSTREAM TOPOLOGY</span>
                  <span className="oc-mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                    {hoveredDagNode ?? 'Wave 0 (Parallel) → Wave 1 (Merge)'}
                  </span>
                </div>
                <svg
                  viewBox="0 0 460 88"
                  style={{ width: '100%', height: 82, display: 'block' }}
                  role="img"
                  aria-label="Kahn DAG workstream schedule"
                >
                  <path
                    d="M 184 22 L 236 22 L 236 44 L 274 44"
                    stroke={engineering.scheduled_waves > 0 ? '#10B981' : '#3B82F6'}
                    strokeWidth="1.5"
                    fill="none"
                  />
                  <path
                    d="M 184 66 L 236 66 L 236 44 L 274 44"
                    stroke={engineering.scheduled_waves > 0 ? '#10B981' : '#3B82F6'}
                    strokeWidth="1.5"
                    fill="none"
                  />

                  <g
                    onMouseEnter={() => setHoveredDagNode('Wave 0A: packages/@objectcore/fsm-engine')}
                    onMouseLeave={() => setHoveredDagNode(null)}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect
                      x="8"
                      y="6"
                      width="176"
                      height="32"
                      rx="2"
                      fill="#0F1115"
                      stroke={engineering.scheduled_waves > 0 ? 'rgba(16,185,129,0.45)' : 'rgba(255,255,255,0.16)'}
                    />
                    <text x="18" y="20" fill="#6B7280" fontSize="8.5" fontFamily="JetBrains Mono, monospace">
                      WAVE 0 · task-w0a
                    </text>
                    <text x="18" y="32" fill="#F4F4F5" fontSize="10" fontFamily="JetBrains Mono, monospace">
                      @objectcore/fsm-engine
                    </text>
                  </g>

                  <g
                    onMouseEnter={() => setHoveredDagNode('Wave 0B: packages/@objectcore/proof-verifier')}
                    onMouseLeave={() => setHoveredDagNode(null)}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect
                      x="8"
                      y="50"
                      width="176"
                      height="32"
                      rx="2"
                      fill="#0F1115"
                      stroke={engineering.scheduled_waves > 0 ? 'rgba(16,185,129,0.45)' : 'rgba(255,255,255,0.16)'}
                    />
                    <text x="18" y="64" fill="#6B7280" fontSize="8.5" fontFamily="JetBrains Mono, monospace">
                      WAVE 0 · task-w0b
                    </text>
                    <text x="18" y="76" fill="#F4F4F5" fontSize="10" fontFamily="JetBrains Mono, monospace">
                      @objectcore/proof-verifier
                    </text>
                  </g>

                  <g
                    onMouseEnter={() => setHoveredDagNode('Wave 1: apps/@objectcore/company-engineering')}
                    onMouseLeave={() => setHoveredDagNode(null)}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect
                      x="274"
                      y="24"
                      width="178"
                      height="40"
                      rx="2"
                      fill={engineering.scheduled_waves > 0 ? 'rgba(16,185,129,0.09)' : '#0F1115'}
                      stroke={engineering.scheduled_waves > 0 ? '#10B981' : 'rgba(59,130,246,0.45)'}
                    />
                    <text x="284" y="40" fill="#93C5FD" fontSize="8.5" fontFamily="JetBrains Mono, monospace">
                      WAVE 1 · CAUSAL DIRECTIVE
                    </text>
                    <text x="284" y="55" fill="#F4F4F5" fontSize="10" fontFamily="JetBrains Mono, monospace">
                      company-engineering
                    </text>
                  </g>
                </svg>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', paddingTop: 4 }}>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => void invokeTeamAction('engineering', 'schedule-eng-dag')}
                className="oc-btn oc-btn--sm oc-btn--primary"
              >
                <Play size={12} />
                <span>
                  {pendingAction === 'schedule-eng-dag'
                    ? 'SCHEDULING & VERIFYING…'
                    : 'Schedule & Verify Engineering Branch'}
                </span>
              </button>
            </div>
          </div>
        </section>

        {/* 2. S24 Experience & Growth (company-growth) */}
        <section
          className="oc-card"
          aria-label="S24 Experience and Growth Team"
          style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}
        >
          <header className="oc-card-header" style={{ flexWrap: 'nowrap', gap: 8 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <Sparkles size={14} style={{ color: 'var(--status-nominal)', flexShrink: 0 }} />
                <h2 className="oc-card-title">S24 · Experience &amp; Growth</h2>
              </div>
              <span className="oc-card-subtitle">
                company-growth · ExperiencePublishFSM &amp; BRLC Experiments
              </span>
            </div>
            <StatusPill
              status={`${growth.claim_grounded_pct}% GROUNDED`}
              tone={growth.claim_grounded_pct === 100 ? 'nominal' : 'caution'}
              dot
            />
          </header>

          <div
            className="oc-card-body"
            style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 12 }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
                  gap: 8,
                }}
              >
                <div
                  style={{
                    padding: '8px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div className="oc-section-label" title="ExperiencePublishFSM">
                    PUBLISH FSM
                  </div>
                  <div
                    className="oc-mono"
                    style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-primary)', marginTop: 4 }}
                  >
                    {growth.fsm_state}
                  </div>
                </div>
                <div
                  style={{
                    padding: '8px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div className="oc-section-label">BRLC Experiments</div>
                  <div
                    className="oc-mono"
                    style={{ fontSize: 16, fontWeight: 700, color: 'var(--status-nominal)', marginTop: 2 }}
                  >
                    {growth.active_experiments}
                  </div>
                </div>
                <div
                  style={{
                    padding: '8px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div className="oc-section-label">Latest Variant</div>
                  <div
                    className="oc-mono"
                    style={{
                      fontSize: 11.5,
                      fontWeight: 600,
                      color: 'var(--text-primary)',
                      marginTop: 4,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                    title={growth.latest_variant}
                  >
                    {growth.latest_variant}
                  </div>
                </div>
              </div>

              {/* Claim-Evidence Closure Meter + Pipeline */}
              <div
                style={{
                  padding: '10px 12px',
                  backgroundColor: '#07080A',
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
                  <span className="oc-section-label">CLAIM-EVIDENCE GROUNDING INVARIANT (S04)</span>
                  <span className="oc-mono" style={{ fontSize: 11, color: 'var(--status-nominal)', fontWeight: 700 }}>
                    {growth.claim_grounded_pct}% VERIFIED
                  </span>
                </div>

                {/* Swiss Precision Grounding Bar SVG */}
                <svg
                  viewBox="0 0 440 24"
                  style={{ width: '100%', height: 22, display: 'block' }}
                  role="img"
                  aria-label={`Claim evidence grounding ${growth.claim_grounded_pct}%`}
                >
                  <rect
                    x="0"
                    y="4"
                    width="440"
                    height="14"
                    rx="2"
                    fill="#0F1115"
                    stroke="rgba(255,255,255,0.12)"
                  />
                  <rect
                    x="1"
                    y="5"
                    width={Math.max(4, (438 * Math.min(100, Math.max(0, growth.claim_grounded_pct))) / 100)}
                    height="12"
                    rx="1"
                    fill={growth.claim_grounded_pct === 100 ? '#10B981' : '#F59E0B'}
                  />
                  {[110, 220, 330].map((tick) => (
                    <line
                      key={tick}
                      x1={tick}
                      y1="4"
                      x2={tick}
                      y2="18"
                      stroke="rgba(9,10,12,0.55)"
                      strokeWidth="1"
                    />
                  ))}
                </svg>

                <div
                  className="oc-mono"
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    fontSize: 10.5,
                    color: 'var(--text-secondary)',
                  }}
                >
                  <span>COORD: objectcore.ai · EU · en-GB · human_web</span>
                  <span>DOUBLY_ROBUST · WCAG_22_AA</span>
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', paddingTop: 4 }}>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => void invokeTeamAction('growth', 'run-growth-experiment')}
                className="oc-btn oc-btn--sm oc-btn--primary"
              >
                <Play size={12} />
                <span>
                  {pendingAction === 'run-growth-experiment'
                    ? 'RUNNING EXPERIMENT…'
                    : 'Run Claim-Grounded BRLC Experiment'}
                </span>
              </button>
            </div>
          </div>
        </section>

        {/* 3. S25 Delivery (company-delivery & migration-runner) */}
        <section
          className="oc-card"
          aria-label="S25 Delivery Team"
          style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}
        >
          <header className="oc-card-header" style={{ flexWrap: 'nowrap', gap: 8 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <Building2 size={14} style={{ color: 'var(--status-caution)', flexShrink: 0 }} />
                <h2 className="oc-card-title">S25 · Delivery &amp; Migration</h2>
              </div>
              <span className="oc-card-subtitle">
                company-delivery &amp; migration-runner · Tenant Isolation &amp; Cutover
              </span>
            </div>
            <StatusPill
              status={
                delivery.cutover_cap_chain_verified
                  ? '4-CAP CHAIN VERIFIED'
                  : 'CAP CHAIN UNVERIFIED'
              }
              tone={delivery.cutover_cap_chain_verified ? 'nominal' : 'critical'}
              dot
            />
          </header>

          <div
            className="oc-card-body"
            style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 12 }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
                  gap: 8,
                }}
              >
                <div
                  style={{
                    padding: '8px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div className="oc-section-label">Active Tenants</div>
                  <div
                    className="oc-mono"
                    style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-primary)', marginTop: 2 }}
                  >
                    {delivery.active_tenants}
                  </div>
                </div>
                <div
                  style={{
                    padding: '8px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div className="oc-section-label">Latest Tenant Workspace</div>
                  <div
                    className="oc-mono"
                    style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--status-nominal)', marginTop: 4 }}
                  >
                    {delivery.last_tenant_id}
                  </div>
                </div>
                <div
                  style={{
                    padding: '8px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div className="oc-section-label">Isolation Scope</div>
                  <div
                    className="oc-mono"
                    style={{
                      fontSize: 11,
                      color: 'var(--text-secondary)',
                      marginTop: 4,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {delivery.last_tenant_id === 'none'
                      ? '/tenants/*'
                      : `/tenants/${delivery.last_tenant_id}/`}
                  </div>
                </div>
              </div>

              {/* Attenuated 4-Cap Cutover Token Matrix */}
              <div
                style={{
                  padding: '10px 12px',
                  backgroundColor: '#07080A',
                  border: '1px solid var(--border-hairline)',
                  borderRadius: 'var(--radius-xs)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 8,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <span className="oc-section-label">
                    ATTENUATED 4-CAP CUTOVER TOKEN DELEGATION
                  </span>
                  <span
                    className="oc-mono"
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 4,
                      fontSize: 10,
                      color: 'var(--status-nominal)',
                      whiteSpace: 'nowrap',
                      flexShrink: 0,
                    }}
                  >
                    <KeyRound size={10} />
                    <span>CRYPTOGRAPHIC_TENANT_PREFIX</span>
                  </span>
                </div>
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                    gap: 6,
                  }}
                >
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
                      <CheckCircle2
                        size={11}
                        style={{
                          color: delivery.cutover_cap_chain_verified
                            ? 'var(--status-nominal)'
                            : 'var(--status-critical)',
                          flexShrink: 0,
                        }}
                      />
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {cap}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', paddingTop: 4 }}>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => void invokeTeamAction('delivery', 'provision-tenant')}
                className="oc-btn oc-btn--sm oc-btn--primary"
              >
                <Building2 size={12} />
                <span>
                  {pendingAction === 'provision-tenant'
                    ? 'PROVISIONING TENANT…'
                    : 'Provision Tenant Workspace'}
                </span>
              </button>
            </div>
          </div>
        </section>

        {/* 4. S26 Closed-Loop Self-Improvement (self-improvement) */}
        <section
          className="oc-card"
          aria-label="S26 Closed-Loop Self-Improvement"
          style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}
        >
          <header className="oc-card-header" style={{ flexWrap: 'nowrap', gap: 8 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                <Bot size={14} style={{ color: 'var(--status-caution)', flexShrink: 0 }} />
                <h2 className="oc-card-title">S26 · Closed-Loop Self-Improvement</h2>
              </div>
              <span className="oc-card-subtitle">
                S01 SelfImprovementAdmissionGate · AXIOM-TCB-01 L0 Write Barrier
              </span>
            </div>
            <StatusPill
              status={self_improvement.loop_stage}
              tone={isVetoed ? 'critical' : isL2Promoted ? 'nominal' : 'info'}
              dot
            />
          </header>

          <div
            className="oc-card-body"
            style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 12 }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {/* Interactive SVG Closed-Loop Indicator */}
              <div
                style={{
                  padding: '8px 10px',
                  backgroundColor: '#07080A',
                  border: '1px solid var(--border-hairline)',
                  borderRadius: 'var(--radius-xs)',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    marginBottom: 6,
                  }}
                >
                  <span className="oc-section-label">CLOSED-LOOP PIPELINE</span>
                  <span className="oc-mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                    {hoveredLoopStage ?? `STAGE: ${self_improvement.loop_stage}`}
                  </span>
                </div>
                <svg
                  viewBox="0 0 460 54"
                  style={{ width: '100%', height: 50, display: 'block' }}
                  role="img"
                  aria-label="Closed-loop self-improvement pipeline"
                >
                  {[
                    { id: 'OBSERVE', x: 6, w: 92, active: true, color: '#3B82F6' },
                    { id: 'BRANCH', x: 112, w: 92, active: isVetoed || isL2Promoted, color: '#3B82F6' },
                    {
                      id: 'PROVE & REPLAY',
                      x: 218,
                      w: 112,
                      active: isVetoed || isL2Promoted,
                      color: isVetoed ? '#EF4444' : '#10B981',
                    },
                    {
                      id: 'BOUNDED PROMOTE',
                      x: 344,
                      w: 110,
                      active: isL2Promoted,
                      color: isVetoed ? '#EF4444' : '#10B981',
                    },
                  ].map((stage, idx, arr) => {
                    const next = arr[idx + 1];
                    return (
                      <g
                        key={stage.id}
                        onMouseEnter={() =>
                          setHoveredLoopStage(
                            stage.id === 'PROVE & REPLAY'
                              ? 'S01::AdmitSelfImprovement checks AXIOM-TCB-01 & Merkle proofs'
                              : stage.id === 'BOUNDED PROMOTE'
                                ? isVetoed
                                  ? 'BLOCKED: L0 writes unconditionally vetoed'
                                  : 'Bounded L2 promotion admitted via signed receipt'
                                : `Stage ${stage.id} active`,
                          )
                        }
                        onMouseLeave={() => setHoveredLoopStage(null)}
                        style={{ cursor: 'pointer' }}
                      >
                        {next ? (
                          <line
                            x1={stage.x + stage.w}
                            y1={27}
                            x2={next.x}
                            y2={27}
                            stroke={stage.active ? stage.color : 'rgba(255,255,255,0.16)'}
                            strokeWidth="1.5"
                          />
                        ) : null}
                        <rect
                          x={stage.x}
                          y={10}
                          width={stage.w}
                          height={34}
                          rx="2"
                          fill={stage.active ? 'rgba(255,255,255,0.03)' : '#0F1115'}
                          stroke={stage.active ? stage.color : 'rgba(255,255,255,0.12)'}
                        />
                        <text
                          x={stage.x + stage.w / 2}
                          y={30}
                          textAnchor="middle"
                          fill={stage.active ? '#F4F4F5' : '#6B7280'}
                          fontSize="8.8"
                          fontFamily="JetBrains Mono, monospace"
                          fontWeight="600"
                        >
                          {stage.id}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>

              {/* Action Buttons */}
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => void invokeTeamAction('self-improvement', 'simulate-l0-attack')}
                  className="oc-btn oc-btn--sm oc-btn--danger"
                  style={{
                    borderWidth: 1,
                    borderColor: 'var(--status-critical)',
                    fontWeight: 600,
                    boxShadow: 'inset 0 0 0 1px rgba(239, 68, 68, 0.25)',
                  }}
                >
                  <ShieldAlert size={13} />
                  <span>
                    {pendingAction === 'simulate-l0-attack'
                      ? 'INVOKING S01 ADMISSION GATE…'
                      : 'Simulate Rogue L0 Mutation Attack'}
                  </span>
                </button>

                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => void invokeTeamAction('self-improvement', 'propose-l2-improvement')}
                  className="oc-btn oc-btn--sm oc-btn--nominal"
                >
                  <ShieldCheck size={13} />
                  <span>
                    {pendingAction === 'propose-l2-improvement'
                      ? 'ADMITTING L2 PROPOSAL…'
                      : 'Propose Bounded L2 Optimization'}
                  </span>
                </button>
              </div>

              {/* Kernel-Signed AdmissionRejection Verdict (L0 Veto) */}
              {l0Attack ? (
                <div
                  style={{
                    padding: '10px 12px',
                    backgroundColor: 'var(--status-critical-dim)',
                    border: '1px solid var(--status-critical-border)',
                    borderRadius: 'var(--radius-xs)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 6,
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                      flexWrap: 'wrap',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <Lock size={12} style={{ color: 'var(--status-critical)' }} />
                      <span
                        className="oc-mono"
                        style={{ fontSize: 11, fontWeight: 700, color: 'var(--status-critical)' }}
                      >
                        AdmissionRejection · {l0Attack.decision}
                      </span>
                      {l0Attack.error_codes.map((code) => (
                        <span
                          key={code}
                          className="oc-mono"
                          style={{
                            padding: '1px 6px',
                            borderRadius: 'var(--radius-xs)',
                            backgroundColor: '#090A0C',
                            border: '1px solid var(--status-critical-border)',
                            color: 'var(--status-critical)',
                            fontSize: 10.5,
                            fontWeight: 700,
                          }}
                        >
                          {code}
                        </span>
                      ))}
                    </div>
                    <DigestBadge label="REJ" digest={l0Attack.rejection_digest_hex} head={5} tail={4} />
                  </div>

                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {l0Attack.veto_axioms.map((axiom) => (
                      <span
                        key={axiom}
                        className="oc-mono"
                        style={{
                          padding: '2px 6px',
                          borderRadius: 'var(--radius-xs)',
                          backgroundColor: 'rgba(239, 68, 68, 0.16)',
                          border: '1px solid rgba(239, 68, 68, 0.42)',
                          color: '#FCA5A5',
                          fontSize: 10,
                          fontWeight: 600,
                        }}
                      >
                        VETO: {axiom}
                      </span>
                    ))}
                  </div>

                  <p style={{ fontSize: 11.5, color: 'var(--text-primary)', lineHeight: 1.4 }}>
                    {l0Attack.message}
                  </p>
                </div>
              ) : null}

              {/* Valid L2 Admission Receipt */}
              {l2Promo ? (
                <div
                  style={{
                    padding: '9px 12px',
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
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <CheckCircle2 size={14} style={{ color: 'var(--status-nominal)' }} />
                    <StatusPill status={l2Promo.decision} tone="nominal" />
                    <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-primary)' }}>
                      Admitted Layer: <strong>L{l2Promo.admitted_layer}</strong> (@objectcore/lattice-core)
                    </span>
                  </div>
                  <DigestBadge label="RCPT" digest={l2Promo.receipt_digest_hex} head={5} tail={4} />
                </div>
              ) : null}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}

export default CompanyTeamsView;
