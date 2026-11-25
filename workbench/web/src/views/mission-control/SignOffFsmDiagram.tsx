import { useState } from 'react';
import type { DossierSignOffView } from '../../api/types.js';
import { PanelCard, StatusPill } from '../../components/Primitives.js';

export interface SignOffFsmDiagramProps {
  dossier: DossierSignOffView;
}

type CanonicalStateId =
  | 'PendingDossier'
  | 'UnderHumanReview'
  | 'QuorumPartial'
  | 'Approved'
  | 'Rejected'
  | 'Expired'
  | 'CircuitBroken';

interface FsmStateSpec {
  id: CanonicalStateId;
  label: string;
  sublabel: string;
  kind: 'INITIAL' | 'ACTIVE' | 'TERMINAL';
  x: number;
  y: number;
  w: number;
  h: number;
  accent: string;
}

interface FsmTransitionSpec {
  id: string;
  from: CanonicalStateId;
  to: CanonicalStateId;
  event: string;
  guard: string;
  path: string;
  labelX: number;
  labelY: number;
  color: string;
}

const FSM_STATES: readonly FsmStateSpec[] = [
  {
    id: 'PendingDossier',
    label: 'PendingDossier',
    sublabel: 'Draft / Initial',
    kind: 'INITIAL',
    x: 20,
    y: 126,
    w: 132,
    h: 54,
    accent: '#9CA3AF',
  },
  {
    id: 'UnderHumanReview',
    label: 'UnderHumanReview',
    sublabel: 'Awaiting Quorum',
    kind: 'ACTIVE',
    x: 206,
    y: 126,
    w: 152,
    h: 54,
    accent: '#F59E0B',
  },
  {
    id: 'QuorumPartial',
    label: 'QuorumPartial',
    sublabel: 'Partial Signatures',
    kind: 'ACTIVE',
    x: 414,
    y: 126,
    w: 146,
    h: 54,
    accent: '#3B82F6',
  },
  {
    id: 'Approved',
    label: 'Approved',
    sublabel: 'Terminal · Merged',
    kind: 'TERMINAL',
    x: 622,
    y: 26,
    w: 138,
    h: 48,
    accent: '#10B981',
  },
  {
    id: 'Rejected',
    label: 'Rejected',
    sublabel: 'Terminal · Vetoed',
    kind: 'TERMINAL',
    x: 622,
    y: 100,
    w: 138,
    h: 48,
    accent: '#EF4444',
  },
  {
    id: 'Expired',
    label: 'Expired',
    sublabel: 'Terminal · TTL Sweep',
    kind: 'TERMINAL',
    x: 622,
    y: 174,
    w: 138,
    h: 48,
    accent: '#F59E0B',
  },
  {
    id: 'CircuitBroken',
    label: 'CircuitBroken',
    sublabel: 'Terminal · Frozen',
    kind: 'TERMINAL',
    x: 622,
    y: 248,
    w: 138,
    h: 48,
    accent: '#EF4444',
  },
];

const FSM_TRANSITIONS: readonly FsmTransitionSpec[] = [
  {
    id: 'SO-T01',
    from: 'PendingDossier',
    to: 'UnderHumanReview',
    event: 'DOSSIER_READY',
    guard: 'G-SO-T01',
    path: 'M 152 153 L 204 153',
    labelX: 178,
    labelY: 145,
    color: '#3B82F6',
  },
  {
    id: 'SO-T02',
    from: 'PendingDossier',
    to: 'Rejected',
    event: 'DOSSIER_INVALID',
    guard: 'G-SO-T02',
    path: 'M 126 126 C 175 68, 490 78, 620 114',
    labelX: 344,
    labelY: 76,
    color: '#EF4444',
  },
  {
    id: 'SO-T03',
    from: 'PendingDossier',
    to: 'Expired',
    event: 'TTL_EXPIRED',
    guard: 'G-SO-T03',
    path: 'M 106 180 C 165 244, 480 236, 620 202',
    labelX: 296,
    labelY: 238,
    color: '#F59E0B',
  },
  {
    id: 'SO-T04',
    from: 'UnderHumanReview',
    to: 'QuorumPartial',
    event: 'CAST_APPROVAL (< M)',
    guard: 'G-SO-T04',
    path: 'M 358 153 L 412 153',
    labelX: 385,
    labelY: 145,
    color: '#3B82F6',
  },
  {
    id: 'SO-T05',
    from: 'UnderHumanReview',
    to: 'Approved',
    event: 'CAST_APPROVAL (M=1)',
    guard: 'G-SO-T05',
    path: 'M 316 126 C 360 44, 510 38, 620 46',
    labelX: 468,
    labelY: 42,
    color: '#10B981',
  },
  {
    id: 'SO-T06',
    from: 'QuorumPartial',
    to: 'QuorumPartial',
    event: 'CAST_APPROVAL (< M)',
    guard: 'G-SO-T06',
    path: 'M 464 126 C 464 92, 514 92, 514 124',
    labelX: 489,
    labelY: 94,
    color: '#3B82F6',
  },
  {
    id: 'SO-T07',
    from: 'QuorumPartial',
    to: 'Approved',
    event: 'CAST_APPROVAL (>= M)',
    guard: 'G-SO-T07',
    path: 'M 544 126 C 570 92, 588 60, 620 54',
    labelX: 582,
    labelY: 74,
    color: '#10B981',
  },
  {
    id: 'SO-T08',
    from: 'UnderHumanReview',
    to: 'Rejected',
    event: 'CAST_REJECTION',
    guard: 'G-SO-T08',
    path: 'M 332 126 C 410 100, 520 104, 620 120',
    labelX: 492,
    labelY: 111,
    color: '#EF4444',
  },
  {
    id: 'SO-T09',
    from: 'QuorumPartial',
    to: 'Rejected',
    event: 'CAST_REJECTION',
    guard: 'G-SO-T08',
    path: 'M 560 144 L 620 132',
    labelX: 590,
    labelY: 132,
    color: '#EF4444',
  },
  {
    id: 'SO-T10',
    from: 'UnderHumanReview',
    to: 'Expired',
    event: 'TTL_EXPIRED',
    guard: 'G-SO-T03',
    path: 'M 332 180 C 410 212, 520 208, 620 196',
    labelX: 488,
    labelY: 212,
    color: '#F59E0B',
  },
  {
    id: 'SO-T11',
    from: 'QuorumPartial',
    to: 'Expired',
    event: 'TTL_EXPIRED',
    guard: 'G-SO-T03',
    path: 'M 560 166 L 620 188',
    labelX: 590,
    labelY: 171,
    color: '#F59E0B',
  },
  {
    id: 'SO-T12',
    from: 'PendingDossier',
    to: 'CircuitBroken',
    event: 'CIRCUIT_BREAK',
    guard: 'G-SO-T12',
    path: 'M 86 180 C 120 284, 440 288, 620 278',
    labelX: 280,
    labelY: 289,
    color: '#EF4444',
  },
  {
    id: 'SO-T13',
    from: 'UnderHumanReview',
    to: 'CircuitBroken',
    event: 'CIRCUIT_BREAK',
    guard: 'G-SO-T12',
    path: 'M 282 180 C 330 256, 480 268, 620 270',
    labelX: 446,
    labelY: 263,
    color: '#EF4444',
  },
  {
    id: 'SO-T14',
    from: 'QuorumPartial',
    to: 'CircuitBroken',
    event: 'CIRCUIT_BREAK',
    guard: 'G-SO-T12',
    path: 'M 516 180 C 548 228, 578 256, 620 264',
    labelX: 572,
    labelY: 238,
    color: '#EF4444',
  },
];

function normalizeFsmState(raw: string): CanonicalStateId {
  const clean = raw.trim();
  if (clean === 'Draft') return 'PendingDossier';
  if (
    clean === 'PendingDossier' ||
    clean === 'UnderHumanReview' ||
    clean === 'QuorumPartial' ||
    clean === 'Approved' ||
    clean === 'Rejected' ||
    clean === 'Expired' ||
    clean === 'CircuitBroken'
  ) {
    return clean;
  }
  return 'UnderHumanReview';
}

export function SignOffFsmDiagram({ dossier }: SignOffFsmDiagramProps) {
  const [hoveredTransition, setHoveredTransition] = useState<FsmTransitionSpec | null>(null);

  const liveState = normalizeFsmState(dossier.fsm_state);

  return (
    <PanelCard
      title="SignOffFSM Statechart (SO-T01..SO-T14)"
      subtitle={`State: ${dossier.fsm_state} · Quorum: ${dossier.collected_signer_ids.length}/${dossier.required_quorum_m} · Ceremony: ${dossier.ceremony_kind}`}
      noPadding
      actions={
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          <span
            className="oc-mono"
            style={{
              padding: '2px 7px',
              borderRadius: 'var(--radius-xs)',
              backgroundColor: 'var(--bg-inset)',
              border: '1px solid var(--border-hairline)',
              fontSize: 11,
              color: 'var(--text-primary)',
            }}
          >
            RECEIPTS: <strong>{dossier.receipt_count}</strong>
          </span>
          <StatusPill
            status={dossier.chain_verified ? 'CHAIN VERIFIED' : 'CHAIN UNVERIFIED'}
            tone={dossier.chain_verified ? 'nominal' : 'critical'}
            dot
          />
        </div>
      }
    >
      {/* SVG Statechart Canvas */}
      <div style={{ padding: '10px 12px', backgroundColor: '#08090B' }}>
        <svg
          viewBox="0 0 780 314"
          role="img"
          aria-label="SignOffFSM statechart transitions SO-T01 through SO-T14"
          style={{ width: '100%', height: 'auto', display: 'block', userSelect: 'none' }}
        >
          <defs>
            {(['#3B82F6', '#10B981', '#F59E0B', '#EF4444'] as const).map((col) => (
              <marker
                key={col}
                id={`oc-fsm-arrow-${col.slice(1)}`}
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="5"
                markerHeight="5"
                orient="auto"
              >
                <path d="M 0 1 L 7 4 L 0 7 z" fill={col} />
              </marker>
            ))}
          </defs>

          {/* Transition Arrows */}
          {FSM_TRANSITIONS.map((tr) => {
            const isOutgoingFromLive = tr.from === liveState;
            const isHovered = hoveredTransition?.id === tr.id;
            const opacity = isHovered ? 1 : isOutgoingFromLive ? 0.85 : 0.42;

            return (
              <g
                key={tr.id}
                style={{ cursor: 'pointer', opacity, transition: 'opacity 120ms ease' }}
                onMouseEnter={() => setHoveredTransition(tr)}
                onMouseLeave={() => setHoveredTransition((prev) => (prev?.id === tr.id ? null : prev))}
              >
                <path
                  d={tr.path}
                  fill="none"
                  stroke={tr.color}
                  strokeWidth={isHovered ? 2.2 : isOutgoingFromLive ? 1.5 : 1.1}
                  markerEnd={`url(#oc-fsm-arrow-${tr.color.slice(1)})`}
                />
                {/* Invisible wider hit target */}
                <path d={tr.path} fill="none" stroke="transparent" strokeWidth={10} />
                <rect
                  x={tr.labelX - 22}
                  y={tr.labelY - 7}
                  width={44}
                  height={13}
                  rx={2}
                  fill="#090A0C"
                  stroke={isHovered || isOutgoingFromLive ? tr.color : 'rgba(255,255,255,0.12)'}
                  strokeWidth={0.8}
                />
                <text
                  x={tr.labelX}
                  y={tr.labelY + 2.5}
                  textAnchor="middle"
                  fill={isHovered || isOutgoingFromLive ? '#F4F4F5' : '#9CA3AF'}
                  fontSize={8}
                  fontWeight={600}
                  fontFamily="var(--font-mono)"
                >
                  {tr.id}
                </text>
              </g>
            );
          })}

          {/* 7 State Nodes */}
          {FSM_STATES.map((st) => {
            const isCurrent = st.id === liveState;
            return (
              <g key={st.id} transform={`translate(${st.x}, ${st.y})`}>
                {isCurrent ? (
                  <rect
                    x={-4}
                    y={-4}
                    width={st.w + 8}
                    height={st.h + 8}
                    rx={4}
                    fill="none"
                    stroke={st.accent}
                    strokeWidth={1.2}
                    opacity={0.65}
                  />
                ) : null}

                <rect
                  x={0}
                  y={0}
                  width={st.w}
                  height={st.h}
                  rx={3}
                  fill={isCurrent ? '#171C24' : '#0F1115'}
                  stroke={isCurrent ? st.accent : 'rgba(255,255,255,0.16)'}
                  strokeWidth={isCurrent ? 1.8 : 1}
                />

                {st.kind === 'TERMINAL' ? (
                  <rect
                    x={3}
                    y={3}
                    width={st.w - 6}
                    height={st.h - 6}
                    rx={2}
                    fill="none"
                    stroke={isCurrent ? st.accent : 'rgba(255,255,255,0.06)'}
                    strokeWidth={0.8}
                    strokeDasharray="2 2"
                  />
                ) : null}

                <circle
                  cx={12}
                  cy={17}
                  r={3.5}
                  fill={isCurrent ? st.accent : 'rgba(255,255,255,0.2)'}
                />

                <text
                  x={22}
                  y={20}
                  fill={isCurrent ? '#F4F4F5' : '#D1D5DB'}
                  fontSize={10.5}
                  fontWeight={isCurrent ? 700 : 600}
                  fontFamily="var(--font-mono)"
                >
                  {st.label}
                </text>

                <text
                  x={12}
                  y={37}
                  fill={isCurrent ? st.accent : '#6B7280'}
                  fontSize={9}
                  fontFamily="var(--font-mono)"
                >
                  {isCurrent ? `LIVE · ${st.sublabel}` : st.sublabel}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Transition Inspector & Merkle Verification Footer */}
      <div
        className="oc-mono"
        style={{
          padding: '8px 14px',
          borderTop: '1px solid var(--border-subtle)',
          backgroundColor: 'var(--bg-inset)',
          fontSize: 11,
          color: 'var(--text-secondary)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 10,
        }}
      >
        {hoveredTransition ? (
          <span style={{ color: 'var(--text-primary)' }}>
            <strong>{hoveredTransition.id}</strong>: {hoveredTransition.from} → {hoveredTransition.to} ·{' '}
            event=<code>{hoveredTransition.event}</code> · guard=<code>{hoveredTransition.guard}</code>
          </span>
        ) : (
          <span>
            Active node: <strong style={{ color: 'var(--text-primary)' }}>{liveState}</strong> ·
            Hover any <code>SO-T01..SO-T14</code> arc to inspect transition guard
          </span>
        )}
        <span style={{ color: 'var(--text-muted)' }}>
          14 deterministic transitions · {dossier.receipt_count} Merkle receipts
        </span>
      </div>
    </PanelCard>
  );
}

export default SignOffFsmDiagram;
