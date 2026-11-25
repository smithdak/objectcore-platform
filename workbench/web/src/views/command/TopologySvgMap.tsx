import { useMemo, useState } from 'react';
import { ArrowDownRight, ArrowUpRight, Lock, Pin, ShieldAlert } from 'lucide-react';
import type { SubsystemNodeSummary } from '../../api/types.js';
import { PanelCard, StatusPill } from '../../components/Primitives.js';

export interface TopologySvgMapProps {
  subsystems: SubsystemNodeSummary[];
  selectedSubsystemId?: string;
  onSelectSubsystem?: (id: string) => void;
}

interface LayerBandMeta {
  layer: number;
  tag: string;
  title: string;
  accent: string;
  dimFill: string;
}

const LAYER_BANDS: readonly LayerBandMeta[] = [
  {
    layer: 0,
    tag: 'L0',
    title: 'IMMUTABLE TCB',
    accent: '#10B981',
    dimFill: 'rgba(16, 185, 129, 0.045)',
  },
  {
    layer: 1,
    tag: 'L1',
    title: 'FORMAL CORE',
    accent: '#3B82F6',
    dimFill: 'rgba(59, 130, 246, 0.035)',
  },
  {
    layer: 2,
    tag: 'L2',
    title: 'ENGINES & PROVERS',
    accent: '#60A5FA',
    dimFill: 'rgba(96, 165, 250, 0.025)',
  },
  {
    layer: 3,
    tag: 'L3',
    title: 'SURFACES · PROTO · GOV',
    accent: '#F59E0B',
    dimFill: 'rgba(245, 158, 11, 0.03)',
  },
  {
    layer: 4,
    tag: 'L4',
    title: 'MISSION CTRL · COMPANY',
    accent: '#10B981',
    dimFill: 'rgba(16, 185, 129, 0.03)',
  },
];

interface PositionedNode {
  node: SubsystemNodeSummary;
  x: number;
  y: number;
  w: number;
  h: number;
  cx: number;
  cy: number;
}

interface TopologyEdge {
  id: string;
  from: string;
  to: string;
}

const SVG_WIDTH = 1160;
const SVG_HEIGHT = 602;
const GUTTER_WIDTH = 154;
const GRAPH_LEFT = 168;
const GRAPH_RIGHT = 1144;
const GRAPH_WIDTH = GRAPH_RIGHT - GRAPH_LEFT;
const BAND_TOP = 14;
const BAND_HEIGHT = 104;
const BAND_GAP = 14;

const SHORT_SUBSYSTEM_TITLES: Record<string, string> = {
  S01: 'TCB-KERNEL',
  S02: 'HYPERGRAPH',
  S03: 'FSM-ENGINE',
  S04: 'PROOF-COMP',
  S05: 'NEURO-SYM',
  S06: 'DUAL-IR',
  S07: 'AGENT-MCP',
  S08: 'WEB-UI',
  S09: 'MISSION',
  S10: 'INGEST-IR',
  S11: 'ADAPTER-SPI',
  S12: 'LIFTER',
  S13: 'PARITY',
  S14: 'HOT-SWAP',
  S15: 'SITECORE',
  S16: 'UMBRACO',
  S17: 'OPTIMIZELY',
  S18: 'WEB-CRAWL',
  S19: 'RUNTIME',
  S20: 'CUTOVER',
  S21: 'TCB-GOV',
  S22: 'BOOTSTRAP',
  S23: 'ENG-TEAM',
  S24: 'GROWTH',
  S25: 'DELIVERY',
  S26: 'SELF-IMP',
};

function shortLabel(id: string, code: string): string {
  return SHORT_SUBSYSTEM_TITLES[id] ?? code.replace(/^OC-/, '');
}

function collectTransitive(
  startId: string,
  adjacency: Map<string, string[]>,
): Set<string> {
  const visited = new Set<string>();
  const stack = [...(adjacency.get(startId) ?? [])];
  while (stack.length > 0) {
    const curr = stack.pop()!;
    if (visited.has(curr) || curr === startId) continue;
    visited.add(curr);
    const next = adjacency.get(curr) ?? [];
    for (const n of next) {
      if (!visited.has(n)) stack.push(n);
    }
  }
  return visited;
}

export function TopologySvgMap({
  subsystems,
  selectedSubsystemId,
  onSelectSubsystem,
}: TopologySvgMapProps) {
  const [internalSelectedId, setInternalSelectedId] = useState<string>('S01');
  const [isPinned, setIsPinned] = useState<boolean>(true);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [coneMode, setConeMode] = useState<'transitive' | 'direct'>('direct');

  const selectedId = selectedSubsystemId ?? internalSelectedId;
  const activeFocusId = hoveredId ?? selectedId;
  const inspectorId = isPinned ? selectedId : (hoveredId ?? selectedId);

  const byId = useMemo(
    () => new Map<string, SubsystemNodeSummary>(subsystems.map((s) => [s.id, s])),
    [subsystems],
  );

  const { upstreamDirect, downstreamDirect, edges } = useMemo(() => {
    const up = new Map<string, string[]>();
    const down = new Map<string, string[]>();
    const edgeList: TopologyEdge[] = [];

    for (const s of subsystems) {
      up.set(s.id, [...s.dependencies]);
      if (!down.has(s.id)) down.set(s.id, []);
    }
    for (const s of subsystems) {
      for (const depId of s.dependencies) {
        if (!byId.has(depId)) continue;
        const list = down.get(depId) ?? [];
        list.push(s.id);
        down.set(depId, list);
        edgeList.push({ id: `${depId}->${s.id}`, from: depId, to: s.id });
      }
    }
    return { upstreamDirect: up, downstreamDirect: down, edges: edgeList };
  }, [subsystems, byId]);

  const layout = useMemo(() => {
    const byLayer = new Map<number, SubsystemNodeSummary[]>();
    for (let l = 0; l <= 4; l++) byLayer.set(l, []);
    for (const s of subsystems) {
      const bucket = byLayer.get(s.layer) ?? [];
      bucket.push(s);
      byLayer.set(s.layer, bucket);
    }

    const nodeMap = new Map<string, PositionedNode>();
    for (let layer = 0; layer <= 4; layer++) {
      const items = (byLayer.get(layer) ?? []).slice().sort((a, b) => {
        if (a.phi !== b.phi) return a.phi - b.phi;
        return a.id.localeCompare(b.id);
      });
      const count = items.length;
      if (count === 0) continue;

      const nodeH = 52;
      const nodeW =
        count === 1
          ? 220
          : count <= 4
            ? 148
            : count <= 6
              ? 132
              : 89;
      const gap =
        count === 1
          ? 0
          : Math.min(28, Math.max(8, Math.floor((GRAPH_WIDTH - count * nodeW) / (count - 1))));
      const totalSpan = count * nodeW + (count - 1) * gap;
      const startX = GRAPH_LEFT + (GRAPH_WIDTH - totalSpan) / 2;
      const bandY = BAND_TOP + layer * (BAND_HEIGHT + BAND_GAP);
      const nodeY = bandY + (BAND_HEIGHT - nodeH) / 2;

      items.forEach((node, idx) => {
        const x = startX + idx * (nodeW + gap);
        nodeMap.set(node.id, {
          node,
          x,
          y: nodeY,
          w: nodeW,
          h: nodeH,
          cx: x + nodeW / 2,
          cy: nodeY + nodeH / 2,
        });
      });
    }
    return nodeMap;
  }, [subsystems]);

  const focusCone = useMemo(() => {
    const directUp = new Set<string>(upstreamDirect.get(activeFocusId) ?? []);
    const directDown = new Set<string>(downstreamDirect.get(activeFocusId) ?? []);
    const transUp =
      coneMode === 'transitive'
        ? collectTransitive(activeFocusId, upstreamDirect)
        : directUp;
    const transDown =
      coneMode === 'transitive'
        ? collectTransitive(activeFocusId, downstreamDirect)
        : directDown;
    return { directUp, directDown, transUp, transDown };
  }, [activeFocusId, coneMode, upstreamDirect, downstreamDirect]);

  const inspectedNode = byId.get(inspectorId) ?? subsystems[0] ?? null;
  const maxPhi = useMemo(
    () => subsystems.reduce((acc, s) => Math.max(acc, s.phi), 0),
    [subsystems],
  );
  const frozenCount = useMemo(
    () => subsystems.filter((s) => s.status === 'FROZEN').length,
    [subsystems],
  );

  const handleSelect = (id: string) => {
    setInternalSelectedId(id);
    setIsPinned(true);
    onSelectSubsystem?.(id);
  };

  const inspectedDeps = (upstreamDirect.get(inspectedNode?.id ?? '') ?? [])
    .map((id) => byId.get(id))
    .filter((x): x is SubsystemNodeSummary => Boolean(x));

  const inspectedDependents = (downstreamDirect.get(inspectedNode?.id ?? '') ?? [])
    .map((id) => byId.get(id))
    .filter((x): x is SubsystemNodeSummary => Boolean(x));

  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: 'minmax(0, 1fr) 340px',
        gap: 'var(--space-4)',
        alignItems: 'stretch',
      }}
    >
      {/* Left: Interactive L0-L4 SVG Acyclic Topology Map */}
      <PanelCard
        title="L0–L4 Acyclic Subsystem Topology"
        subtitle={`${subsystems.length} subsystems · Φ ∈ [0, ${maxPhi}] · strict topological order Φ(v) < Φ(u)`}
        noPadding
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <button
              type="button"
              className={`oc-btn oc-btn--xs ${coneMode === 'transitive' ? 'oc-btn--primary' : ''}`}
              onClick={() => setConeMode('transitive')}
            >
              Transitive Cone
            </button>
            <button
              type="button"
              className={`oc-btn oc-btn--xs ${coneMode === 'direct' ? 'oc-btn--primary' : ''}`}
              onClick={() => setConeMode('direct')}
            >
              Direct Edges
            </button>
            {frozenCount > 0 ? (
              <StatusPill status={`${frozenCount} L4 FROZEN`} tone="critical" dot pulse />
            ) : (
              <StatusPill status="ACYCLIC VERIFIED" tone="nominal" dot />
            )}
          </div>
        }
      >
        {/* Legend Bar */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 12,
            padding: '7px 14px',
            borderBottom: '1px solid var(--border-subtle)',
            backgroundColor: 'var(--bg-inset)',
            fontFamily: 'var(--font-mono)',
            fontSize: 10.5,
            color: 'var(--text-secondary)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              <span
                style={{
                  width: 8,
                  height: 8,
                  borderRadius: 1,
                  backgroundColor: '#F4F4F5',
                  border: '1px solid #3B82F6',
                }}
              />
              Focus ({activeFocusId})
            </span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              <span
                style={{
                  width: 14,
                  height: 2,
                  backgroundColor: '#F59E0B',
                }}
              />
              Upstream Dep (Φ(v) &lt; Φ(u))
            </span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              <span
                style={{
                  width: 14,
                  height: 2,
                  backgroundColor: '#3B82F6',
                }}
              />
              Downstream Dependent
            </span>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              <span
                style={{
                  width: 8,
                  height: 8,
                  borderRadius: '50%',
                  backgroundColor: '#10B981',
                }}
              />
              Verified / Active
            </span>
            {frozenCount > 0 ? (
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5, color: 'var(--status-critical)' }}>
                <span
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: '50%',
                    backgroundColor: '#EF4444',
                  }}
                />
                Circuit-Broken Freeze
              </span>
            ) : null}
          </div>
          <span style={{ color: 'var(--text-muted)' }}>
            Hover to trace · Click to pin inspector
          </span>
        </div>

        {/* SVG Graph Canvas */}
        <div style={{ padding: '10px 12px 12px', backgroundColor: '#08090B' }}>
          <svg
            viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
            role="img"
            aria-label="ObjectCore L0 through L4 acyclic subsystem dependency topology"
            style={{
              width: '100%',
              height: 'auto',
              display: 'block',
              userSelect: 'none',
            }}
          >
            <defs>
              <marker
                id="oc-arrow-muted"
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="5"
                markerHeight="5"
                orient="auto"
              >
                <path d="M 0 1 L 7 4 L 0 7 z" fill="rgba(255,255,255,0.22)" />
              </marker>
              <marker
                id="oc-arrow-up"
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="5.5"
                markerHeight="5.5"
                orient="auto"
              >
                <path d="M 0 1 L 7 4 L 0 7 z" fill="#F59E0B" />
              </marker>
              <marker
                id="oc-arrow-down"
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="5.5"
                markerHeight="5.5"
                orient="auto"
              >
                <path d="M 0 1 L 7 4 L 0 7 z" fill="#3B82F6" />
              </marker>
            </defs>

            {/* 5 Horizontal Layer Bands */}
            {LAYER_BANDS.map((band) => {
              const y = BAND_TOP + band.layer * (BAND_HEIGHT + BAND_GAP);
              return (
                <g key={band.layer}>
                  <rect
                    x={8}
                    y={y}
                    width={SVG_WIDTH - 16}
                    height={BAND_HEIGHT}
                    rx={2}
                    fill={band.dimFill}
                    stroke="rgba(255,255,255,0.06)"
                    strokeWidth={1}
                  />
                  {/* Left Gutter Accent Strip */}
                  <rect
                    x={8}
                    y={y}
                    width={3}
                    height={BAND_HEIGHT}
                    fill={band.accent}
                    opacity={0.75}
                  />
                  {/* Gutter Divider */}
                  <line
                    x1={GUTTER_WIDTH}
                    y1={y + 8}
                    x2={GUTTER_WIDTH}
                    y2={y + BAND_HEIGHT - 8}
                    stroke="rgba(255,255,255,0.07)"
                    strokeWidth={1}
                    strokeDasharray="2 3"
                  />
                  {/* Layer Tag */}
                  <text
                    x={22}
                    y={y + 44}
                    fill={band.accent}
                    fontSize={16}
                    fontWeight={700}
                    fontFamily="var(--font-mono)"
                  >
                    {band.tag}
                  </text>
                  <text
                    x={22}
                    y={y + 62}
                    fill="#9CA3AF"
                    fontSize={9}
                    fontWeight={600}
                    letterSpacing="0.06em"
                    fontFamily="var(--font-mono)"
                  >
                    {band.title}
                  </text>
                </g>
              );
            })}

            {/* Directional Dependency Edges (v -> u where Phi(v) < Phi(u)) */}
            <g>
              {edges.map((edge) => {
                const src = layout.get(edge.from);
                const dst = layout.get(edge.to);
                if (!src || !dst) return null;

                const x1 = src.cx;
                const y1 = src.y + src.h;
                const x2 = dst.cx;
                const y2 = dst.y;
                const dy = Math.max(24, y2 - y1);
                const pathD = `M ${x1} ${y1} C ${x1} ${y1 + dy * 0.48}, ${x2} ${y2 - dy * 0.48}, ${x2} ${y2}`;

                const isDirectUp =
                  edge.to === activeFocusId && focusCone.directUp.has(edge.from);
                const isDirectDown =
                  edge.from === activeFocusId && focusCone.directDown.has(edge.to);
                const isTransUp =
                  coneMode === 'transitive' &&
                  (edge.to === activeFocusId || focusCone.transUp.has(edge.to)) &&
                  focusCone.transUp.has(edge.from);
                const isTransDown =
                  coneMode === 'transitive' &&
                  (edge.from === activeFocusId || focusCone.transDown.has(edge.from)) &&
                  focusCone.transDown.has(edge.to);

                let stroke = 'rgba(255,255,255,0.12)';
                let strokeWidth = 1;
                let opacity = 0.06;
                let markerEnd = 'url(#oc-arrow-muted)';

                if (isDirectUp) {
                  stroke = '#F59E0B';
                  strokeWidth = 2;
                  opacity = 0.95;
                  markerEnd = 'url(#oc-arrow-up)';
                } else if (isDirectDown) {
                  stroke = '#3B82F6';
                  strokeWidth = 2;
                  opacity = 0.95;
                  markerEnd = 'url(#oc-arrow-down)';
                } else if (isTransUp) {
                  stroke = '#F59E0B';
                  strokeWidth = 1.25;
                  opacity = 0.45;
                  markerEnd = 'url(#oc-arrow-up)';
                } else if (isTransDown) {
                  stroke = '#3B82F6';
                  strokeWidth = 1.25;
                  opacity = 0.45;
                  markerEnd = 'url(#oc-arrow-down)';
                }

                return (
                  <path
                    key={edge.id}
                    d={pathD}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={strokeWidth}
                    opacity={opacity}
                    markerEnd={markerEnd}
                    style={{ transition: 'opacity 120ms ease, stroke 120ms ease' }}
                  />
                );
              })}
            </g>

            {/* 26 Subsystem Nodes */}
            <g>
              {Array.from(layout.values()).map(({ node, x, y, w, h }) => {
                const isFocus = node.id === activeFocusId;
                const isSelected = node.id === selectedId;
                const isDirectUp = focusCone.directUp.has(node.id);
                const isDirectDown = focusCone.directDown.has(node.id);
                const isTransUp = focusCone.transUp.has(node.id);
                const isTransDown = focusCone.transDown.has(node.id);
                const inCone = isFocus || isTransUp || isTransDown;

                const isFrozen = node.status === 'FROZEN';
                const statusColor = isFrozen
                  ? '#EF4444'
                  : node.status === 'ACTIVE'
                    ? '#3B82F6'
                    : '#10B981';

                let borderColor = 'rgba(255,255,255,0.16)';
                let fill = '#0F1115';
                let strokeWidth = 1;

                if (isFocus) {
                  borderColor = isFrozen ? '#EF4444' : '#F4F4F5';
                  fill = '#181C24';
                  strokeWidth = 1.75;
                } else if (isDirectUp) {
                  borderColor = '#F59E0B';
                  fill = '#161410';
                  strokeWidth = 1.5;
                } else if (isDirectDown) {
                  borderColor = '#3B82F6';
                  fill = '#101520';
                  strokeWidth = 1.5;
                } else if (isTransUp) {
                  borderColor = 'rgba(245, 158, 11, 0.55)';
                  fill = '#131210';
                } else if (isTransDown) {
                  borderColor = 'rgba(59, 130, 246, 0.55)';
                  fill = '#10131B';
                } else if (isFrozen) {
                  borderColor = 'rgba(239, 68, 68, 0.45)';
                }

                const nodeOpacity = inCone ? 1 : 0.42;
                const codeText = shortLabel(node.id, node.code);
                const maxCodeChars = w < 100 ? 11 : w < 140 ? 16 : 24;
                const displayCode =
                  codeText.length > maxCodeChars
                    ? `${codeText.slice(0, maxCodeChars - 1)}…`
                    : codeText;

                return (
                  <g
                    key={node.id}
                    transform={`translate(${x}, ${y})`}
                    style={{
                      cursor: 'pointer',
                      opacity: nodeOpacity,
                      transition: 'opacity 120ms ease',
                    }}
                    onMouseEnter={() => setHoveredId(node.id)}
                    onMouseLeave={() => setHoveredId((prev) => (prev === node.id ? null : prev))}
                    onClick={() => handleSelect(node.id)}
                    role="button"
                    tabIndex={0}
                    aria-label={`${node.id} ${node.code} ${node.name} Phi ${node.phi}`}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        handleSelect(node.id);
                      }
                    }}
                  >
                    {isFocus ? (
                      <rect
                        x={-3}
                        y={-3}
                        width={w + 6}
                        height={h + 6}
                        rx={3}
                        fill="none"
                        stroke={isFrozen ? 'rgba(239,68,68,0.45)' : 'rgba(59,130,246,0.45)'}
                        strokeWidth={1}
                      />
                    ) : null}

                    <rect
                      x={0}
                      y={0}
                      width={w}
                      height={h}
                      rx={2}
                      fill={fill}
                      stroke={borderColor}
                      strokeWidth={strokeWidth}
                    />

                    {/* Top hairline status bar */}
                    <rect
                      x={0}
                      y={0}
                      width={w}
                      height={2.5}
                      fill={
                        isDirectUp
                          ? '#F59E0B'
                          : isDirectDown
                            ? '#3B82F6'
                            : statusColor
                      }
                    />

                    {/* Subsystem ID + Phi Rank */}
                    <text
                      x={7}
                      y={17}
                      fill="#F4F4F5"
                      fontSize={11}
                      fontWeight={700}
                      fontFamily="var(--font-mono)"
                    >
                      {node.id}
                    </text>

                    <text
                      x={w - 7}
                      y={17}
                      textAnchor="end"
                      fill={
                        isDirectUp
                          ? '#F59E0B'
                          : isDirectDown
                            ? '#60A5FA'
                            : '#9CA3AF'
                      }
                      fontSize={9.5}
                      fontWeight={600}
                      fontFamily="var(--font-mono)"
                    >
                      Φ{node.phi}
                    </text>

                    {/* Subsystem Short Code */}
                    <text
                      x={7}
                      y={32}
                      fill="#D1D5DB"
                      fontSize={w < 100 ? 8.5 : 9.5}
                      fontWeight={500}
                      fontFamily="var(--font-mono)"
                    >
                      {displayCode}
                    </text>

                    {/* Bottom micro telemetry: milestone + pin/role dot */}
                    <text
                      x={7}
                      y={45}
                      fill="#6B7280"
                      fontSize={8.5}
                      fontFamily="var(--font-mono)"
                    >
                      {node.milestone}
                      {isSelected && isPinned ? ' · PIN' : ''}
                    </text>

                    <circle
                      cx={w - 10}
                      cy={42}
                      r={3}
                      fill={statusColor}
                    />
                  </g>
                );
              })}
            </g>
          </svg>
        </div>
      </PanelCard>

      {/* Right: 340px Crisp Side Inspector Panel */}
      <PanelCard
        title={inspectedNode ? `${inspectedNode.id} · ${inspectedNode.code}` : 'Subsystem Inspector'}
        subtitle={
          hoveredId && !isPinned
            ? 'Hover preview (click node to pin)'
            : `Pinned · ${inspectedNode?.name ?? ''}`
        }
        actions={
          inspectedNode ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              {isPinned ? (
                <button
                  type="button"
                  className="oc-btn oc-btn--xs"
                  onClick={() => setIsPinned(false)}
                  title="Follow hover preview"
                >
                  <Pin size={10} />
                  Pinned
                </button>
              ) : null}
              <StatusPill status={inspectedNode.status} dot />
            </div>
          ) : null
        }
      >
        {inspectedNode ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {/* Title + Ring Banner */}
            <div
              style={{
                padding: '9px 10px',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-hairline)',
                borderRadius: 'var(--radius-xs)',
                display: 'flex',
                flexDirection: 'column',
                gap: 4,
              }}
            >
              <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-primary)' }}>
                {inspectedNode.name}
              </div>
              <div
                className="oc-mono"
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 6,
                  fontSize: 11,
                  color:
                    inspectedNode.layer === 0
                      ? 'var(--status-nominal)'
                      : 'var(--text-secondary)',
                }}
              >
                {inspectedNode.layer === 0 ? <Lock size={11} /> : null}
                <span>TCB Ring: {inspectedNode.tcb_ring}</span>
              </div>
              {inspectedNode.status === 'FROZEN' ? (
                <div
                  className="oc-mono"
                  style={{
                    marginTop: 4,
                    padding: '4px 6px',
                    borderRadius: 2,
                    backgroundColor: 'var(--status-critical-dim)',
                    border: '1px solid var(--status-critical-border)',
                    color: 'var(--status-critical)',
                    fontSize: 10.5,
                    display: 'flex',
                    alignItems: 'center',
                    gap: 5,
                  }}
                >
                  <ShieldAlert size={11} />
                  <span>L4 execution frozen by GlobalCircuitBreaker</span>
                </div>
              ) : null}
            </div>

            {/* 4-cell Metric Strip */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
                gap: 6,
              }}
            >
              {[
                { label: 'LAYER', value: `L${inspectedNode.layer}` },
                { label: 'PHI RANK', value: `Φ=${inspectedNode.phi}` },
                { label: 'MILESTONE', value: inspectedNode.milestone },
                { label: 'DEPS / OUT', value: `${inspectedDeps.length} / ${inspectedDependents.length}` },
              ].map((m) => (
                <div
                  key={m.label}
                  style={{
                    padding: '6px 8px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div className="oc-section-label" style={{ fontSize: 9 }}>
                    {m.label}
                  </div>
                  <div
                    className="oc-mono"
                    style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-primary)', marginTop: 2 }}
                  >
                    {m.value}
                  </div>
                </div>
              ))}
            </div>

            {/* Owned @objectcore/* packages */}
            <div>
              <div className="oc-section-label" style={{ marginBottom: 6 }}>
                Owned Packages ({inspectedNode.packages.length})
              </div>
              {inspectedNode.packages.length === 0 ? (
                <div className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  — None declared
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  {inspectedNode.packages.map((pkg) => (
                    <div
                      key={pkg}
                      className="oc-mono"
                      style={{
                        padding: '4px 8px',
                        backgroundColor: 'var(--bg-inset)',
                        border: '1px solid var(--border-subtle)',
                        borderRadius: 'var(--radius-xs)',
                        fontSize: 11,
                        color: 'var(--text-primary)',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={pkg}
                    >
                      {pkg}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Exported OC-CTR-* Contracts */}
            <div>
              <div className="oc-section-label" style={{ marginBottom: 6 }}>
                Exported Contracts ({inspectedNode.exports.length})
              </div>
              {inspectedNode.exports.length === 0 ? (
                <div className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  — No exported contracts
                </div>
              ) : (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                  {inspectedNode.exports.map((ctr) => (
                    <span
                      key={ctr}
                      className="oc-mono"
                      style={{
                        padding: '3px 7px',
                        backgroundColor: 'var(--status-info-dim)',
                        border: '1px solid var(--status-info-border)',
                        borderRadius: 'var(--radius-xs)',
                        fontSize: 10.5,
                        color: '#93C5FD',
                      }}
                    >
                      {ctr}
                    </span>
                  ))}
                </div>
              )}
            </div>

            {/* Direct Upstream Dependencies */}
            <div>
              <div
                className="oc-section-label"
                style={{
                  marginBottom: 6,
                  display: 'flex',
                  alignItems: 'center',
                  gap: 4,
                  color: '#F59E0B',
                }}
              >
                <ArrowUpRight size={11} />
                <span>Upstream Dependencies ({inspectedDeps.length})</span>
              </div>
              {inspectedDeps.length === 0 ? (
                <div className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  Root node (zero upstream dependencies)
                </div>
              ) : (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                  {inspectedDeps.map((dep) => (
                    <button
                      key={dep.id}
                      type="button"
                      className="oc-btn oc-btn--xs oc-mono"
                      style={{
                        borderColor: 'var(--status-caution-border)',
                        backgroundColor: 'var(--status-caution-dim)',
                        color: '#FCD34D',
                      }}
                      onClick={() => handleSelect(dep.id)}
                      title={`${dep.id} ${dep.code} (Φ=${dep.phi})`}
                    >
                      {dep.id} · Φ{dep.phi}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Direct Downstream Dependents */}
            <div>
              <div
                className="oc-section-label"
                style={{
                  marginBottom: 6,
                  display: 'flex',
                  alignItems: 'center',
                  gap: 4,
                  color: '#60A5FA',
                }}
              >
                <ArrowDownRight size={11} />
                <span>Downstream Dependents ({inspectedDependents.length})</span>
              </div>
              {inspectedDependents.length === 0 ? (
                <div className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  Leaf subsystem (zero downstream dependents)
                </div>
              ) : (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                  {inspectedDependents.map((dep) => (
                    <button
                      key={dep.id}
                      type="button"
                      className="oc-btn oc-btn--xs oc-mono"
                      style={{
                        borderColor: 'var(--status-info-border)',
                        backgroundColor: 'var(--status-info-dim)',
                        color: '#93C5FD',
                      }}
                      onClick={() => handleSelect(dep.id)}
                      title={`${dep.id} ${dep.code} (Φ=${dep.phi})`}
                    >
                      {dep.id} · Φ{dep.phi}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : null}
      </PanelCard>
    </div>
  );
}

export default TopologySvgMap;
