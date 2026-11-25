import { useMemo, useState } from 'react';
import type { DossierSignOffView } from '../../api/types.js';
import { DigestBadge, PanelCard, StatusPill } from '../../components/Primitives.js';

export interface BlastRadiusGraphProps {
  blastRadius: DossierSignOffView['blast_radius'];
  dossierId?: string;
}

interface InspectEntity {
  category: 'HyperNode' | 'HyperEdge' | 'BRLC Coord' | 'Surface Route' | 'Claim / Memory';
  id: string;
  title: string;
  detail: string;
}

const SVG_W = 780;
const SVG_H = 316;

function truncate(text: string, max: number): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max - 1)}…`;
}

function tierColor(tier: DossierSignOffView['blast_radius']['computed_tier']): string {
  switch (tier) {
    case 'LOW':
      return '#3B82F6';
    case 'MEDIUM':
      return '#F59E0B';
    case 'HIGH':
    case 'CRITICAL':
      return '#EF4444';
  }
}

export function BlastRadiusGraph({ blastRadius, dossierId }: BlastRadiusGraphProps) {
  const [selectedEntity, setSelectedEntity] = useState<InspectEntity | null>(null);
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);

  const accent = tierColor(blastRadius.computed_tier);

  const nodes = blastRadius.affected_nodes;
  const edges = blastRadius.affected_edges;
  const coords = blastRadius.affected_coords;

  const downstreamItems = useMemo(() => {
    const list: Array<{
      key: string;
      kind: 'ROUTE' | 'CLAIM' | 'MEMORY';
      id: string;
      label: string;
      detail: string;
    }> = [];
    for (const r of blastRadius.affected_routes) {
      list.push({
        key: `route:${r}`,
        kind: 'ROUTE',
        id: r,
        label: r,
        detail: `Surface route projected under blast radius`,
      });
    }
    for (const c of blastRadius.affected_claim_ids) {
      list.push({
        key: `claim:${c}`,
        kind: 'CLAIM',
        id: c,
        label: c,
        detail: `Normative ClaimNode bound to candidate diff`,
      });
    }
    for (const m of blastRadius.affected_memory_ids) {
      list.push({
        key: `memory:${m}`,
        kind: 'MEMORY',
        id: m,
        label: m,
        detail: `Institutional memory entry impacted`,
      });
    }
    if (list.length === 0) {
      list.push({
        key: 'route:/',
        kind: 'ROUTE',
        id: '/',
        label: '/',
        detail: 'Root surface route',
      });
    }
    return list.slice(0, 6);
  }, [
    blastRadius.affected_routes,
    blastRadius.affected_claim_ids,
    blastRadius.affected_memory_ids,
  ]);

  const layout = useMemo(() => {
    const colTop = 44;
    const colBottom = 296;
    const availH = colBottom - colTop;

    const distributeY = (count: number, boxH: number) => {
      if (count <= 0) return [];
      const gap = Math.min(18, Math.max(8, (availH - count * boxH) / Math.max(1, count)));
      const total = count * boxH + (count - 1) * gap;
      const start = colTop + Math.max(0, (availH - total) / 2);
      return Array.from({ length: count }, (_, i) => start + i * (boxH + gap));
    };

    const nodeH = nodes.length > 3 ? 44 : 52;
    const nodeYs = distributeY(nodes.length, nodeH);
    const nodeBoxes = nodes.map((n, i) => ({
      key: `node:${n.id}`,
      node: n,
      x: 18,
      y: nodeYs[i] ?? colTop,
      w: 224,
      h: nodeH,
    }));
    const nodeById = new Map(nodeBoxes.map((b) => [b.node.id, b]));

    const coordSlice = coords.slice(0, 5);
    const coordH = coordSlice.length > 3 ? 42 : 50;
    const coordYs = distributeY(coordSlice.length, coordH);
    const coordBoxes = coordSlice.map((c, i) => ({
      key: `coord:${c.brand}:${c.region}:${c.locale}:${c.channel}:${i}`,
      coord: c,
      x: 292,
      y: coordYs[i] ?? colTop,
      w: 210,
      h: coordH,
    }));

    const outH = downstreamItems.length > 4 ? 34 : 42;
    const outYs = distributeY(downstreamItems.length, outH);
    const outBoxes = downstreamItems.map((item, i) => ({
      ...item,
      x: 548,
      y: outYs[i] ?? colTop,
      w: 214,
      h: outH,
    }));

    return { nodeBoxes, nodeById, coordBoxes, outBoxes };
  }, [nodes, coords, downstreamItems]);

  const bpsPct = (blastRadius.impact_score_bps / 100).toFixed(2);
  const activeInspect = selectedEntity;

  return (
    <PanelCard
      title="Transitive BlastRadiusGraphDiff (S09)"
      subtitle={
        dossierId
          ? `${dossierId} · ${nodes.length} nodes · ${edges.length} edges · ${coords.length} BRLC coords`
          : `${nodes.length} nodes · ${edges.length} edges · ${coords.length} BRLC coords`
      }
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
            {blastRadius.impact_score_bps} BPS ({bpsPct}%)
          </span>
          <StatusPill status={blastRadius.computed_tier} dot />
        </div>
      }
    >
      {/* Proof & Digest Bar */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 8,
          padding: '7px 14px',
          borderBottom: '1px solid var(--border-subtle)',
          backgroundColor: 'var(--bg-inset)',
          fontSize: 11,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <DigestBadge label="DIFF" digest={blastRadius.diff_digest_hex} head={6} tail={4} />
          <DigestBadge
            label="PROOF"
            digest={blastRadius.proof_receipt_digest_hex}
            head={6}
            tail={4}
          />
        </div>
        <div
          className="oc-mono"
          style={{ display: 'flex', alignItems: 'center', gap: 10, color: 'var(--text-muted)', fontSize: 10.5 }}
        >
          <span>ROUTES: {blastRadius.affected_routes.length}</span>
          <span>CLAIMS: {blastRadius.affected_claim_ids.length}</span>
          <span>MEMORIES: {blastRadius.affected_memory_ids.length}</span>
        </div>
      </div>

      {/* Interactive SVG Transitive Closure Graph */}
      <div style={{ padding: '10px 12px', backgroundColor: '#08090B' }}>
        <svg
          viewBox={`0 0 ${SVG_W} ${SVG_H}`}
          role="img"
          aria-label="Transitive BlastRadiusGraphDiff closure diagram"
          style={{ width: '100%', height: 'auto', display: 'block', userSelect: 'none' }}
        >
          <defs>
            <marker
              id="oc-br-arrow"
              viewBox="0 0 8 8"
              refX="7"
              refY="4"
              markerWidth="5"
              markerHeight="5"
              orient="auto"
            >
              <path d="M 0 1 L 7 4 L 0 7 z" fill={accent} opacity="0.85" />
            </marker>
            <marker
              id="oc-br-edge-arrow"
              viewBox="0 0 8 8"
              refX="7"
              refY="4"
              markerWidth="5"
              markerHeight="5"
              orient="auto"
            >
              <path d="M 0 1 L 7 4 L 0 7 z" fill="#F59E0B" />
            </marker>
          </defs>

          {/* Column Headers & Swimlane Dividers */}
          {[
            { x: 18, w: 236, title: '1 · CHANGED HYPERNODES & EDGES' },
            { x: 284, w: 226, title: '2 · BRLC LATTICE CLOSURE' },
            { x: 540, w: 226, title: '3 · ROUTES, CLAIMS & MEMORY' },
          ].map((col, idx) => (
            <g key={col.title}>
              <rect
                x={col.x - 6}
                y={8}
                width={col.w}
                height={SVG_H - 16}
                rx={2}
                fill="rgba(255,255,255,0.015)"
                stroke="rgba(255,255,255,0.06)"
                strokeWidth={1}
              />
              <text
                x={col.x + 2}
                y={24}
                fill="#9CA3AF"
                fontSize={9}
                fontWeight={700}
                letterSpacing="0.06em"
                fontFamily="var(--font-mono)"
              >
                {col.title}
              </text>
              {idx < 2 ? (
                <line
                  x1={col.x - 6 + col.w}
                  y1={20}
                  x2={col.x - 6 + col.w}
                  y2={SVG_H - 16}
                  stroke="rgba(255,255,255,0.03)"
                />
              ) : null}
            </g>
          ))}

          {/* HyperNodes -> BRLC Coords Connectors */}
          {layout.nodeBoxes.map((nb) =>
            layout.coordBoxes.map((cb) => {
              const x1 = nb.x + nb.w;
              const y1 = nb.y + nb.h / 2;
              const x2 = cb.x;
              const y2 = cb.y + cb.h / 2;
              const isHighlighted =
                hoveredKey === nb.key || hoveredKey === cb.key;
              return (
                <path
                  key={`${nb.key}->${cb.key}`}
                  d={`M ${x1} ${y1} C ${x1 + 26} ${y1}, ${x2 - 26} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={accent}
                  strokeWidth={isHighlighted ? 1.8 : 1.1}
                  opacity={hoveredKey ? (isHighlighted ? 0.9 : 0.14) : 0.48}
                  markerEnd="url(#oc-br-arrow)"
                />
              );
            }),
          )}

          {/* BRLC Coords -> Surface Routes / Claims Connectors */}
          {layout.coordBoxes.map((cb) =>
            layout.outBoxes.map((ob) => {
              const x1 = cb.x + cb.w;
              const y1 = cb.y + cb.h / 2;
              const x2 = ob.x;
              const y2 = ob.y + ob.h / 2;
              const isHighlighted =
                hoveredKey === cb.key || hoveredKey === ob.key;
              return (
                <path
                  key={`${cb.key}->${ob.key}`}
                  d={`M ${x1} ${y1} C ${x1 + 22} ${y1}, ${x2 - 22} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={ob.kind === 'CLAIM' ? '#10B981' : '#3B82F6'}
                  strokeWidth={isHighlighted ? 1.8 : 1.1}
                  opacity={hoveredKey ? (isHighlighted ? 0.9 : 0.14) : 0.45}
                  markerEnd="url(#oc-br-arrow)"
                />
              );
            }),
          )}

          {/* Intra-column HyperEdges */}
          {edges.map((edge, idx) => {
            const src = layout.nodeById.get(edge.source);
            const dst = layout.nodeById.get(edge.target);
            if (!src || !dst) return null;

            const sx = src.x + src.w - 14;
            const sy = src.y + src.h / 2;
            const dx = dst.x + dst.w - 14;
            const dy = dst.y + dst.h / 2;
            const arcX = Math.max(sx, dx) + 12 + idx * 4;
            const badgeW = 84;
            const badgeX = Math.min(246 - badgeW, Math.max(18, arcX - badgeW + 6));
            const edgeKey = `edge:${edge.id}`;
            const isActive =
              hoveredKey === edgeKey ||
              hoveredKey === src.key ||
              hoveredKey === dst.key;

            return (
              <g
                key={edge.id}
                style={{ cursor: 'pointer' }}
                onMouseEnter={() => setHoveredKey(edgeKey)}
                onMouseLeave={() => setHoveredKey(null)}
                onClick={() =>
                  setSelectedEntity({
                    category: 'HyperEdge',
                    id: edge.id,
                    title: `${edge.source} —[${edge.role}]→ ${edge.target}`,
                    detail: `HyperEdge role "${edge.role}" linking ${edge.source} to ${edge.target}`,
                  })
                }
              >
                <path
                  d={`M ${sx} ${sy} C ${arcX} ${sy}, ${arcX} ${dy}, ${dx} ${dy}`}
                  fill="none"
                  stroke="#F59E0B"
                  strokeWidth={isActive ? 2 : 1.4}
                  strokeDasharray="3 2"
                  markerEnd="url(#oc-br-edge-arrow)"
                />
                <rect
                  x={badgeX}
                  y={(sy + dy) / 2 - 8}
                  width={badgeW}
                  height={15}
                  rx={2}
                  fill="#0F1115"
                  stroke="rgba(245, 158, 11, 0.45)"
                />
                <text
                  x={badgeX + badgeW / 2}
                  y={(sy + dy) / 2 + 2.5}
                  textAnchor="middle"
                  fill="#FCD34D"
                  fontSize={8.5}
                  fontFamily="var(--font-mono)"
                >
                  {truncate(edge.role, 14)}
                </text>
              </g>
            );
          })}

          {/* Col 1: HyperNodes */}
          {layout.nodeBoxes.map((nb) => {
            const isHovered = hoveredKey === nb.key;
            return (
              <g
                key={nb.key}
                transform={`translate(${nb.x}, ${nb.y})`}
                style={{ cursor: 'pointer' }}
                onMouseEnter={() => setHoveredKey(nb.key)}
                onMouseLeave={() => setHoveredKey(null)}
                onClick={() =>
                  setSelectedEntity({
                    category: 'HyperNode',
                    id: nb.node.id,
                    title: nb.node.label,
                    detail: `Kind: ${nb.node.kind} · Status: ${nb.node.changed ? 'CHANGED IN CANDIDATE BRANCH' : 'UNCHANGED'}`,
                  })
                }
              >
                <rect
                  x={0}
                  y={0}
                  width={nb.w}
                  height={nb.h}
                  rx={2}
                  fill={isHovered ? '#1A1E27' : '#0F1115'}
                  stroke={isHovered ? '#F4F4F5' : nb.node.changed ? '#F59E0B' : 'rgba(255,255,255,0.16)'}
                  strokeWidth={isHovered ? 1.5 : 1}
                />
                <rect x={0} y={0} width={3} height={nb.h} fill={nb.node.changed ? '#F59E0B' : '#6B7280'} />
                <text
                  x={10}
                  y={17}
                  fill="#FCD34D"
                  fontSize={9}
                  fontWeight={700}
                  fontFamily="var(--font-mono)"
                >
                  {nb.node.kind.toUpperCase()} {nb.node.changed ? '· CHANGED' : ''}
                </text>
                <text
                  x={10}
                  y={32}
                  fill="#F4F4F5"
                  fontSize={10.5}
                  fontWeight={600}
                  fontFamily="var(--font-mono)"
                >
                  {truncate(nb.node.label, 28)}
                </text>
                <text
                  x={10}
                  y={44}
                  fill="#6B7280"
                  fontSize={8.5}
                  fontFamily="var(--font-mono)"
                >
                  {truncate(nb.node.id, 30)}
                </text>
              </g>
            );
          })}

          {/* Col 2: BRLC Coords */}
          {layout.coordBoxes.map((cb) => {
            const isHovered = hoveredKey === cb.key;
            const c = cb.coord;
            return (
              <g
                key={cb.key}
                transform={`translate(${cb.x}, ${cb.y})`}
                style={{ cursor: 'pointer' }}
                onMouseEnter={() => setHoveredKey(cb.key)}
                onMouseLeave={() => setHoveredKey(null)}
                onClick={() =>
                  setSelectedEntity({
                    category: 'BRLC Coord',
                    id: `${c.brand}|${c.region}|${c.locale}|${c.channel}`,
                    title: `${c.brand} · ${c.region}/${c.locale}`,
                    detail: `4D Lattice Coordinate: brand=${c.brand}, region=${c.region}, locale=${c.locale}, channel=${c.channel}`,
                  })
                }
              >
                <rect
                  x={0}
                  y={0}
                  width={cb.w}
                  height={cb.h}
                  rx={2}
                  fill={isHovered ? '#181E2B' : '#0F1115'}
                  stroke={isHovered ? '#F4F4F5' : 'rgba(59, 130, 246, 0.45)'}
                  strokeWidth={isHovered ? 1.5 : 1}
                />
                <rect x={0} y={0} width={3} height={cb.h} fill="#3B82F6" />
                <text
                  x={10}
                  y={16}
                  fill="#93C5FD"
                  fontSize={9}
                  fontWeight={700}
                  fontFamily="var(--font-mono)"
                >
                  BRLC · {c.channel.toUpperCase()}
                </text>
                <text
                  x={10}
                  y={31}
                  fill="#F4F4F5"
                  fontSize={10.5}
                  fontWeight={600}
                  fontFamily="var(--font-mono)"
                >
                  {truncate(`${c.brand} · ${c.region} · ${c.locale}`, 28)}
                </text>
              </g>
            );
          })}

          {/* Col 3: Routes, Claims & Memory */}
          {layout.outBoxes.map((ob) => {
            const isHovered = hoveredKey === ob.key;
            const color =
              ob.kind === 'CLAIM'
                ? '#10B981'
                : ob.kind === 'MEMORY'
                  ? '#F59E0B'
                  : '#3B82F6';
            return (
              <g
                key={ob.key}
                transform={`translate(${ob.x}, ${ob.y})`}
                style={{ cursor: 'pointer' }}
                onMouseEnter={() => setHoveredKey(ob.key)}
                onMouseLeave={() => setHoveredKey(null)}
                onClick={() =>
                  setSelectedEntity({
                    category: ob.kind === 'ROUTE' ? 'Surface Route' : 'Claim / Memory',
                    id: ob.id,
                    title: ob.label,
                    detail: ob.detail,
                  })
                }
              >
                <rect
                  x={0}
                  y={0}
                  width={ob.w}
                  height={ob.h}
                  rx={2}
                  fill={isHovered ? '#181D24' : '#0F1115'}
                  stroke={isHovered ? '#F4F4F5' : 'rgba(255,255,255,0.14)'}
                  strokeWidth={isHovered ? 1.5 : 1}
                />
                <rect x={0} y={0} width={3} height={ob.h} fill={color} />
                <text
                  x={10}
                  y={14}
                  fill={color}
                  fontSize={8.5}
                  fontWeight={700}
                  fontFamily="var(--font-mono)"
                >
                  {ob.kind}
                </text>
                <text
                  x={10}
                  y={28}
                  fill="#F4F4F5"
                  fontSize={10}
                  fontWeight={500}
                  fontFamily="var(--font-mono)"
                >
                  {truncate(ob.label, 29)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Interactive Selection Strip */}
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
          gap: 12,
        }}
      >
        {activeInspect ? (
          <>
            <span style={{ color: 'var(--text-primary)' }}>
              <strong>[{activeInspect.category}]</strong> {activeInspect.title} —{' '}
              <span style={{ color: 'var(--text-secondary)' }}>{activeInspect.detail}</span>
            </span>
            <button
              type="button"
              className="oc-btn oc-btn--xs"
              onClick={() => setSelectedEntity(null)}
            >
              Clear
            </button>
          </>
        ) : (
          <span>
            Click any HyperNode, HyperEdge, BRLC coordinate, or Surface Route to inspect transitive impact binding.
          </span>
        )}
      </div>
    </PanelCard>
  );
}

export default BlastRadiusGraph;
