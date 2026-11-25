import { useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileCheck2,
  Globe,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { setCoord, testEnvelope, WorkbenchApiError } from '../../api/client.js';
import type { BrlcCoord, WorkbenchSnapshot } from '../../api/types.js';
import { DigestBadge, Disclosure, StatusPill, ViewHeader } from '../../components/Primitives.js';

export interface DualSurfaceViewProps {
  snapshot: WorkbenchSnapshot;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
  busy?: boolean;
}

type WireTab = 'agent-ir' | 'mcp' | 'a2a' | 'ocap';

interface AgentAffordanceLike {
  affordance_id?: string;
  action_id?: string;
  required_cap_action?: string;
  supports_dry_run?: boolean;
  blast_radius_tier?: string;
  human_root_only?: boolean;
}

interface AgentClaimLike {
  claim_id?: string;
  statement?: string;
  polarity?: string;
  evidence_digests?: Array<{ digest_hex?: string }>;
}

interface AgentPolicyGuardLike {
  guard_id?: string;
  autonomy_tier?: string;
  policy_digest?: { digest_hex?: string };
  requires_human_signoff?: boolean;
}

const BRLC_PRESETS: ReadonlyArray<{ label: string; coord: BrlcCoord }> = [
  {
    label: 'US · English',
    coord: { brand: 'objectcore.ai', region: 'US', locale: 'en-US', channel: 'human_web' },
  },
  {
    label: 'EU · German',
    coord: { brand: 'objectcore.ai', region: 'EU', locale: 'de-DE', channel: 'agent_mcp' },
  },
  {
    label: 'JP · Japanese',
    coord: { brand: 'objectcore.ai', region: 'JP', locale: 'ja-JP', channel: 'api_protocol' },
  },
];

function coordsEqual(a: BrlcCoord, b: BrlcCoord): boolean {
  return (
    a.brand === b.brand &&
    a.region === b.region &&
    a.locale === b.locale &&
    a.channel === b.channel
  );
}

function isCssColor(value: string): boolean {
  const v = value.trim();
  return (
    /^#[0-9a-fA-F]{3,8}$/.test(v) ||
    /^rgba?\(/i.test(v) ||
    /^hsla?\(/i.test(v)
  );
}

function formatContrastRatio(milli: number): string {
  return `${(milli / 1000).toFixed(1)}:1`;
}

function resolveWcagTierBadge(milli: number, wcagLevel: string): string {
  if (milli >= 7000) return 'AAA';
  if (milli >= 4500) return 'AA';
  return wcagLevel || 'AA';
}

function renderColoredJson(value: unknown): ReactNode {
  const json = JSON.stringify(value, null, 2) ?? 'null';
  const lines = json.split('\n');
  const tokenRegex =
    /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;

  return lines.map((line, lineIdx) => {
    const parts: ReactNode[] = [];
    let lastIndex = 0;
    let match: RegExpExecArray | null;
    tokenRegex.lastIndex = 0;

    while ((match = tokenRegex.exec(line)) !== null) {
      if (match.index > lastIndex) {
        parts.push(
          <span key={`p-${lineIdx}-${lastIndex}`} style={{ color: '#6B7280' }}>
            {line.slice(lastIndex, match.index)}
          </span>,
        );
      }
      const [full, strToken, colon, boolOrNull] = match;
      if (strToken !== undefined && colon !== undefined) {
        parts.push(
          <span key={`k-${lineIdx}-${match.index}`} style={{ color: '#93C5FD' }}>
            {strToken}
          </span>,
        );
        parts.push(
          <span key={`c-${lineIdx}-${match.index}`} style={{ color: '#6B7280' }}>
            {colon}
          </span>,
        );
      } else if (strToken !== undefined) {
        parts.push(
          <span key={`s-${lineIdx}-${match.index}`} style={{ color: '#6EE7B7' }}>
            {strToken}
          </span>,
        );
      } else if (boolOrNull !== undefined) {
        parts.push(
          <span
            key={`b-${lineIdx}-${match.index}`}
            style={{ color: boolOrNull === 'null' ? '#9CA3AF' : '#60A5FA' }}
          >
            {boolOrNull}
          </span>,
        );
      } else {
        parts.push(
          <span key={`n-${lineIdx}-${match.index}`} style={{ color: '#FBBF24' }}>
            {full}
          </span>,
        );
      }
      lastIndex = match.index + full.length;
    }

    if (lastIndex < line.length) {
      parts.push(
        <span key={`e-${lineIdx}-${lastIndex}`} style={{ color: '#6B7280' }}>
          {line.slice(lastIndex)}
        </span>,
      );
    }

    return (
      <div key={lineIdx} style={{ display: 'flex', gap: 12 }}>
        <span
          style={{
            minWidth: 28,
            textAlign: 'right',
            color: '#4B5563',
            userSelect: 'none',
            flexShrink: 0,
          }}
        >
          {lineIdx + 1}
        </span>
        <span
          style={{
            flex: 1,
            minWidth: 0,
            paddingLeft: `${(line.match(/^ */)?.[0].length ?? 0) * 0.6}ch`,
            textIndent: `-${(line.match(/^ */)?.[0].length ?? 0) * 0.6}ch`,
            whiteSpace: 'pre-wrap',
            overflowWrap: 'anywhere',
            wordBreak: 'break-word',
          }}
        >
          {parts.length > 0 ? parts : ' '}
        </span>
      </div>
    );
  });
}

export function DualSurfaceView({
  snapshot,
  onSnapshotUpdate,
  busy = false,
}: DualSurfaceViewProps) {
  const ds = snapshot.dual_surface;
  const [activeTab, setActiveTab] = useState<WireTab>('agent-ir');
  const [feedMode, setFeedMode] = useState<'summary' | 'json'>('summary');
  const [copiedWire, setCopiedWire] = useState(false);
  const [selectedAffordanceId, setSelectedAffordanceId] = useState<string | null>(null);
  const [hoveredSvgNode, setHoveredSvgNode] = useState<string | null>(null);
  const [pendingAction, setPendingAction] = useState<string | null>(null);
  const [actionError, setActionError] = useState<{ code: string; message: string } | null>(null);

  const isBusy = busy || pendingAction !== null;

  useEffect(() => {
    if (!copiedWire) return;
    const timer = window.setTimeout(() => setCopiedWire(false), 1500);
    return () => window.clearTimeout(timer);
  }, [copiedWire]);

  const activeWirePayload = useMemo(() => {
    switch (activeTab) {
      case 'agent-ir':
        return ds.agent_surface_ir;
      case 'mcp':
        return ds.mcp_frame;
      case 'a2a':
        return ds.a2a_card;
      case 'ocap':
        return ds.ocap_frame;
    }
  }, [activeTab, ds.a2a_card, ds.agent_surface_ir, ds.mcp_frame, ds.ocap_frame]);

  const agentIrTyped = ds.agent_surface_ir as {
    typed_capabilities?: AgentAffordanceLike[];
    claim_evidence_graph?: AgentClaimLike[];
    policy_constraints?: AgentPolicyGuardLike[];
    canonical_profile?: string;
    surface_id?: string;
  };

  const parityRows = useMemo(() => {
    const rows: Array<{
      id: string;
      dimension: 'CLAIM' | 'AFFORDANCE' | 'POLICY_GUARD';
      identifier: string;
      humanBinding: string;
      agentBinding: string;
      verified: boolean;
      highlightKey?: string;
    }> = [];

    const agentClaims = agentIrTyped.claim_evidence_graph ?? [];
    for (const claim of ds.claims) {
      const matched = agentClaims.find((ac) => ac.claim_id === claim.claim_id);
      rows.push({
        id: `claim:${claim.claim_id}`,
        dimension: 'CLAIM',
        identifier: claim.claim_id,
        humanBinding: `${claim.polarity} · EV:${claim.evidence_id}`,
        agentBinding: matched
          ? `claim_evidence_graph (${matched.evidence_digests?.length ?? 1} ev)`
          : claim.agent_bound
            ? 'Bound in AgentSurfaceIR'
            : 'Missing in AgentSurfaceIR',
        verified: claim.human_bound && claim.agent_bound && ds.parity_passed,
      });
    }

    const agentCaps = agentIrTyped.typed_capabilities ?? [];
    for (const aff of ds.human_render.affordances) {
      const matched = agentCaps.find(
        (cap) => cap.affordance_id === aff.id || cap.required_cap_action === aff.action,
      );
      rows.push({
        id: `aff:${aff.id}`,
        dimension: 'AFFORDANCE',
        identifier: aff.id,
        humanBinding: `${aff.label} (${aff.action})`,
        agentBinding: matched
          ? `${matched.action_id ?? matched.affordance_id} · ${matched.required_cap_action ?? aff.action}`
          : `Cap ${aff.action}`,
        verified: Boolean(matched) && ds.parity_passed,
        highlightKey: aff.id,
      });
    }

    const guards = agentIrTyped.policy_constraints ?? [];
    for (const guard of guards) {
      const gId = guard.guard_id ?? 'guard:autonomy';
      rows.push({
        id: `guard:${gId}`,
        dimension: 'POLICY_GUARD',
        identifier: gId,
        humanBinding: guard.requires_human_signoff
          ? `HUMAN_ROOT Sign-Off · Tier ${guard.autonomy_tier ?? snapshot.autonomy_tier}`
          : `Autonomy ${guard.autonomy_tier ?? snapshot.autonomy_tier} Guard`,
        agentBinding: `Tier ${guard.autonomy_tier ?? snapshot.autonomy_tier} · policy ${guard.policy_digest?.digest_hex?.slice(0, 8) ?? 'sealed'}`,
        verified: ds.parity_passed,
      });
    }

    return rows;
  }, [
    agentIrTyped.claim_evidence_graph,
    agentIrTyped.policy_constraints,
    agentIrTyped.typed_capabilities,
    ds.claims,
    ds.human_render.affordances,
    ds.parity_passed,
    snapshot.autonomy_tier,
  ]);

  const handleSelectPreset = async (presetCoord: BrlcCoord) => {
    setActionError(null);
    setPendingAction(`coord:${presetCoord.region}:${presetCoord.channel}`);
    try {
      const updated = await setCoord({
        ...presetCoord,
        brand: ds.coord.brand || presetCoord.brand,
      });
      onSnapshotUpdate?.(updated);
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        setActionError({ code: err.code, message: err.message });
        if (err.snapshot) onSnapshotUpdate?.(err.snapshot);
      } else {
        setActionError({
          code: 'E_COORD_SWITCH_FAILED',
          message: err instanceof Error ? err.message : 'Failed to switch region',
        });
      }
    } finally {
      setPendingAction(null);
    }
  };

  const handleTestEnvelope = async (mode: 'valid' | 'tampered-sig' | 'empty-proofs') => {
    setActionError(null);
    setPendingAction(`envelope:${mode}`);
    try {
      const updated = await testEnvelope(mode);
      onSnapshotUpdate?.(updated);
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        setActionError({ code: err.code, message: err.message });
        if (err.snapshot) onSnapshotUpdate?.(err.snapshot);
      } else {
        setActionError({
          code: 'E_ENVELOPE_TEST_FAILED',
          message: err instanceof Error ? err.message : 'Failed to verify agent action',
        });
      }
    } finally {
      setPendingAction(null);
    }
  };

  const handleCopyWireJson = async () => {
    const serialized = JSON.stringify(activeWirePayload, null, 2);
    try {
      await navigator.clipboard.writeText(serialized);
      setCopiedWire(true);
    } catch {
      const el = document.createElement('textarea');
      el.value = serialized;
      el.setAttribute('readonly', '');
      el.style.position = 'absolute';
      el.style.left = '-9999px';
      document.body.appendChild(el);
      el.select();
      document.execCommand('copy');
      document.body.removeChild(el);
      setCopiedWire(true);
    }
  };

  const contrastText = formatContrastRatio(ds.human_render.contrast_ratio_milli);
  const wcagTier = resolveWcagTierBadge(
    ds.human_render.contrast_ratio_milli,
    ds.human_render.wcag_level,
  );
  const tokenEntries = Object.entries(ds.human_render.design_tokens);
  const lastEnv = ds.envelope_last_test;

  const activeProtocolDesc =
    activeTab === 'agent-ir'
      ? 'Canonical JSON Schema · Typed capabilities & claims'
      : activeTab === 'mcp'
        ? 'Model Context Protocol · Tool & resource manifest'
        : activeTab === 'a2a'
          ? 'Agent-to-Agent Card · Discovery & auth endpoints'
          : 'OCAP Binary · Compact signed transport frame';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
      <ViewHeader
        title="Web + AI Preview"
        description="Edit once to update both the human website and structured AI agent feeds in lockstep."
        right={
          <StatusPill
            status={ds.parity_passed ? '1:1 Synced' : 'Mismatch'}
            tone={ds.parity_passed ? 'nominal' : 'critical'}
            dot
          />
        }
      />

      {/* Single Compact Region Bar */}
      <div className="oc-stat-strip">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Region</span>
          <div className="oc-segmented" role="group" aria-label="Region and Language Presets">
            {BRLC_PRESETS.map((preset) => {
              const active = coordsEqual(ds.coord, {
                ...preset.coord,
                brand: ds.coord.brand || preset.coord.brand,
              });
              const loadingThis =
                pendingAction === `coord:${preset.coord.region}:${preset.coord.channel}`;
              return (
                <button
                  key={preset.label}
                  type="button"
                  disabled={isBusy}
                  onClick={() => void handleSelectPreset(preset.coord)}
                  className={`oc-segmented-btn ${active ? 'is-active' : ''}`}
                >
                  <Globe size={11} />
                  <span>{loadingThis ? 'Switching…' : preset.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="oc-mono" style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 11, color: 'var(--text-muted)' }}>
          <span>{ds.claims.length} Claims</span>
          <span>·</span>
          <span>{ds.human_render.affordances.length} Actions</span>
          <span>·</span>
          <span style={{ color: 'var(--status-nominal)' }}>{wcagTier} ({contrastText})</span>
        </div>
      </div>

      {actionError ? (
        <div
          className="oc-mono"
          style={{
            padding: '8px 12px',
            border: '1px solid var(--status-critical-border)',
            backgroundColor: 'var(--status-critical-dim)',
            color: 'var(--status-critical)',
            borderRadius: 'var(--radius-xs)',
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

      {/* Split-Screen Canvas */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(460px, 1fr))',
          gap: 16,
          minWidth: 0,
        }}
      >
        {/* Left Pane — Human Web Preview */}
        <section className="oc-card" style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}>
          <header className="oc-card-header">
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0 }}>
              <h2 className="oc-card-title">Human Web Preview</h2>
              <span className="oc-card-subtitle">
                {ds.coord.region} · {ds.coord.locale}
              </span>
            </div>
            <StatusPill
              status={`Readability ${wcagTier}`}
              tone={ds.human_render.contrast_ratio_milli >= 4500 ? 'nominal' : 'caution'}
            />
          </header>

          <div className="oc-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div
              style={{
                border: '1px solid var(--border-strong)',
                borderRadius: 'var(--radius-xs)',
                backgroundColor: '#07080A',
                overflow: 'hidden',
              }}
            >
              {/* Browser Address Bar */}
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 6,
                  padding: '7px 12px',
                  borderBottom: '1px solid var(--border-hairline)',
                  backgroundColor: '#0D0F14',
                }}
              >
                <Lock size={11} style={{ color: 'var(--status-nominal)', flexShrink: 0 }} />
                <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                  https://{ds.coord.brand}
                  {ds.route_path}
                </span>
              </div>

              <div style={{ padding: 16, display: 'flex', flexDirection: 'column', gap: 16 }}>
                {/* Headline + Subheadline */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <h3 style={{ fontSize: 19, fontWeight: 700, lineHeight: 1.25 }}>
                    {ds.human_render.headline}
                  </h3>
                  <p style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                    {ds.human_render.subheadline}
                  </p>
                </div>

                {/* Clean Human CTA Buttons */}
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                  {ds.human_render.affordances.map((aff, idx) => {
                    const selected = selectedAffordanceId === aff.id;
                    return (
                      <button
                        key={aff.id}
                        type="button"
                        onClick={() =>
                          setSelectedAffordanceId((prev) => (prev === aff.id ? null : aff.id))
                        }
                        className={`oc-btn ${
                          idx === 0 ? 'oc-btn--cta' : selected ? 'oc-btn--primary' : ''
                        }`}
                        title={`Mapped action: ${aff.action}`}
                      >
                        <span>{aff.label}</span>
                      </button>
                    );
                  })}
                </div>

                {/* Verified Claims */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <span className="oc-section-label">Verified Claims</span>
                  {ds.claims.map((claim) => (
                    <div
                      key={claim.claim_id}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 10,
                        padding: '8px 10px',
                        backgroundColor: 'var(--bg-panel)',
                        border: '1px solid var(--border-hairline)',
                        borderRadius: 'var(--radius-xs)',
                      }}
                    >
                      <span style={{ fontSize: 12, color: 'var(--text-primary)', lineHeight: 1.4 }}>
                        {claim.statement}
                      </span>
                      <StatusPill status="Verified" tone="nominal" dot />
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Inner Collapsed Disclosure: Design Tokens & Claim Proofs */}
            <Disclosure
              label="Design Tokens & Claim Proofs"
              summary={`${tokenEntries.length} bound tokens · ${ds.claims.length} evidence citations`}
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {tokenEntries.map(([key, value]) => {
                    const color = isCssColor(value);
                    return (
                      <div
                        key={key}
                        className="oc-mono"
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 6,
                          padding: '4px 8px',
                          backgroundColor: 'var(--bg-panel)',
                          border: '1px solid var(--border-hairline)',
                          borderRadius: 'var(--radius-xs)',
                          fontSize: 10.5,
                        }}
                      >
                        {color ? (
                          <span
                            aria-hidden="true"
                            style={{
                              width: 10,
                              height: 10,
                              borderRadius: 2,
                              backgroundColor: value,
                              border: '1px solid rgba(255,255,255,0.28)',
                              flexShrink: 0,
                            }}
                          />
                        ) : null}
                        <span style={{ color: 'var(--text-muted)' }}>{key}:</span>
                        <span style={{ color: 'var(--text-primary)' }}>{value}</span>
                      </div>
                    );
                  })}
                </div>
                {ds.claims.map((claim) => (
                  <div
                    key={claim.claim_id}
                    className="oc-mono"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                      fontSize: 10.5,
                      color: 'var(--text-secondary)',
                    }}
                  >
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                      <FileCheck2 size={11} style={{ color: 'var(--status-nominal)' }} />
                      {claim.claim_id} ({claim.polarity})
                    </span>
                    <span style={{ color: 'var(--status-nominal)' }}>evidence_id: {claim.evidence_id}</span>
                  </div>
                ))}
              </div>
            </Disclosure>
          </div>
        </section>

        {/* Right Pane — AI Agent Feed */}
        <section className="oc-card" style={{ minWidth: 0, display: 'flex', flexDirection: 'column' }}>
          <header className="oc-card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0 }}>
              <h2 className="oc-card-title">AI Agent Feed</h2>
              <span className="oc-card-subtitle">{activeProtocolDesc}</span>
            </div>

            <div className="oc-segmented" role="group" aria-label="Agent feed display format">
              <button
                type="button"
                className={`oc-segmented-btn ${feedMode === 'summary' ? 'is-active' : ''}`}
                onClick={() => setFeedMode('summary')}
              >
                Summary
              </button>
              <button
                type="button"
                className={`oc-segmented-btn ${feedMode === 'json' ? 'is-active' : ''}`}
                onClick={() => setFeedMode('json')}
              >
                Raw JSON
              </button>
            </div>
          </header>

          {/* Compact Protocol Tabs + Copy Button */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              padding: '8px 14px',
              borderBottom: '1px solid var(--border-hairline)',
              backgroundColor: 'var(--bg-inset)',
              flexWrap: 'wrap',
            }}
          >
            <div className="oc-segmented" role="tablist" aria-label="Agent Protocol Wire Tabs">
              {(
                [
                  { id: 'agent-ir', label: 'Structured' },
                  { id: 'mcp', label: 'MCP' },
                  { id: 'a2a', label: 'A2A' },
                  { id: 'ocap', label: 'OCAP' },
                ] as const
              ).map((tab) => {
                const isActive = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    onClick={() => setActiveTab(tab.id)}
                    className={`oc-segmented-btn ${isActive ? 'is-active' : ''}`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            {feedMode === 'json' ? (
              <button
                type="button"
                onClick={() => void handleCopyWireJson()}
                className={`oc-btn oc-btn--xs oc-mono ${copiedWire ? 'oc-btn--nominal' : ''}`}
              >
                {copiedWire ? <Check size={11} /> : <Copy size={11} />}
                <span>{copiedWire ? 'Copied' : 'Copy JSON'}</span>
              </button>
            ) : null}
          </div>

          <div className="oc-card-body" style={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
            {feedMode === 'summary' ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {/* Route & Protocol Overview */}
                <div
                  style={{
                    padding: '10px 12px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                    flexWrap: 'wrap',
                  }}
                >
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                    <span className="oc-section-label">Protocol &amp; Route</span>
                    <span className="oc-mono" style={{ fontSize: 11.5, color: 'var(--text-primary)' }}>
                      {activeTab.toUpperCase()} · {ds.coord.brand}{ds.route_path} ({ds.coord.locale})
                    </span>
                  </div>
                  <StatusPill
                    status={activeTab === 'ocap' ? 'Binary Framed' : 'Machine Readable'}
                    tone="info"
                    dot
                  />
                </div>

                {/* Available Agent Actions */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <span className="oc-section-label">Available Agent Actions</span>
                  {ds.human_render.affordances.map((aff) => (
                    <div
                      key={aff.id}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        padding: '8px 10px',
                        backgroundColor: 'var(--bg-inset)',
                        border: '1px solid var(--border-hairline)',
                        borderRadius: 'var(--radius-xs)',
                      }}
                    >
                      <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--text-primary)' }}>
                        {aff.label}
                      </span>
                      <span className="oc-mono" style={{ fontSize: 10.5, color: '#93c5fd' }}>
                        {aff.action}
                      </span>
                    </div>
                  ))}
                </div>

                {/* Synced Claims Summary */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <span className="oc-section-label">Evidence-Backed Facts</span>
                  {ds.claims.map((claim) => (
                    <div
                      key={claim.claim_id}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        padding: '8px 10px',
                        backgroundColor: 'var(--bg-inset)',
                        border: '1px solid var(--border-hairline)',
                        borderRadius: 'var(--radius-xs)',
                      }}
                    >
                      <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                        {claim.statement}
                      </span>
                      <span className="oc-mono" style={{ fontSize: 10, color: 'var(--status-nominal)', flexShrink: 0 }}>
                        {claim.evidence_id}
                      </span>
                    </div>
                  ))}
                </div>

                {/* Active Safety Guard */}
                <div
                  style={{
                    padding: '9px 12px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-hairline)',
                    borderRadius: 'var(--radius-xs)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                  }}
                >
                  <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                    Safety Guard · Autonomy {snapshot.autonomy_tier} (requires signed proof)
                  </span>
                  <StatusPill status="Enforced" tone="nominal" dot />
                </div>
              </div>
            ) : (
              <div
                className="oc-code-block"
                style={{
                  flex: 1,
                  minHeight: 320,
                  maxHeight: 460,
                  overflow: 'auto',
                  fontSize: 9.8,
                }}
              >
                {renderColoredJson(activeWirePayload)}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Disclosure 1: Sync Verification & Compiler Pipeline */}
      <Disclosure
        label="Sync Verification & Compiler Pipeline"
        summary="1:1 match proven across every claim, action & rule"
        badge={
          <StatusPill
            status={ds.parity_passed ? '1:1 Proven' : 'Mismatch'}
            tone={ds.parity_passed ? 'nominal' : 'critical'}
            dot
          />
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
            <span className="oc-mono" style={{ fontSize: 10.5, color: 'var(--text-secondary)' }}>
              {ds.coord.brand} × {ds.coord.region} × {ds.coord.locale} × {ds.coord.channel} · ROUTE {ds.route_path}
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <DigestBadge label="TX" digest={ds.tx_commit_hex} head={6} tail={4} />
              <DigestBadge label="HumanIR" digest={ds.human_ir_digest_hex} head={6} tail={4} />
              <DigestBadge label="AgentIR" digest={ds.agent_ir_digest_hex} head={6} tail={4} />
              <DigestBadge label="Parity" digest={ds.parity_proof_digest_hex} head={6} tail={4} />
            </div>
          </div>

          {/* Compiler Lowering SVG */}
          <div style={{ padding: '10px 12px', backgroundColor: '#07080A', border: '1px solid var(--border-hairline)', borderRadius: 'var(--radius-xs)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 }}>
              <span className="oc-section-label">Single-Source Lowering Pipeline</span>
              <span className="oc-mono" style={{ fontSize: 10.5, color: 'var(--text-secondary)' }}>
                {hoveredSvgNode ?? 'Hover a stage to inspect digest binding'}
              </span>
            </div>
            <svg viewBox="0 0 1000 84" style={{ width: '100%', height: 74, display: 'block' }} role="img" aria-label="Single-source dual-surface compilation and parity topology">
              <path d="M 185 42 L 245 42" stroke="#3B82F6" strokeWidth="1.5" fill="none" />
              <path d="M 415 42 L 455 42 L 455 20 L 495 20" stroke="#10B981" strokeWidth="1.5" fill="none" />
              <path d="M 415 42 L 455 42 L 455 64 L 495 64" stroke="#3B82F6" strokeWidth="1.5" fill="none" />
              <path d="M 695 20 L 735 20 L 735 42 L 775 42" stroke={ds.parity_passed ? '#10B981' : '#EF4444'} strokeWidth="1.5" fill="none" />
              <path d="M 695 64 L 735 64 L 735 42 L 775 42" stroke={ds.parity_passed ? '#10B981' : '#EF4444'} strokeWidth="1.5" fill="none" />
              <g onMouseEnter={() => setHoveredSvgNode(`S02 Hypergraph Trunk TX #${snapshot.tx_counter}`)} onMouseLeave={() => setHoveredSvgNode(null)} style={{ cursor: 'pointer' }}>
                <rect x="10" y="14" width="175" height="56" rx="2" fill="#0F1115" stroke="rgba(255,255,255,0.14)" />
                <text x="22" y="34" fill="#9CA3AF" fontSize="9.5" fontFamily="JetBrains Mono, monospace">SOURCE GRAPH</text>
                <text x="22" y="54" fill="#F4F4F5" fontSize="11.5" fontFamily="JetBrains Mono, monospace">TX #{String(snapshot.tx_counter).padStart(5, '0')}</text>
              </g>
              <g onMouseEnter={() => setHoveredSvgNode(`Region Slice (${ds.coord.region} · ${ds.coord.locale})`)} onMouseLeave={() => setHoveredSvgNode(null)} style={{ cursor: 'pointer' }}>
                <rect x="245" y="14" width="170" height="56" rx="2" fill="#0F1115" stroke="rgba(59,130,246,0.4)" />
                <text x="257" y="34" fill="#93C5FD" fontSize="9.5" fontFamily="JetBrains Mono, monospace">REGION SLICE</text>
                <text x="257" y="54" fill="#F4F4F5" fontSize="11" fontFamily="JetBrains Mono, monospace">{ds.coord.region} · {ds.coord.locale}</text>
              </g>
              <g onMouseEnter={() => setHoveredSvgNode(`HumanExperienceIR · ${ds.human_ir_digest_hex.slice(0, 12)}…`)} onMouseLeave={() => setHoveredSvgNode(null)} style={{ cursor: 'pointer' }}>
                <rect x="495" y="3" width="200" height="34" rx="2" fill="#0F1115" stroke="rgba(16,185,129,0.38)" />
                <circle cx="508" cy="20" r="3" fill="#10B981" />
                <text x="518" y="24" fill="#F4F4F5" fontSize="10.5" fontFamily="JetBrains Mono, monospace">Human Web ({ds.human_ir_digest_hex.slice(0, 8)})</text>
              </g>
              <g onMouseEnter={() => setHoveredSvgNode(`AgentSurfaceIR · ${ds.agent_ir_digest_hex.slice(0, 12)}…`)} onMouseLeave={() => setHoveredSvgNode(null)} style={{ cursor: 'pointer' }}>
                <rect x="495" y="47" width="200" height="34" rx="2" fill="#0F1115" stroke="rgba(59,130,246,0.38)" />
                <circle cx="508" cy="64" r="3" fill="#3B82F6" />
                <text x="518" y="68" fill="#F4F4F5" fontSize="10.5" fontFamily="JetBrains Mono, monospace">AI Agent IR ({ds.agent_ir_digest_hex.slice(0, 8)})</text>
              </g>
              <g onMouseEnter={() => setHoveredSvgNode(`Parity Proof · ${ds.parity_proof_digest_hex.slice(0, 12)}…`)} onMouseLeave={() => setHoveredSvgNode(null)} style={{ cursor: 'pointer' }}>
                <rect x="775" y="14" width="215" height="56" rx="2" fill={ds.parity_passed ? 'rgba(16,185,129,0.1)' : 'rgba(239,68,68,0.12)'} stroke={ds.parity_passed ? 'rgba(16,185,129,0.45)' : 'rgba(239,68,68,0.45)'} />
                <text x="788" y="34" fill={ds.parity_passed ? '#10B981' : '#EF4444'} fontSize="9.5" fontFamily="JetBrains Mono, monospace">PARITY CHECK</text>
                <text x="788" y="54" fill="#F4F4F5" fontSize="11" fontFamily="JetBrains Mono, monospace">{ds.parity_passed ? '1:1 MATCH PROVEN' : 'MISMATCH'}</text>
              </g>
            </svg>
          </div>

          <div className="oc-table-wrap">
            <table className="oc-table">
              <thead>
                <tr>
                  <th>Dimension</th>
                  <th>Identifier</th>
                  <th>Human Surface</th>
                  <th>Agent Surface</th>
                  <th>Match Proof</th>
                </tr>
              </thead>
              <tbody>
                {parityRows.map((row) => {
                  const isHighlighted =
                    selectedAffordanceId !== null && row.highlightKey === selectedAffordanceId;
                  return (
                    <tr
                      key={row.id}
                      style={{ backgroundColor: isHighlighted ? 'var(--status-info-dim)' : undefined }}
                    >
                      <td>
                        <StatusPill
                          status={row.dimension}
                          tone={
                            row.dimension === 'CLAIM'
                              ? 'nominal'
                              : row.dimension === 'AFFORDANCE'
                                ? 'info'
                                : 'caution'
                          }
                        />
                      </td>
                      <td className="oc-mono" style={{ color: 'var(--text-primary)', fontWeight: 500 }}>
                        {row.identifier}
                      </td>
                      <td className="oc-mono" style={{ fontSize: 11.5 }}>{row.humanBinding}</td>
                      <td className="oc-mono" style={{ fontSize: 11.5 }}>{row.agentBinding}</td>
                      <td>
                        <StatusPill
                          status={row.verified ? '1:1 VERIFIED' : 'MISMATCH'}
                          tone={row.verified ? 'nominal' : 'critical'}
                          dot
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </Disclosure>

      {/* Disclosure 2: Security Gate */}
      <Disclosure
        label="Security Gate: Test an Agent Action"
        summary="Test valid signed actions vs tampered or unproven requests"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleTestEnvelope('valid')}
              className="oc-btn oc-btn--sm oc-btn--cta"
            >
              <ShieldCheck size={13} />
              <span>{pendingAction === 'envelope:valid' ? 'Verifying…' : 'Valid Signed Action'}</span>
            </button>
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleTestEnvelope('tampered-sig')}
              className="oc-btn oc-btn--sm oc-btn--danger"
            >
              <KeyRound size={13} />
              <span>{pendingAction === 'envelope:tampered-sig' ? 'Testing…' : 'Tampered Payload (Blocked)'}</span>
            </button>
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleTestEnvelope('empty-proofs')}
              className="oc-btn oc-btn--sm oc-btn--danger"
            >
              <ShieldAlert size={13} />
              <span>{pendingAction === 'envelope:empty-proofs' ? 'Testing…' : 'Empty Proof (Blocked)'}</span>
            </button>
          </div>

          {lastEnv ? (
            <div
              style={{
                padding: '10px 12px',
                borderRadius: 'var(--radius-xs)',
                border: `1px solid ${
                  lastEnv.admitted ? 'var(--status-nominal-border)' : 'var(--status-critical-border)'
                }`,
                backgroundColor: lastEnv.admitted
                  ? 'var(--status-nominal-dim)'
                  : 'var(--status-critical-dim)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 12,
                flexWrap: 'wrap',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, minWidth: 0 }}>
                {lastEnv.admitted ? (
                  <CheckCircle2 size={16} style={{ color: 'var(--status-nominal)', marginTop: 1, flexShrink: 0 }} />
                ) : (
                  <ShieldAlert size={16} style={{ color: 'var(--status-critical)', marginTop: 1, flexShrink: 0 }} />
                )}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <StatusPill
                      status={lastEnv.admitted ? 'ADMITTED' : 'REJECTED'}
                      tone={lastEnv.admitted ? 'nominal' : 'critical'}
                      dot
                    />
                    {lastEnv.error_code ? (
                      <span className="oc-mono" style={{ fontSize: 11, color: 'var(--status-critical)', fontWeight: 700 }}>
                        {lastEnv.error_code}
                      </span>
                    ) : null}
                  </div>
                  <p style={{ fontSize: 12, color: 'var(--text-primary)' }}>{lastEnv.message}</p>
                </div>
              </div>
              <DigestBadge label="ENVELOPE" digest={lastEnv.envelope_digest_hex} head={6} tail={4} />
            </div>
          ) : (
            <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
              Run one of the checks above to verify how signed vs forged AI requests are handled.
            </span>
          )}
        </div>
      </Disclosure>
    </div>
  );
}

export default DualSurfaceView;
