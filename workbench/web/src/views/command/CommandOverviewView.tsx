import { useMemo, useState } from 'react';
import {
  ArrowLeftRight,
  ArrowRight,
  Bot,
  CheckCircle2,
  Layers,
  Lock,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { testEnvelope, WorkbenchApiError } from '../../api/client.js';
import type { WorkbenchSnapshot, WorkbenchViewId } from '../../api/types.js';
import { DigestBadge, Disclosure, PanelCard, StatusPill, ViewHeader } from '../../components/Primitives.js';
import { TopologySvgMap } from './TopologySvgMap.js';

export interface CommandOverviewViewProps {
  snapshot: WorkbenchSnapshot;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
  onNavigate?: (view: WorkbenchViewId) => void;
}

const GENESIS_STAGES = [
  {
    id: 'TCB_INIT',
    index: '01',
    label: 'TCB_INIT',
    subtitle: '2-of-3 HUMAN_ROOT quorum & L0 anchor',
  },
  {
    id: 'GENESIS_GRAPH',
    index: '02',
    label: 'GENESIS_GRAPH',
    subtitle: 'Hypergraph trunk, BRLC & MCP/OCAP/A2A',
  },
  {
    id: 'MINT_SCOPED_CAPABILITIES',
    index: '03',
    label: 'MINT_SCOPED_CAPABILITIES',
    subtitle: 'Attenuated S23–S26 tokens (L0 excluded)',
  },
  {
    id: 'SELF_HOST_LOOP_ACTIVE',
    index: '04',
    label: 'SELF_HOST_LOOP_ACTIVE',
    subtitle: 'S22 self-hosting loop & S07 sessions live',
  },
] as const;

const WORKFLOW_CARDS = [
  {
    view: 'mission-control' as const,
    title: 'Approvals',
    desc: 'Review impact, collect human sign-off, or freeze AI.',
    icon: ShieldCheck,
    accent: '#F59E0B',
  },
  {
    view: 'dual-surface' as const,
    title: 'Web + AI',
    desc: 'Edit once; keep your website and AI feeds synced.',
    icon: Layers,
    accent: '#3B82F6',
  },
  {
    view: 'migration' as const,
    title: 'Migrations',
    desc: 'Import a legacy CMS safely with instant rollback.',
    icon: ArrowLeftRight,
    accent: '#10B981',
  },
  {
    view: 'company' as const,
    title: 'AI Teams',
    desc: 'Run 4 autonomous teams behind a locked security wall.',
    icon: Bot,
    accent: '#93C5FD',
  },
] as const;

export function CommandOverviewView({
  snapshot,
  onSnapshotUpdate,
  onNavigate,
}: CommandOverviewViewProps) {
  const [selectedSubsystemId, setSelectedSubsystemId] = useState<string>('S01');
  const [verifyingEnvelope, setVerifyingEnvelope] = useState(false);
  const [envelopeVerdict, setEnvelopeVerdict] = useState<{
    ok: boolean;
    code?: string;
    message: string;
    digestHex?: string;
  } | null>(null);

  const stageIndex = useMemo(() => {
    const idx = GENESIS_STAGES.findIndex((s) => s.id === snapshot.genesis_stage);
    return idx >= 0 ? idx : snapshot.booted ? GENESIS_STAGES.length - 1 : 0;
  }, [snapshot.genesis_stage, snapshot.booted]);

  const stageDigests = useMemo(() => {
    const findAuditDigest = (eventIds: string[]) => {
      const match = snapshot.audit_events.find((e) => eventIds.includes(e.event_id));
      return match?.digest_hex;
    };

    const mintedDigest =
      snapshot.role_capabilities[0]?.token_digest_hex ??
      findAuditDigest(['OC-EVT-BOOT-ROLE-MINTED']) ??
      snapshot.tcb_root_anchor_hex;

    const genesisGraphDigest =
      snapshot.dual_surface.tx_commit_hex ||
      findAuditDigest(['OC-EVT-GRAPH-COMMITTED', 'OC-EVT-SURF-COORDINATE-PROJECTED']) ||
      snapshot.tcb_root_anchor_hex;

    const loopActiveDigest =
      findAuditDigest(['OC-EVT-BOOT-GENESIS-COMPLETED', 'OC-EVT-BOOT-ENVELOPE-ADMITTED']) ??
      snapshot.tcb_root_anchor_hex;

    return {
      TCB_INIT: snapshot.tcb_root_anchor_hex,
      GENESIS_GRAPH: genesisGraphDigest,
      MINT_SCOPED_CAPABILITIES: mintedDigest,
      SELF_HOST_LOOP_ACTIVE: loopActiveDigest,
    };
  }, [snapshot]);

  const allL0Excluded = useMemo(
    () =>
      snapshot.role_capabilities.length > 0 &&
      snapshot.role_capabilities.every((r) => r.forbidden_l0_excluded),
    [snapshot.role_capabilities],
  );

  const onlineCount = snapshot.subsystems.filter((s) => s.status !== 'FROZEN').length;
  const totalCount = snapshot.subsystems.length;

  const handleVerifyBootEnvelope = async () => {
    setVerifyingEnvelope(true);
    setEnvelopeVerdict(null);
    try {
      const updated = await testEnvelope('valid');
      onSnapshotUpdate?.(updated);
      const result = updated.dual_surface.envelope_last_test;
      if (result) {
        setEnvelopeVerdict({
          ok: result.admitted,
          code: result.error_code,
          message: result.message,
          digestHex: result.envelope_digest_hex,
        });
      }
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) onSnapshotUpdate?.(err.snapshot);
        setEnvelopeVerdict({
          ok: false,
          code: err.code,
          message: err.message,
        });
      } else {
        setEnvelopeVerdict({
          ok: false,
          code: 'E_WORKBENCH_NETWORK',
          message: err instanceof Error ? err.message : 'Envelope verification failed.',
        });
      }
    } finally {
      setVerifyingEnvelope(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ViewHeader
        title="ObjectCore"
        description="One source of truth for human websites, AI agents, and safe autonomous operations."
        right={
          <StatusPill
            status={snapshot.booted ? 'Live · Core Locked' : 'Initializing'}
            tone={snapshot.booted ? 'nominal' : 'caution'}
            dot
            pulse={snapshot.booted}
          />
        }
      />

      {/* 4 Crisp Workflow Doorway Cards */}
      <div className="oc-mission-grid" aria-label="Primary Workflows">
        {WORKFLOW_CARDS.map((card) => {
          const Icon = card.icon;
          return (
            <button
              key={card.view}
              type="button"
              className="oc-mission-card"
              onClick={() => onNavigate?.(card.view)}
            >
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Icon size={15} style={{ color: card.accent, flexShrink: 0 }} />
                  <span
                    className="oc-heading"
                    style={{ fontSize: 14, fontWeight: 600, color: 'var(--text-primary)' }}
                  >
                    {card.title}
                  </span>
                </div>
                <p style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.45, marginTop: 8 }}>
                  {card.desc}
                </p>
              </div>
              <div
                className="oc-mono"
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 5,
                  fontSize: 11,
                  fontWeight: 600,
                  color: '#93c5fd',
                  marginTop: 4,
                }}
              >
                <span>Open</span>
                <ArrowRight size={12} />
              </div>
            </button>
          );
        })}
      </div>

      {/* Calm Single-Row Platform Summary */}
      <div className="oc-stat-strip">
        <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, color: 'var(--text-primary)' }}>
            <span className="oc-live-dot" aria-hidden="true" />
            <strong>
              {onlineCount}/{totalCount}
            </strong>{' '}
            Modules Online
          </span>
          <span style={{ color: 'var(--border-strong)' }}>·</span>
          <span>
            <strong style={{ color: 'var(--text-primary)' }}>4</strong> AI Teams Active
          </span>
          <span style={{ color: 'var(--border-strong)' }}>·</span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5, color: 'var(--status-nominal)' }}>
            <Lock size={12} />
            Core Security Locked
          </span>
        </div>
        <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
          Autonomy {snapshot.autonomy_tier} · Region {snapshot.coord.region}
        </span>
      </div>

      {/* Disclosure 1: Architecture Map */}
      <Disclosure
        label={`Architecture Map (${totalCount} Modules)`}
        summary="Interactive L0–L4 dependency graph & module inspector"
      >
        <TopologySvgMap
          subsystems={snapshot.subsystems}
          selectedSubsystemId={selectedSubsystemId}
          onSelectSubsystem={setSelectedSubsystemId}
        />
      </Disclosure>

      {/* Disclosure 2: Startup Checks & AI Division Keys */}
      <Disclosure
        label="Startup Checks & AI Division Keys"
        summary="4/4 boot checks passed · Core Security blocked for all AI keys"
        badge={
          <StatusPill
            status={allL0Excluded ? '4/4 Passed' : 'Warning'}
            tone={allL0Excluded ? 'nominal' : 'critical'}
            dot
          />
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
            <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              Verify a live signed AI action key or inspect startup stages and team permissions below.
            </span>
            <button
              type="button"
              className="oc-btn oc-btn--sm oc-btn--primary"
              onClick={handleVerifyBootEnvelope}
              disabled={verifyingEnvelope}
            >
              <ShieldCheck size={13} />
              <span>{verifyingEnvelope ? 'Verifying…' : 'Verify Signed Agent Key'}</span>
            </button>
          </div>

          {envelopeVerdict ? (
            <div
              className="oc-mono"
              style={{
                padding: '9px 12px',
                borderRadius: 'var(--radius-xs)',
                border: `1px solid ${
                  envelopeVerdict.ok
                    ? 'var(--status-nominal-border)'
                    : 'var(--status-critical-border)'
                }`,
                backgroundColor: envelopeVerdict.ok
                  ? 'var(--status-nominal-dim)'
                  : 'var(--status-critical-dim)',
                color: envelopeVerdict.ok ? 'var(--status-nominal)' : 'var(--status-critical)',
                fontSize: 11.5,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
                flexWrap: 'wrap',
              }}
            >
              <span>
                <strong>{envelopeVerdict.ok ? 'ADMITTED' : envelopeVerdict.code ?? 'REJECTED'}</strong>
                {' — '}
                {envelopeVerdict.message}
              </span>
              {envelopeVerdict.digestHex ? (
                <DigestBadge label="ENVELOPE" digest={envelopeVerdict.digestHex} head={6} tail={4} />
              ) : null}
            </div>
          ) : null}

          <PanelCard
            title="Day-1 Startup Verification (4 Stages)"
            subtitle={`Boot ID: ${snapshot.genesis_id} · Epoch ${snapshot.frontier_epoch} · TX #${snapshot.tx_counter}`}
          >
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
                gap: 'var(--space-3)',
              }}
            >
              {GENESIS_STAGES.map((stage, idx) => {
                const isComplete = idx < stageIndex || (idx === stageIndex && snapshot.booted);
                const isCurrent = idx === stageIndex;
                const digest = stageDigests[stage.id];

                return (
                  <div
                    key={stage.id}
                    style={{
                      padding: '10px 12px',
                      backgroundColor: isCurrent ? 'rgba(16, 185, 129, 0.06)' : 'var(--bg-inset)',
                      border: `1px solid ${
                        isCurrent
                          ? 'var(--status-nominal-border)'
                          : isComplete
                            ? 'rgba(16, 185, 129, 0.2)'
                            : 'var(--border-hairline)'
                      }`,
                      borderRadius: 'var(--radius-xs)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 6,
                      minWidth: 0,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <span className="oc-mono" style={{ fontSize: 10, fontWeight: 700, color: isComplete ? 'var(--status-nominal)' : 'var(--text-muted)' }}>
                        STAGE {stage.index}
                      </span>
                      <span className="oc-mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 10, color: isComplete ? 'var(--status-nominal)' : 'var(--text-muted)' }}>
                        <CheckCircle2 size={12} />
                        {isCurrent ? 'ACTIVE' : isComplete ? 'VERIFIED' : 'PENDING'}
                      </span>
                    </div>
                    <div className="oc-mono" style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={stage.label}>
                      {stage.label}
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-secondary)', lineHeight: 1.35 }}>
                      {stage.subtitle}
                    </div>
                    <div style={{ marginTop: 'auto', paddingTop: 2 }}>
                      <DigestBadge label="BLAKE3" digest={digest} head={6} tail={4} />
                    </div>
                  </div>
                );
              })}
            </div>
          </PanelCard>

          <PanelCard
            title="AI Division Keys & Core Security Boundary (S22 / S01)"
            subtitle="Each AI team receives a scoped key barred from Core Security modifications"
          >
            <div className="oc-table-wrap">
              <table className="oc-table">
                <thead>
                  <tr>
                    <th style={{ padding: '8px 7px' }}>Company Role</th>
                    <th style={{ padding: '8px 7px' }}>Token &amp; Digest</th>
                    <th style={{ padding: '8px 7px' }}>Minted Scoped Actions</th>
                    <th style={{ padding: '8px 7px' }}>L0 TCB Gate</th>
                    <th style={{ padding: '8px 7px' }}>S07 Session ID</th>
                    <th style={{ padding: '8px 7px' }}>Protocol</th>
                  </tr>
                </thead>
                <tbody>
                  {snapshot.role_capabilities.map((cap) => (
                    <tr key={cap.role}>
                      <td style={{ whiteSpace: 'nowrap', padding: '7px 7px' }}>
                        <div className="oc-mono" style={{ fontWeight: 600, color: 'var(--text-primary)', fontSize: 10.5 }}>
                          {cap.role}
                        </div>
                      </td>
                      <td style={{ padding: '7px 7px' }}>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                          <span className="oc-mono" title={cap.token_id} style={{ fontSize: 10.5, color: 'var(--text-secondary)', maxWidth: 145, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {cap.token_id}
                          </span>
                          <div>
                            <DigestBadge digest={cap.token_digest_hex} head={6} tail={4} />
                          </div>
                        </div>
                      </td>
                      <td style={{ padding: '7px 7px' }}>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 3, maxWidth: 270 }}>
                          {cap.actions.map((act) => (
                            <span
                              key={act}
                              title={act}
                              className="oc-mono"
                              style={{
                                padding: '2px 5px',
                                borderRadius: 2,
                                backgroundColor: 'var(--bg-inset)',
                                border: '1px solid var(--border-hairline)',
                                fontSize: 9.5,
                                color: 'var(--text-secondary)',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {act.replace(/^OC-CAP-/, '')}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td style={{ padding: '7px 8px', whiteSpace: 'nowrap' }}>
                        <StatusPill
                          status={cap.forbidden_l0_excluded ? 'L0 EXCLUDED' : 'FORBIDDEN CAP PRESENT'}
                          tone={cap.forbidden_l0_excluded ? 'nominal' : 'critical'}
                          dot
                        />
                      </td>
                      <td style={{ whiteSpace: 'nowrap', padding: '7px 8px' }}>
                        <div className="oc-mono" title={cap.session_id || '—'} style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 11, color: 'var(--text-primary)' }}>
                          <Terminal size={11} style={{ color: 'var(--status-info)', flexShrink: 0 }} />
                          <span>
                            {cap.session_id && cap.session_id.length > 16
                              ? `${cap.session_id.slice(0, 8)}…${cap.session_id.slice(-4)}`
                              : cap.session_id || '—'}
                          </span>
                        </div>
                      </td>
                      <td style={{ whiteSpace: 'nowrap', padding: '7px 8px' }}>
                        <StatusPill status={cap.protocol_family} tone="info" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </PanelCard>
        </div>
      </Disclosure>
    </div>
  );
}

export default CommandOverviewView;
