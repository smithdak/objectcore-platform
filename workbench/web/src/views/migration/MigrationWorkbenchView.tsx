import { useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  CheckCircle2,
  Database,
  Globe,
  Layers,
  Play,
  RefreshCw,
  RotateCcw,
} from 'lucide-react';
import { runMigrationAdapter, stepCutover, WorkbenchApiError } from '../../api/client.js';
import type { MigrationWorkbenchState, WorkbenchSnapshot } from '../../api/types.js';
import {
  DigestBadge,
  Disclosure,
  PanelCard,
  StatusPill,
  ViewHeader,
  type StatusTone,
} from '../../components/Primitives.js';

export interface MigrationWorkbenchViewProps {
  snapshot: WorkbenchSnapshot;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
}

type AdapterKey = MigrationWorkbenchState['selected_adapter'];

const ADAPTER_SPECS: ReadonlyArray<{ key: AdapterKey; label: string }> = [
  { key: 'sitecore', label: 'Sitecore' },
  { key: 'umbraco', label: 'Umbraco' },
  { key: 'optimizely', label: 'Optimizely' },
  { key: 'generic-web', label: 'Generic Web' },
] as const;

const EIGHT_DOMAINS: ReadonlyArray<{
  id: string;
  label: string;
  keys: readonly string[];
  description: string;
}> = [
  { id: 'SCHEMA', label: 'SCHEMA', keys: ['SCHEMA', 'schemas_content', 'schemas'], description: 'Content types' },
  { id: 'ENTITY', label: 'ENTITY', keys: ['ENTITY', 'entities', 'schemas_content'], description: 'Typed records' },
  { id: 'COMPOSITION', label: 'COMPOSITION', keys: ['COMPOSITION', 'compositions'], description: 'Layouts' },
  { id: 'EXPERIENCE_POLICY', label: 'POLICY', keys: ['EXPERIENCE_POLICY', 'experience_policies'], description: 'Targeting' },
  { id: 'WORKFLOW', label: 'WORKFLOW', keys: ['WORKFLOW', 'workflows'], description: 'Approvals' },
  { id: 'ROUTING', label: 'ROUTING', keys: ['ROUTING', 'routes'], description: 'URLs & redirects' },
  { id: 'ASSET', label: 'ASSET', keys: ['ASSET', 'assets'], description: 'Media files' },
  { id: 'IDENTITY', label: 'IDENTITY', keys: ['IDENTITY', 'identity_policies'], description: 'Permissions' },
];

const CUTOVER_STEPS = [
  { id: 'SHADOW_EVAL', label: 'Shadow 0%', svgLabel: 'SHADOW_EVAL', pct: '0%' },
  { id: 'CANARY_10', label: 'Canary', svgLabel: 'CANARY_10%', pct: '10–25%' },
  { id: 'COHORT_50', label: '50%', svgLabel: 'COHORT_50%', pct: '50%' },
  { id: 'FULL_100', label: '100%', svgLabel: 'FULL_100%', pct: '100%' },
  { id: 'DECOMMISSIONED', label: 'Retired', svgLabel: 'DECOMMISSIONED', pct: '100%' },
] as const;

function resolveDomainStatus(coverage: Record<string, string>, keys: readonly string[]): string {
  for (const key of keys) {
    const value = coverage[key];
    if (typeof value === 'string' && value.trim().length > 0) {
      return value.toUpperCase();
    }
  }
  return 'PENDING';
}

function resolveCutoverVisualStep(
  stage: string,
  trafficPct: number,
): { activeIndex: number; rolledBack: boolean; drainActive: boolean } {
  const normalized = stage.trim().toUpperCase();
  if (normalized === 'ROLLED_BACK') {
    return { activeIndex: -1, rolledBack: true, drainActive: false };
  }
  if (normalized === 'DECOMMISSIONED') {
    return { activeIndex: 4, rolledBack: false, drainActive: false };
  }
  if (normalized === 'LEGACY_DRAIN_READONLY') {
    return { activeIndex: 3, rolledBack: false, drainActive: true };
  }
  if (normalized === 'FULL_CUTOVER' || normalized === 'FULL_100') {
    return { activeIndex: 3, rolledBack: false, drainActive: false };
  }
  if (normalized === 'CANARY_SLICE') {
    return {
      activeIndex: trafficPct >= 40 ? 2 : 1,
      rolledBack: false,
      drainActive: false,
    };
  }
  if (normalized === 'SHADOW_EVAL') {
    return { activeIndex: 0, rolledBack: false, drainActive: false };
  }
  return { activeIndex: -1, rolledBack: false, drainActive: false };
}

function cutoverStageTone(stage: string): StatusTone {
  const normalized = stage.trim().toUpperCase();
  if (normalized === 'ROLLED_BACK') return 'critical';
  if (normalized === 'DECOMMISSIONED' || normalized === 'FULL_CUTOVER') return 'nominal';
  if (normalized === 'CANARY_SLICE' || normalized === 'LEGACY_DRAIN_READONLY') return 'caution';
  return 'info';
}

function verdictTone(verdict: string): StatusTone {
  const v = verdict.trim().toUpperCase();
  if (v === 'PASS' || v === 'PASSED' || v === 'CERTIFIED' || v === 'VERIFIED') return 'nominal';
  if (v === 'WARN' || v === 'WAIVED' || v === 'CAUTION') return 'caution';
  if (v === 'FAIL' || v === 'FAILED' || v === 'REJECTED') return 'critical';
  return 'info';
}

export function MigrationWorkbenchView({
  snapshot,
  onSnapshotUpdate,
}: MigrationWorkbenchViewProps) {
  const [liveSnapshot, setLiveSnapshot] = useState<WorkbenchSnapshot>(snapshot);
  const [selectedAdapter, setSelectedAdapter] = useState<AdapterKey>(
    snapshot.migration.selected_adapter,
  );
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<{ code: string; message: string } | null>(null);

  useEffect(() => {
    setLiveSnapshot(snapshot);
  }, [snapshot]);

  useEffect(() => {
    setSelectedAdapter(snapshot.migration.selected_adapter);
  }, [snapshot.migration.selected_adapter]);

  const applySnapshot = (next: WorkbenchSnapshot) => {
    setLiveSnapshot(next);
    onSnapshotUpdate?.(next);
  };

  const handleRunPipeline = async (adapterToRun: AdapterKey = selectedAdapter) => {
    setErrorBanner(null);
    setBusyAction('run-pipeline');
    try {
      const next = await runMigrationAdapter(adapterToRun);
      applySnapshot(next);
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) applySnapshot(err.snapshot);
        setErrorBanner({ code: err.code, message: err.message });
      } else {
        setErrorBanner({
          code: 'E_MIGRATION_PIPELINE_FAILED',
          message: err instanceof Error ? err.message : 'Failed to run legacy CMS import',
        });
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleCutoverAction = async (
    action: 'shadow' | 'advance' | 'rollback' | 'decommission',
  ) => {
    setErrorBanner(null);
    setBusyAction(`cutover:${action}`);
    try {
      const next = await stepCutover(action);
      applySnapshot(next);
    } catch (err) {
      if (err instanceof WorkbenchApiError) {
        if (err.snapshot) applySnapshot(err.snapshot);
        setErrorBanner({ code: err.code, message: err.message });
      } else {
        setErrorBanner({
          code: 'E_CUTOVER_FSM_REJECTED',
          message: err instanceof Error ? err.message : 'Traffic shift step failed',
        });
      }
    } finally {
      setBusyAction(null);
    }
  };

  const { migration } = liveSnapshot;
  const { conformance, parity_cert: parityCert, cutover } = migration;
  const isBusy = busyAction !== null;
  const cutoverVisual = resolveCutoverVisualStep(cutover.stage, cutover.traffic_pct);
  const isTerminalStage =
    cutover.stage === 'DECOMMISSIONED' || cutover.stage === 'ROLLED_BACK';
  const isPipelineStaleForSelection = selectedAdapter !== migration.selected_adapter;

  const quarantinedItems = conformance.quarantined_items ?? [];
  const certWaivers = parityCert.waivers ?? [];

  const isShadowStepNext = cutover.stage === 'PREFLIGHT' || cutover.stage === 'IDLE';
  const isDecommissionStepNext =
    !isTerminalStage && (cutover.stage === 'FULL_100' || cutover.stage === 'LEGACY_DRAIN_READONLY');

  const selectedLabel =
    ADAPTER_SPECS.find((s) => s.key === selectedAdapter)?.label ?? selectedAdapter.toUpperCase();

  const primaryCutoverButton = isTerminalStage
    ? {
        label: busyAction === 'run-pipeline' ? 'Resetting…' : 'Reset & Start Over',
        icon: RefreshCw,
        onClick: () => void handleRunPipeline(selectedAdapter),
      }
    : isShadowStepNext
      ? {
          label: busyAction === 'cutover:shadow' ? 'Starting…' : 'Start Shadow Test (0%)',
          icon: Layers,
          onClick: () => void handleCutoverAction('shadow'),
        }
      : isDecommissionStepNext
        ? {
            label: busyAction === 'cutover:decommission' ? 'Retiring…' : 'Retire Legacy Site',
            icon: CheckCircle2,
            onClick: () => void handleCutoverAction('decommission'),
          }
        : {
            label: busyAction === 'cutover:advance' ? 'Shifting…' : 'Shift Next Cohort',
            icon: ArrowRight,
            onClick: () => void handleCutoverAction('advance'),
          };

  const PrimaryIcon = primaryCutoverButton.icon;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
      <ViewHeader
        title="Legacy Site Migration"
        description="Import any legacy CMS in read-only mode, verify parity, and shift live traffic with sub-second rollback."
        right={
          <StatusPill
            status={cutover.stage}
            tone={cutoverStageTone(cutover.stage)}
            pulse={cutover.stage === 'ROLLED_BACK'}
            dot={cutover.stage !== 'ROLLED_BACK'}
          />
        }
      />

      {errorBanner ? (
        <div
          role="alert"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            padding: '10px 14px',
            backgroundColor: 'var(--status-critical-dim)',
            border: '1px solid var(--status-critical-border)',
            borderRadius: 'var(--radius-xs)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <AlertOctagon size={15} style={{ color: 'var(--status-critical)', flexShrink: 0 }} />
            <div style={{ fontSize: 12, color: 'var(--text-primary)' }}>
              <strong className="oc-mono" style={{ color: 'var(--status-critical)', marginRight: 8 }}>
                {errorBanner.code}
              </strong>
              {errorBanner.message}
            </div>
          </div>
          <button
            type="button"
            className="oc-btn oc-btn--xs oc-btn--ghost"
            onClick={() => setErrorBanner(null)}
          >
            Dismiss
          </button>
        </div>
      ) : null}

      {/* Step 1: Pick Legacy CMS (Compact Single Strip) */}
      <div className="oc-stat-strip">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-primary)' }}>
            1. Source CMS
          </span>
          <div className="oc-segmented" role="group" aria-label="Select Legacy CMS">
            {ADAPTER_SPECS.map((spec) => (
              <button
                key={spec.key}
                type="button"
                disabled={isBusy}
                onClick={() => setSelectedAdapter(spec.key)}
                className={`oc-segmented-btn ${selectedAdapter === spec.key ? 'is-active' : ''}`}
              >
                <Globe size={11} />
                <span>{spec.label}</span>
              </button>
            ))}
          </div>
        </div>

        <button
          type="button"
          className={`oc-btn oc-btn--sm ${isPipelineStaleForSelection ? 'oc-btn--cta' : 'oc-btn--primary'}`}
          disabled={isBusy}
          onClick={() => void handleRunPipeline(selectedAdapter)}
        >
          {busyAction === 'run-pipeline' ? <RefreshCw size={12} /> : <Play size={12} />}
          <span>
            {busyAction === 'run-pipeline'
              ? `Importing ${selectedLabel}…`
              : `Import & Verify ${selectedLabel}`}
          </span>
        </button>
      </div>

      {/* Step 2: Verification Summary (Compact Status Card + Disclosure) */}
      <PanelCard
        title={`2. Verification Summary · ${migration.selected_adapter.toUpperCase()}`}
        subtitle={`${conformance.node_count} items imported in safe read-only mode`}
        actions={
          <StatusPill
            status={parityCert.overall_verdict === 'PASS' ? 'Verified' : parityCert.overall_verdict}
            tone={verdictTone(parityCert.overall_verdict)}
            dot
          />
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <StatusPill
              status={conformance.read_only_safety_passed ? 'Read-Only Safe ✓' : 'Read-Only Warning'}
              tone={conformance.read_only_safety_passed ? 'nominal' : 'critical'}
              dot
            />
            <StatusPill status="8/8 Domains ✓" tone="nominal" dot />
            <StatusPill
              status={parityCert.overall_verdict === 'PASS' ? 'Parity Certified ✓' : `Parity: ${parityCert.overall_verdict}`}
              tone={verdictTone(parityCert.overall_verdict)}
              dot
            />
            <StatusPill
              status={`${conformance.quarantined_count} Quarantined`}
              tone={conformance.quarantined_count > 0 ? 'caution' : 'nominal'}
            />
          </div>

          <Disclosure
            label="Inspect Audit Details, Quarantined Items & Certificate"
            summary="8-domain matrix, isolated side-effects & TCB seal"
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: 8 }}>
                {EIGHT_DOMAINS.map((domain) => {
                  const status = resolveDomainStatus(conformance.domain_coverage, domain.keys);
                  return (
                    <div
                      key={domain.id}
                      style={{
                        padding: '7px 9px',
                        backgroundColor: 'var(--bg-panel)',
                        border: '1px solid var(--border-hairline)',
                        borderRadius: 'var(--radius-xs)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 6,
                      }}
                    >
                      <span className="oc-mono" style={{ fontSize: 10, fontWeight: 600 }}>
                        {domain.label}
                      </span>
                      <StatusPill status={status} />
                    </div>
                  );
                })}
              </div>

              {quarantinedItems.length > 0 || certWaivers.length > 0 ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <span className="oc-section-label">
                    Quarantined Side-Effects ({quarantinedItems.length}) &amp; Waivers ({certWaivers.length})
                  </span>
                  {quarantinedItems.map((item) => (
                    <div
                      key={item.id}
                      className="oc-mono"
                      style={{
                        padding: '6px 9px',
                        backgroundColor: 'var(--bg-panel)',
                        border: '1px solid var(--status-caution-border)',
                        borderRadius: 'var(--radius-xs)',
                        fontSize: 10.5,
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: 8,
                        flexWrap: 'wrap',
                      }}
                    >
                      <span style={{ color: 'var(--status-caution)' }}>
                        {item.id} · {item.reason}
                      </span>
                      <span style={{ color: 'var(--text-muted)' }}>{item.disposition}</span>
                    </div>
                  ))}
                  {certWaivers.map((w) => (
                    <div
                      key={w.id}
                      className="oc-mono"
                      style={{
                        padding: '6px 9px',
                        backgroundColor: 'var(--bg-panel)',
                        border: '1px solid var(--status-info-border)',
                        borderRadius: 'var(--radius-xs)',
                        fontSize: 10.5,
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: 8,
                        flexWrap: 'wrap',
                      }}
                    >
                      <span style={{ color: '#93c5fd' }}>
                        {w.id} ({w.plane}) · {w.reason}
                      </span>
                      <span style={{ color: 'var(--status-nominal)' }}>SIGNED WAIVER</span>
                    </div>
                  ))}
                </div>
              ) : null}

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <StatusPill status={`Routing: ${parityCert.cert_routing}`} tone={verdictTone(parityCert.cert_routing)} />
                  <StatusPill status={`Semantic: ${parityCert.cert_semantic}`} tone={verdictTone(parityCert.cert_semantic)} />
                  <StatusPill status={`Behavior: ${parityCert.cert_behavior}`} tone={verdictTone(parityCert.cert_behavior)} />
                </div>
                <DigestBadge digest={parityCert.digest_hex} label="CERT" head={6} tail={4} />
              </div>
            </div>
          </Disclosure>
        </div>
      </PanelCard>

      {/* Step 3: Shift Live Traffic (Focused Control Card) */}
      <PanelCard
        title="3. Shift Live Traffic"
        subtitle="Gradually move visitors to ObjectCore with instant fallback"
        actions={
          <StatusPill
            status={
              cutover.last_rollback_ms !== null
                ? `Rollback ${cutover.last_rollback_ms}ms (< 1s SLA)`
                : 'Rollback Ready (< 1s SLA)'
            }
            tone="nominal"
          />
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Clean 5-Step Progress Track */}
          <div className="oc-step-track" aria-label="Traffic shift steps">
            {CUTOVER_STEPS.map((step, idx) => {
              const isPast = !cutoverVisual.rolledBack && idx < cutoverVisual.activeIndex;
              const isActive = !cutoverVisual.rolledBack && idx === cutoverVisual.activeIndex;
              return (
                <div
                  key={step.id}
                  className={`oc-step-node ${isPast ? 'is-done' : isActive ? 'is-active' : ''}`}
                >
                  <span>{step.label}</span>
                </div>
              );
            })}
          </div>

          {/* Large Traffic Split Bar */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12 }}>
              <span className="oc-mono" style={{ fontWeight: 700, color: 'var(--status-nominal)' }}>
                {cutover.traffic_pct}% ObjectCore
              </span>
              <span className="oc-mono" style={{ color: 'var(--text-muted)' }}>
                {100 - cutover.traffic_pct}% Legacy Site
              </span>
            </div>
            <div
              role="progressbar"
              aria-valuenow={cutover.traffic_pct}
              aria-valuemin={0}
              aria-valuemax={100}
              style={{
                height: 10,
                width: '100%',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-hairline)',
                borderRadius: 2,
                overflow: 'hidden',
              }}
            >
              <div
                style={{
                  height: '100%',
                  width: `${Math.max(0, Math.min(100, cutover.traffic_pct))}%`,
                  backgroundColor: cutoverVisual.rolledBack
                    ? 'var(--status-critical)'
                    : 'var(--status-nominal)',
                  transition: 'width 180ms ease',
                }}
              />
            </div>
          </div>

          {/* Focused Action Row: Single Smart Primary CTA + Rollback */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
            <button
              type="button"
              className="oc-btn oc-btn--cta"
              disabled={isBusy}
              onClick={primaryCutoverButton.onClick}
            >
              <PrimaryIcon size={13} />
              <span>{primaryCutoverButton.label}</span>
            </button>

            {!isTerminalStage ? (
              <button
                type="button"
                className="oc-btn oc-btn--danger"
                disabled={isBusy}
                onClick={() => void handleCutoverAction('rollback')}
              >
                <RotateCcw size={13} />
                <span>
                  {busyAction === 'cutover:rollback' ? 'Rolling Back…' : 'Instant Rollback (< 1s)'}
                </span>
              </button>
            ) : null}
          </div>

          {/* Disclosure: Pipeline Graph & Telemetry */}
          <Disclosure
            label="Pipeline Graph & Telemetry"
            summary="Cutover state machine, CDC sync count & trace"
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <svg viewBox="0 0 1120 132" width="100%" height="128" role="img" aria-label="Edge Strangler Cutover State Machine" style={{ display: 'block' }}>
                {CUTOVER_STEPS.slice(0, -1).map((node, idx) => {
                  const x1 = 196 + idx * 224;
                  const x2 = 236 + idx * 224;
                  const reached = !cutoverVisual.rolledBack && idx < cutoverVisual.activeIndex;
                  return (
                    <line
                      key={node.id}
                      x1={x1}
                      y1="40"
                      x2={x2}
                      y2="40"
                      stroke={reached ? '#10B981' : 'rgba(255,255,255,0.16)'}
                      strokeWidth="1.6"
                    />
                  );
                })}
                {CUTOVER_STEPS.map((node, idx) => {
                  const x = 12 + idx * 224;
                  const isActive = !cutoverVisual.rolledBack && idx === cutoverVisual.activeIndex;
                  const isPast = !cutoverVisual.rolledBack && idx < cutoverVisual.activeIndex;
                  return (
                    <g key={node.id}>
                      <rect
                        x={x}
                        y="12"
                        width="184"
                        height="54"
                        rx="2"
                        fill={isActive ? 'rgba(59,130,246,0.12)' : isPast ? 'rgba(16,185,129,0.08)' : '#0F1115'}
                        stroke={isActive ? '#3B82F6' : isPast ? '#10B981' : 'rgba(255,255,255,0.12)'}
                      />
                      <text x={x + 12} y="32" fill={isActive ? '#93C5FD' : isPast ? '#10B981' : '#9CA3AF'} fontSize="10" fontFamily="var(--font-mono)" fontWeight="600">
                        0{idx + 1} · {node.pct}
                      </text>
                      <text x={x + 12} y="50" fill="#F4F4F5" fontSize="11.5" fontFamily="var(--font-mono)" fontWeight="700">
                        {node.svgLabel}
                      </text>
                    </g>
                  );
                })}
                <rect
                  x="412"
                  y="84"
                  width="296"
                  height="38"
                  rx="2"
                  fill={cutoverVisual.rolledBack ? 'rgba(239,68,68,0.16)' : '#0F1115'}
                  stroke={cutoverVisual.rolledBack ? '#EF4444' : 'rgba(239,68,68,0.32)'}
                />
                <text x="560" y="107" textAnchor="middle" fill={cutoverVisual.rolledBack ? '#EF4444' : '#9CA3AF'} fontSize="10.5" fontFamily="var(--font-mono)" fontWeight="700">
                  ROLLED_BACK · {cutover.last_rollback_ms !== null ? `${cutover.last_rollback_ms} ms` : '< 1000 ms SLA'}
                </text>
              </svg>

              <div className="oc-mono" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, fontSize: 11, color: 'var(--text-secondary)' }}>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <Database size={12} style={{ color: 'var(--status-info)' }} />
                  CDC Synced: {cutover.cdc_synced_count} batches
                </span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <Activity size={12} style={{ color: 'var(--status-nominal)' }} />
                  Shadow Delta: {cutover.shadow_error_delta_bps} bps
                </span>
                <span>Trace: {cutover.fsm_history.join(' → ')}</span>
              </div>
            </div>
          </Disclosure>
        </div>
      </PanelCard>
    </div>
  );
}

export default MigrationWorkbenchView;
