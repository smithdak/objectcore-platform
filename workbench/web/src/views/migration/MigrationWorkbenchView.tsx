import { useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Database,
  FileCheck2,
  Globe,
  Layers,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { runMigrationAdapter, stepCutover, WorkbenchApiError } from '../../api/client.js';
import type { MigrationWorkbenchState, WorkbenchSnapshot } from '../../api/types.js';
import {
  DigestBadge,
  GuideBanner,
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

interface AdapterSpec {
  key: AdapterKey;
  label: string;
  subsystem: string;
  protocol: string;
  scopeNote: string;
}

const ADAPTER_SPECS: readonly AdapterSpec[] = [
  {
    key: 'sitecore',
    label: 'Sitecore',
    subsystem: 'S15',
    protocol: 'Read-Only GraphQL + Item SPI',
    scopeNote: 'Templates, Layouts, Personalization, Workflows',
  },
  {
    key: 'umbraco',
    label: 'Umbraco',
    subsystem: 'S16',
    protocol: 'Read-Only Delivery & Management SPI',
    scopeNote: 'DocTypes, Block Grid, Media, Cultures',
  },
  {
    key: 'optimizely',
    label: 'Optimizely',
    subsystem: 'S17',
    protocol: 'Read-Only Content Graph & CMS SPI',
    scopeNote: 'PageTypes, Experience Blocks, Visitor Groups',
  },
  {
    key: 'generic-web',
    label: 'Generic Web',
    subsystem: 'S18',
    protocol: 'Deterministic DOM + Sitemap Crawler SPI',
    scopeNote: 'HTML AST, Routes, Media Assets, Side-Effects',
  },
] as const;

interface DomainSpec {
  id: string;
  label: string;
  keys: readonly string[];
  description: string;
}

const EIGHT_DOMAINS: readonly DomainSpec[] = [
  {
    id: 'SCHEMA',
    label: 'SCHEMA',
    keys: ['SCHEMA', 'schemas_content', 'schemas'],
    description: 'Content types & constraints',
  },
  {
    id: 'ENTITY',
    label: 'ENTITY',
    keys: ['ENTITY', 'entities', 'schemas_content'],
    description: 'Typed records & fields',
  },
  {
    id: 'COMPOSITION',
    label: 'COMPOSITION',
    keys: ['COMPOSITION', 'compositions'],
    description: 'Layout slots & trees',
  },
  {
    id: 'EXPERIENCE_POLICY',
    label: 'EXPERIENCE_POLICY',
    keys: ['EXPERIENCE_POLICY', 'experience_policies'],
    description: 'BRLC targeting rules',
  },
  {
    id: 'WORKFLOW',
    label: 'WORKFLOW',
    keys: ['WORKFLOW', 'workflows'],
    description: 'Editorial state transitions',
  },
  {
    id: 'ROUTING',
    label: 'ROUTING',
    keys: ['ROUTING', 'routes'],
    description: 'Canonical URL & redirects',
  },
  {
    id: 'ASSET',
    label: 'ASSET',
    keys: ['ASSET', 'assets'],
    description: 'Binary media & digests',
  },
  {
    id: 'IDENTITY',
    label: 'IDENTITY',
    keys: ['IDENTITY', 'identity_policies'],
    description: 'RBAC & policy scopes',
  },
] as const;

type CutoverVisualNodeId =
  | 'SHADOW_EVAL'
  | 'CANARY_10'
  | 'COHORT_50'
  | 'FULL_100'
  | 'DECOMMISSIONED';

const CUTOVER_NODES: ReadonlyArray<{
  id: CutoverVisualNodeId;
  label: string;
  sublabel: string;
  pct: string;
}> = [
  { id: 'SHADOW_EVAL', label: 'SHADOW_EVAL', sublabel: 'Dual-Origin Mirror', pct: '0%' },
  { id: 'CANARY_10', label: 'CANARY_10%', sublabel: 'Cohort 0 Strangler', pct: '10–25%' },
  { id: 'COHORT_50', label: 'COHORT_50%', sublabel: 'Cohort 1 Precedence', pct: '50%' },
  { id: 'FULL_100', label: 'FULL_100%', sublabel: 'Full Cutover + Drain', pct: '100%' },
  { id: 'DECOMMISSIONED', label: 'DECOMMISSIONED', sublabel: 'Legacy Retired · S08', pct: '100%' },
];

function resolveDomainStatus(
  coverage: Record<string, string>,
  keys: readonly string[],
): string {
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
  if (normalized === 'FULL_CUTOVER') {
    return { activeIndex: 3, rolledBack: false, drainActive: false };
  }
  if (normalized === 'CANARY_SLICE') {
    return {
      activeIndex: trafficPct >= 40 ? 2 : 1,
      rolledBack: false,
      drainActive: false,
    };
  }
  return { activeIndex: 0, rolledBack: false, drainActive: false };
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
  const [hoveredCutoverNode, setHoveredCutoverNode] = useState<string | null>(null);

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
          message: err instanceof Error ? err.message : 'Failed to run SPI conformance & lift pipeline',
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
          message: err instanceof Error ? err.message : 'CutoverFSM transition failed',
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

  const sideEffectsStatus = conformance.domain_coverage['side_effects'];
  const [showQuarantineDetails, setShowQuarantineDetails] = useState(false);

  const quarantinedItems = conformance.quarantined_items ?? [];
  const certWaivers = parityCert.waivers ?? [];

  const isShadowStepNext = cutover.stage === 'PREFLIGHT' || cutover.stage === 'IDLE';
  const isAdvanceStepNext =
    !isTerminalStage &&
    cutover.stage !== 'LEGACY_DRAIN_READONLY' &&
    !isShadowStepNext &&
    cutover.stage !== 'FULL_100';
  const isDecommissionStepNext =
    !isTerminalStage && (cutover.stage === 'FULL_100' || cutover.stage === 'LEGACY_DRAIN_READONLY');

  const migrationGuide = isPipelineStaleForSelection
    ? {
        step: 'STEP 1 · READY TO SCAN',
        tone: 'caution' as const,
        message: `You selected ${selectedAdapter.toUpperCase()}. Click "Import & Verify ${selectedAdapter.toUpperCase()}" below to inspect this legacy CMS in safe read-only mode.`,
      }
    : cutover.stage === 'ROLLED_BACK'
      ? {
          step: 'ROLLED BACK SAFELY',
          tone: 'nominal' as const,
          message: `Traffic restored to legacy origin in ${cutover.last_rollback_ms ?? '< 5'} ms (< 1000ms SLA). Click "Reset Fresh Cutover Session" or pick another CMS to test again.`,
        }
      : cutover.stage === 'DECOMMISSIONED'
        ? {
            step: 'MIGRATION COMPLETE',
            tone: 'nominal' as const,
            message: `100% of live traffic is served by ObjectCore and the legacy CMS is safely retired. Pick another CMS card anytime to start a new migration.`,
          }
        : isShadowStepNext
          ? {
              step: 'STEP 2/3 · VERIFIED',
              tone: 'neutral' as const,
              message: `${migration.selected_adapter.toUpperCase()} passed compatibility checks (${conformance.node_count} items lifted). Scroll to Step 3 below and click "1. Start Shadow Test" to mirror traffic with zero impact.`,
            }
          : {
              step: 'STEP 3 · SHIFT TRAFFIC',
              tone: 'nominal' as const,
              message: `Currently serving ${cutover.traffic_pct}% on ObjectCore. Advance to the next cohort or click "Instant Rollback (< 1s)" anytime.`,
            };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)', minWidth: 0 }}>
      <ViewHeader
        index="04"
        category="LEGACY SITE MIGRATION"
        title="Legacy Site Migration"
        description="Import any legacy CMS (Sitecore, Umbraco, Optimizely, or any website) in read-only mode, verify content & URL parity, and shift live traffic gradually with sub-second rollback."
        right={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <StatusPill
              status={conformance.passed ? 'READ-ONLY SAFE' : 'CHECK FAILED'}
              tone={conformance.passed ? 'nominal' : 'critical'}
              dot
            />
            <StatusPill status={migration.selected_adapter.toUpperCase()} tone="info" />
            <DigestBadge digest={parityCert.digest_hex} label="CERT" head={5} tail={5} />
          </div>
        }
      />

      <GuideBanner
        step={migrationGuide.step}
        tone={migrationGuide.tone}
        message={migrationGuide.message}
      />

      {/* Inline Error / Rejection Banner */}
      {errorBanner ? (
        <div
          role="alert"
          style={{
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: 12,
            padding: '10px 14px',
            backgroundColor: 'var(--status-critical-dim)',
            border: '1px solid var(--status-critical-border)',
            borderRadius: 'var(--radius-xs)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
            <AlertOctagon
              size={16}
              style={{ color: 'var(--status-critical)', flexShrink: 0, marginTop: 1 }}
            />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              <div
                className="oc-mono"
                style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--status-critical)' }}
              >
                {errorBanner.code}
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-primary)' }}>
                {errorBanner.message}
              </div>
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

      {/* Top Selector Bar: Step 1 Choose a Legacy CMS */}
      <PanelCard
        title="Step 1 · Choose a Legacy CMS to Import"
        subtitle="Zero-privilege read-only scan — never writes back to your legacy server"
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {isPipelineStaleForSelection ? (
              <span
                className="oc-mono"
                style={{ fontSize: 10.5, color: 'var(--status-caution)' }}
              >
                READY: {selectedAdapter.toUpperCase()}
              </span>
            ) : null}
            <button
              type="button"
              className={`oc-btn ${isPipelineStaleForSelection ? 'oc-btn--cta' : 'oc-btn--primary'}`}
              disabled={isBusy}
              onClick={() => void handleRunPipeline(selectedAdapter)}
            >
              {busyAction === 'run-pipeline' ? (
                <RefreshCw size={13} />
              ) : (
                <Play size={13} />
              )}
              <span>
                {busyAction === 'run-pipeline'
                  ? `Importing ${selectedAdapter.toUpperCase()}…`
                  : `Import & Verify ${selectedAdapter.toUpperCase()}`}
              </span>
            </button>
          </div>
        }
      >
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
            gap: 'var(--space-3)',
          }}
        >
          {ADAPTER_SPECS.map((spec) => {
            const isSelected = selectedAdapter === spec.key;
            const isMaterialized = migration.selected_adapter === spec.key;
            return (
              <button
                key={spec.key}
                type="button"
                disabled={isBusy}
                onClick={() => setSelectedAdapter(spec.key)}
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'stretch',
                  gap: 8,
                  padding: '11px 12px',
                  textAlign: 'left',
                  backgroundColor: isSelected ? 'var(--bg-surface)' : 'var(--bg-inset)',
                  border: isSelected
                    ? '1px solid var(--status-info-border)'
                    : '1px solid var(--border-hairline)',
                  boxShadow: isSelected ? 'inset 2px 0 0 var(--status-info)' : 'none',
                  borderRadius: 'var(--radius-xs)',
                  transition:
                    'background-color var(--transition-fast), border-color var(--transition-fast)',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 6,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0 }}>
                    <Globe
                      size={14}
                      style={{
                        color: isSelected ? 'var(--status-info)' : 'var(--text-muted)',
                        flexShrink: 0,
                      }}
                    />
                    <span
                      className="oc-heading"
                      style={{
                        fontSize: 13.5,
                        color: 'var(--text-primary)',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {spec.label}
                    </span>
                  </div>
                  <span className="oc-kbd">{spec.subsystem}</span>
                </div>

                <div
                  className="oc-mono"
                  style={{
                    fontSize: 10.5,
                    color: isSelected ? '#93c5fd' : 'var(--text-secondary)',
                    lineHeight: 1.35,
                  }}
                >
                  {spec.protocol}
                </div>

                <div
                  style={{
                    fontSize: 11,
                    color: 'var(--text-muted)',
                    lineHeight: 1.35,
                  }}
                >
                  {spec.scopeNote}
                </div>

                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    paddingTop: 6,
                    borderTop: '1px solid var(--border-subtle)',
                  }}
                >
                  <span className="oc-mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                    EQUAL-CLASS SPI
                  </span>
                  {isMaterialized ? (
                    <StatusPill status="ACTIVE" tone="nominal" dot />
                  ) : isSelected ? (
                    <StatusPill status="SELECTED" tone="info" />
                  ) : (
                    <StatusPill status="STANDBY" tone="neutral" />
                  )}
                </div>
              </button>
            );
          })}
        </div>
      </PanelCard>

      {/* Middle Split: Left = S11/S10 Conformance & 8-Domain Grid | Right = S13 MigrationParityCertificate */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(0, 1.35fr) minmax(0, 1fr)',
          gap: 'var(--space-4)',
          alignItems: 'stretch',
        }}
      >
        {/* Middle Left — S11 Zero-Privilege SPI Conformance & S10 8-Domain Coverage */}
        <PanelCard
          title="S11 Zero-Privilege SPI Conformance & S10 8-Domain Coverage"
          subtitle={`Adapter: ${conformance.adapter_id}`}
          actions={
            <StatusPill
              status={conformance.passed ? 'CONFORMANT' : 'NON-CONFORMANT'}
              tone={conformance.passed ? 'nominal' : 'critical'}
              dot
            />
          }
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {/* 8-Domain Status Grid */}
            <div>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: 8,
                }}
              >
                <span className="oc-section-label">S10 IR 8-DOMAIN COVERAGE MATRIX</span>
                {sideEffectsStatus ? (
                  <span className="oc-mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                    SIDE_EFFECTS AUDIT: <strong style={{ color: 'var(--status-nominal)' }}>{sideEffectsStatus}</strong>
                  </span>
                ) : null}
              </div>

              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
                  gap: 8,
                }}
              >
                {EIGHT_DOMAINS.map((domain) => {
                  const status = resolveDomainStatus(conformance.domain_coverage, domain.keys);
                  return (
                    <div
                      key={domain.id}
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        justifyContent: 'space-between',
                        gap: 6,
                        padding: '8px 8px',
                        backgroundColor: 'var(--bg-inset)',
                        border: '1px solid var(--border-hairline)',
                        borderRadius: 'var(--radius-xs)',
                        minWidth: 0,
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          flexWrap: 'wrap',
                          gap: 4,
                          minWidth: 0,
                        }}
                      >
                        <span
                          className="oc-mono"
                          style={{
                            fontSize: 9.5,
                            fontWeight: 600,
                            color: 'var(--text-primary)',
                            letterSpacing: '0.01em',
                          }}
                          title={domain.label}
                        >
                          {domain.label}
                        </span>
                        <StatusPill status={status} />
                      </div>
                      <div
                        style={{
                          fontSize: 10.5,
                          color: 'var(--text-muted)',
                          lineHeight: 1.35,
                        }}
                        title={domain.description}
                      >
                        {domain.description}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Invariant & Telemetry Readouts */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(5, minmax(0, 1fr))',
                gap: 8,
                paddingTop: 10,
                borderTop: '1px solid var(--border-hairline)',
              }}
            >
              <div
                style={{
                  padding: '8px 10px',
                  backgroundColor: 'var(--bg-inset)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-xs)',
                }}
              >
                <div className="oc-section-label" style={{ marginBottom: 4 }}>
                  DETERMINISM
                </div>
                <StatusPill
                  status={conformance.determinism_check_passed ? 'PASS' : 'FAIL'}
                  dot
                />
              </div>

              <div
                style={{
                  padding: '8px 10px',
                  backgroundColor: 'var(--bg-inset)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-xs)',
                }}
              >
                <div className="oc-section-label" style={{ marginBottom: 4 }}>
                  READ-ONLY SAFETY
                </div>
                <StatusPill
                  status={conformance.read_only_safety_passed ? 'PASS' : 'FAIL'}
                  dot
                />
              </div>

              <div
                style={{
                  padding: '8px 10px',
                  backgroundColor: 'var(--bg-inset)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-xs)',
                }}
              >
                <div className="oc-section-label" style={{ marginBottom: 4 }}>
                  VENDOR LEAKAGE
                </div>
                <StatusPill
                  status={conformance.zero_vendor_leakage_passed ? 'CLEAN' : 'LEAK'}
                  tone={conformance.zero_vendor_leakage_passed ? 'nominal' : 'critical'}
                  dot
                />
              </div>

              <div
                style={{
                  padding: '8px 10px',
                  backgroundColor: 'var(--bg-inset)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-xs)',
                }}
              >
                <div className="oc-section-label" style={{ marginBottom: 4 }}>
                  LIFTED NODES
                </div>
                <div
                  className="oc-mono oc-tabular"
                  style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-primary)' }}
                >
                  {conformance.node_count}
                </div>
              </div>

              <button
                type="button"
                onClick={() => setShowQuarantineDetails((prev) => !prev)}
                aria-expanded={showQuarantineDetails}
                style={{
                  padding: '8px 10px',
                  textAlign: 'left',
                  backgroundColor: 'var(--bg-inset)',
                  border:
                    conformance.quarantined_count > 0 || certWaivers.length > 0
                      ? '1px solid var(--status-caution-border)'
                      : '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-xs)',
                  cursor: 'pointer',
                }}
                title="Inspect isolated side-effects and parity waivers"
              >
                <div
                  className="oc-section-label"
                  style={{
                    marginBottom: 4,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 4,
                  }}
                >
                  <span>QUARANTINED</span>
                  <span style={{ color: 'var(--status-caution)', fontSize: 9 }}>
                    {showQuarantineDetails ? '▴' : '▾'}
                  </span>
                </div>
                <div
                  className="oc-mono oc-tabular"
                  style={{
                    fontSize: 16,
                    fontWeight: 700,
                    color:
                      conformance.quarantined_count > 0
                        ? 'var(--status-caution)'
                        : 'var(--status-nominal)',
                  }}
                >
                  {conformance.quarantined_count}
                </div>
              </button>
            </div>

            {conformance.quarantined_count > 0 || certWaivers.length > 0 ? (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 8,
                  padding: '8px 10px',
                  backgroundColor: '#07080A',
                  border: '1px solid var(--border-hairline)',
                  borderRadius: 'var(--radius-xs)',
                }}
              >
                <button
                  type="button"
                  onClick={() => setShowQuarantineDetails((prev) => !prev)}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                    background: 'transparent',
                    border: 'none',
                    padding: 0,
                    color: 'var(--text-primary)',
                    fontFamily: 'var(--font-mono)',
                    fontSize: 11,
                    cursor: 'pointer',
                    textAlign: 'left',
                  }}
                  aria-expanded={showQuarantineDetails}
                >
                  <span>
                    Inspect Quarantined Side-Effects ({quarantinedItems.length}) &amp; Waivers (
                    {certWaivers.length})
                  </span>
                  <span style={{ color: 'var(--status-caution)' }}>
                    {showQuarantineDetails ? 'Hide ▴' : 'Inspect ▾'}
                  </span>
                </button>

                {showQuarantineDetails ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 2 }}>
                    {quarantinedItems.map((item) => (
                      <div
                        key={item.id}
                        className="oc-mono"
                        style={{
                          padding: '6px 8px',
                          backgroundColor: 'var(--bg-inset)',
                          border: '1px solid var(--status-caution-border)',
                          borderRadius: 'var(--radius-xs)',
                          fontSize: 10.5,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 2,
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                          <span style={{ color: 'var(--status-caution)', fontWeight: 600 }}>
                            {item.id} · {item.kind}
                          </span>
                          <span style={{ color: 'var(--text-muted)' }}>{item.disposition}</span>
                        </div>
                        <span style={{ color: 'var(--text-secondary)' }}>{item.reason}</span>
                      </div>
                    ))}
                    {certWaivers.map((w) => (
                      <div
                        key={w.id}
                        className="oc-mono"
                        style={{
                          padding: '6px 8px',
                          backgroundColor: 'var(--bg-inset)',
                          border: '1px solid var(--status-info-border)',
                          borderRadius: 'var(--radius-xs)',
                          fontSize: 10.5,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 2,
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                          <span style={{ color: '#93c5fd', fontWeight: 600 }}>
                            {w.id} · {w.plane}
                          </span>
                          <span style={{ color: 'var(--status-nominal)' }}>SIGNED WAIVER</span>
                        </div>
                        <span style={{ color: 'var(--text-secondary)' }}>{w.reason}</span>
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>
        </PanelCard>

        {/* Middle Right — S13 TCB-Signed MigrationParityCertificate */}
        <PanelCard
          title="S13 TCB-Signed MigrationParityCertificate"
          subtitle={parityCert.cert_id}
          actions={
            <StatusPill
              status={parityCert.overall_verdict}
              tone={verdictTone(parityCert.overall_verdict)}
              dot
            />
          }
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* Custom SVG 3-Plane Convergence Diagram */}
            <div
              style={{
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-hairline)',
                borderRadius: 'var(--radius-xs)',
                padding: '10px 12px',
              }}
            >
              <svg
                viewBox="0 0 510 112"
                width="100%"
                height="112"
                role="img"
                aria-label="3-Plane Parity Certificate Verification Flow"
                style={{ display: 'block' }}
              >
                {/* Connectors from 3 planes to TCB Certificate Seal */}
                <path
                  d="M 142 22 L 236 22 L 264 56"
                  fill="none"
                  stroke={verdictTone(parityCert.cert_routing) === 'nominal' ? '#10B981' : '#F59E0B'}
                  strokeWidth="1.4"
                  strokeOpacity="0.7"
                />
                <path
                  d="M 142 56 L 264 56"
                  fill="none"
                  stroke={verdictTone(parityCert.cert_semantic) === 'nominal' ? '#10B981' : '#F59E0B'}
                  strokeWidth="1.4"
                  strokeOpacity="0.7"
                />
                <path
                  d="M 142 90 L 236 90 L 264 56"
                  fill="none"
                  stroke={verdictTone(parityCert.cert_behavior) === 'nominal' ? '#10B981' : '#F59E0B'}
                  strokeWidth="1.4"
                  strokeOpacity="0.7"
                />

                {/* Plane 1: Routing */}
                <rect
                  x="6"
                  y="8"
                  width="136"
                  height="28"
                  rx="2"
                  fill="#0F1115"
                  stroke="rgba(255,255,255,0.14)"
                />
                <text
                  x="14"
                  y="25"
                  fill="#F4F4F5"
                  fontSize="10.5"
                  fontFamily="var(--font-mono)"
                  fontWeight="600"
                >
                  Cert_Routing
                </text>
                <text
                  x="134"
                  y="25"
                  textAnchor="end"
                  fill={verdictTone(parityCert.cert_routing) === 'nominal' ? '#10B981' : '#F59E0B'}
                  fontSize="10"
                  fontFamily="var(--font-mono)"
                  fontWeight="700"
                >
                  {parityCert.cert_routing}
                </text>

                {/* Plane 2: Semantic */}
                <rect
                  x="6"
                  y="42"
                  width="136"
                  height="28"
                  rx="2"
                  fill="#0F1115"
                  stroke="rgba(255,255,255,0.14)"
                />
                <text
                  x="14"
                  y="59"
                  fill="#F4F4F5"
                  fontSize="10.5"
                  fontFamily="var(--font-mono)"
                  fontWeight="600"
                >
                  Cert_Semantic
                </text>
                <text
                  x="134"
                  y="59"
                  textAnchor="end"
                  fill={verdictTone(parityCert.cert_semantic) === 'nominal' ? '#10B981' : '#F59E0B'}
                  fontSize="10"
                  fontFamily="var(--font-mono)"
                  fontWeight="700"
                >
                  {parityCert.cert_semantic}
                </text>

                {/* Plane 3: Behavior */}
                <rect
                  x="6"
                  y="76"
                  width="136"
                  height="28"
                  rx="2"
                  fill="#0F1115"
                  stroke="rgba(255,255,255,0.14)"
                />
                <text
                  x="14"
                  y="93"
                  fill="#F4F4F5"
                  fontSize="10.5"
                  fontFamily="var(--font-mono)"
                  fontWeight="600"
                >
                  Cert_Behavior
                </text>
                <text
                  x="134"
                  y="93"
                  textAnchor="end"
                  fill={verdictTone(parityCert.cert_behavior) === 'nominal' ? '#10B981' : '#F59E0B'}
                  fontSize="10"
                  fontFamily="var(--font-mono)"
                  fontWeight="700"
                >
                  {parityCert.cert_behavior}
                </text>

                {/* TCB Certificate Node */}
                <rect
                  x="264"
                  y="24"
                  width="238"
                  height="64"
                  rx="2"
                  fill="#161920"
                  stroke={verdictTone(parityCert.overall_verdict) === 'nominal' ? 'rgba(16,185,129,0.45)' : 'rgba(245,158,11,0.45)'}
                />
                <text
                  x="276"
                  y="44"
                  fill="#9CA3AF"
                  fontSize="9.5"
                  fontFamily="var(--font-mono)"
                >
                  ED25519 · TCB SEALED
                </text>
                <text
                  x="276"
                  y="62"
                  fill="#F4F4F5"
                  fontSize="11"
                  fontFamily="var(--font-mono)"
                  fontWeight="700"
                >
                  VERDICT: {parityCert.overall_verdict}
                </text>
                <text
                  x="276"
                  y="77"
                  fill="#6B7280"
                  fontSize="9.5"
                  fontFamily="var(--font-mono)"
                >
                  {parityCert.digest_hex.slice(0, 16)}…
                </text>
              </svg>
            </div>

            {/* 3-Plane Detailed Breakdown Rows */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {[
                {
                  plane: 'Cert_Routing',
                  desc: 'Canonical URL parity, redirect map & 404 corpus bounds',
                  verdict: parityCert.cert_routing,
                },
                {
                  plane: 'Cert_Semantic',
                  desc: 'S10 IR schema, entity & experience policy hash equivalence',
                  verdict: parityCert.cert_semantic,
                },
                {
                  plane: 'Cert_Behavior',
                  desc: 'Side-effect quarantine & read-only replay invariants',
                  verdict: parityCert.cert_behavior,
                },
              ].map((row) => (
                <div
                  key={row.plane}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 10,
                    padding: '7px 10px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 'var(--radius-xs)',
                  }}
                >
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 1, minWidth: 0 }}>
                    <span className="oc-mono" style={{ fontSize: 11.5, color: 'var(--text-primary)' }}>
                      {row.plane}
                    </span>
                    <span style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>{row.desc}</span>
                  </div>
                  <StatusPill status={row.verdict} tone={verdictTone(row.verdict)} dot />
                </div>
              ))}
            </div>

            {/* Signed Certificate Digest */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                paddingTop: 8,
                borderTop: '1px solid var(--border-hairline)',
              }}
            >
              <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Signed Certificate Digest
              </span>
              <DigestBadge digest={parityCert.digest_hex} label="BLAKE3" head={8} tail={8} />
            </div>
          </div>
        </PanelCard>
      </div>

      {/* Bottom — S20 Edge Strangler CutoverFSM & Sub-Second Rollback Stage */}
      <PanelCard
        title="S20 Edge Strangler CutoverFSM & Sub-Second Rollback"
        subtitle={`Session: ${cutover.session_id}`}
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {cutoverVisual.drainActive ? (
              <StatusPill status="LEGACY DRAIN READ-ONLY" tone="caution" dot />
            ) : null}
            <StatusPill
              status={cutover.stage}
              tone={cutoverStageTone(cutover.stage)}
              pulse={cutover.stage === 'ROLLED_BACK'}
              dot={cutover.stage !== 'ROLLED_BACK'}
            />
          </div>
        }
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {/* Visual Pipeline Stepper SVG + ROLLED_BACK Branch */}
          <div
            style={{
              backgroundColor: 'var(--bg-inset)',
              border: '1px solid var(--border-hairline)',
              borderRadius: 'var(--radius-xs)',
              padding: '12px 14px',
            }}
          >
            <svg
              viewBox="0 0 1120 154"
              width="100%"
              height="154"
              role="img"
              aria-label="S20 Edge Strangler CutoverFSM Pipeline"
              style={{ display: 'block' }}
            >
              {/* Main forward edges */}
              {CUTOVER_NODES.slice(0, -1).map((node, idx) => {
                const x1 = 196 + idx * 224;
                const x2 = 236 + idx * 224;
                const reached = !cutoverVisual.rolledBack && idx < cutoverVisual.activeIndex;
                return (
                  <g key={`edge-${node.id}`}>
                    <line
                      x1={x1}
                      y1="44"
                      x2={x2}
                      y2="44"
                      stroke={reached ? '#10B981' : 'rgba(255,255,255,0.16)'}
                      strokeWidth="1.6"
                    />
                    <polygon
                      points={`${x2},44 ${x2 - 6},40 ${x2 - 6},48`}
                      fill={reached ? '#10B981' : 'rgba(255,255,255,0.22)'}
                    />
                  </g>
                );
              })}

              {/* Emergency Rollback Orthogonal Branch from active cohorts to ROLLED_BACK */}
              <path
                d="M 328 74 L 328 120 L 412 120"
                fill="none"
                stroke={cutoverVisual.rolledBack ? '#EF4444' : 'rgba(239,68,68,0.32)'}
                strokeWidth={cutoverVisual.rolledBack ? '2' : '1.2'}
                strokeDasharray={cutoverVisual.rolledBack ? undefined : '4 3'}
              />
              <polygon
                points="412,120 405,116 405,124"
                fill={cutoverVisual.rolledBack ? '#EF4444' : 'rgba(239,68,68,0.45)'}
              />
              <path
                d="M 552 74 L 552 98"
                fill="none"
                stroke={cutoverVisual.rolledBack ? '#EF4444' : 'rgba(239,68,68,0.32)'}
                strokeWidth={cutoverVisual.rolledBack ? '2' : '1.2'}
                strokeDasharray={cutoverVisual.rolledBack ? undefined : '4 3'}
              />
              <polygon
                points="552,98 548,91 556,91"
                fill={cutoverVisual.rolledBack ? '#EF4444' : 'rgba(239,68,68,0.45)'}
              />
              <path
                d="M 776 74 L 776 120 L 692 120"
                fill="none"
                stroke={cutoverVisual.rolledBack ? '#EF4444' : 'rgba(239,68,68,0.32)'}
                strokeWidth={cutoverVisual.rolledBack ? '2' : '1.2'}
                strokeDasharray={cutoverVisual.rolledBack ? undefined : '4 3'}
              />
              <polygon
                points="692,120 699,116 699,124"
                fill={cutoverVisual.rolledBack ? '#EF4444' : 'rgba(239,68,68,0.45)'}
              />

              {/* Forward 5 Pipeline Nodes */}
              {CUTOVER_NODES.map((node, idx) => {
                const x = 12 + idx * 224;
                const isActive = !cutoverVisual.rolledBack && idx === cutoverVisual.activeIndex;
                const isPast = !cutoverVisual.rolledBack && idx < cutoverVisual.activeIndex;
                const isHovered = hoveredCutoverNode === node.id;

                const strokeColor = isActive
                  ? '#3B82F6'
                  : isPast
                    ? '#10B981'
                    : isHovered
                      ? 'rgba(255,255,255,0.3)'
                      : 'rgba(255,255,255,0.12)';
                const fillColor = isActive
                  ? 'rgba(59,130,246,0.12)'
                  : isPast
                    ? 'rgba(16,185,129,0.08)'
                    : '#0F1115';

                return (
                  <g
                    key={node.id}
                    onMouseEnter={() => setHoveredCutoverNode(node.id)}
                    onMouseLeave={() => setHoveredCutoverNode(null)}
                    style={{ cursor: 'default' }}
                  >
                    <rect
                      x={x}
                      y="14"
                      width="184"
                      height="60"
                      rx="2"
                      fill={fillColor}
                      stroke={strokeColor}
                      strokeWidth={isActive ? '1.6' : '1'}
                    />
                    <text
                      x={x + 12}
                      y="33"
                      fill={isActive ? '#93C5FD' : isPast ? '#10B981' : '#9CA3AF'}
                      fontSize="10"
                      fontFamily="var(--font-mono)"
                      fontWeight="600"
                    >
                      0{idx + 1} · {node.pct}
                    </text>
                    <text
                      x={x + 12}
                      y="49"
                      fill="#F4F4F5"
                      fontSize="11.5"
                      fontFamily="var(--font-mono)"
                      fontWeight="700"
                    >
                      {node.label}
                    </text>
                    <text
                      x={x + 12}
                      y="64"
                      fill="#6B7280"
                      fontSize="9.5"
                      fontFamily="var(--font-sans)"
                    >
                      {isActive && cutoverVisual.drainActive
                        ? 'LEGACY_DRAIN_READONLY'
                        : node.sublabel}
                    </text>
                  </g>
                );
              })}

              {/* ROLLED_BACK Branch Node */}
              <g
                onMouseEnter={() => setHoveredCutoverNode('ROLLED_BACK')}
                onMouseLeave={() => setHoveredCutoverNode(null)}
              >
                <rect
                  x="412"
                  y="98"
                  width="280"
                  height="44"
                  rx="2"
                  fill={cutoverVisual.rolledBack ? 'rgba(239,68,68,0.16)' : '#0F1115'}
                  stroke={
                    cutoverVisual.rolledBack
                      ? '#EF4444'
                      : hoveredCutoverNode === 'ROLLED_BACK'
                        ? 'rgba(239,68,68,0.5)'
                        : 'rgba(239,68,68,0.28)'
                  }
                  strokeWidth={cutoverVisual.rolledBack ? '1.6' : '1'}
                />
                <text
                  x="426"
                  y="116"
                  fill={cutoverVisual.rolledBack ? '#EF4444' : '#9CA3AF'}
                  fontSize="11"
                  fontFamily="var(--font-mono)"
                  fontWeight="700"
                >
                  ROLLED_BACK (SUB-SECOND ABORT)
                </text>
                <text
                  x="426"
                  y="131"
                  fill="#6B7280"
                  fontSize="9.5"
                  fontFamily="var(--font-mono)"
                >
                  {cutover.last_rollback_ms !== null
                    ? `MEASURED LATENCY: ${cutover.last_rollback_ms} ms (< 1000ms SLA)`
                    : 'INSTANT LEGACY ORIGIN RESTORE · < 1000ms SLA'}
                </text>
              </g>
            </svg>
          </div>

          {/* Live Traffic Bar + Telemetry Metrics Grid */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'minmax(0, 1.85fr) repeat(3, minmax(0, 0.65fr))',
              gap: 10,
              alignItems: 'stretch',
            }}
          >
            {/* Traffic Percentage Bar */}
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                gap: 8,
                padding: '10px 12px',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-hairline)',
                borderRadius: 'var(--radius-xs)',
                minWidth: 0,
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
                <span className="oc-section-label">EDGE STRANGLER TRAFFIC SPLIT</span>
                <span
                  className="oc-mono oc-tabular"
                  style={{ fontSize: 12, fontWeight: 700, whiteSpace: 'nowrap', flexShrink: 0 }}
                >
                  <span style={{ color: 'var(--status-nominal)' }}>
                    {cutover.traffic_pct}% OBJECTCORE
                  </span>
                  <span style={{ color: 'var(--text-muted)' }}> · </span>
                  <span style={{ color: 'var(--text-secondary)' }}>
                    {100 - cutover.traffic_pct}% LEGACY
                  </span>
                </span>
              </div>

              <div
                role="progressbar"
                aria-valuenow={cutover.traffic_pct}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-label="ObjectCore cutover traffic percentage"
                style={{
                  height: 10,
                  width: '100%',
                  backgroundColor: 'var(--bg-surface)',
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
                    transition: 'width var(--transition-panel)',
                  }}
                />
              </div>

              <div
                className="oc-mono"
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                  fontSize: 10.5,
                  color: 'var(--text-muted)',
                  minWidth: 0,
                }}
              >
                <span
                  style={{
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                  title={cutover.fsm_history.join(' → ')}
                >
                  TRACE: {cutover.fsm_history.join(' → ')}
                </span>
                <span style={{ flexShrink: 0 }}>
                  SHADOW Δ: {cutover.shadow_error_delta_bps} bps
                </span>
              </div>
            </div>

            {/* CDC Synced Count */}
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                padding: '10px 12px',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-hairline)',
                borderRadius: 'var(--radius-xs)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="oc-section-label">CDC SYNCED</span>
                <Database size={12} style={{ color: 'var(--status-info)' }} />
              </div>
              <div
                className="oc-mono oc-tabular"
                style={{ fontSize: 20, fontWeight: 700, color: 'var(--text-primary)' }}
              >
                {cutover.cdc_synced_count}
              </div>
              <span className="oc-mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                WATERMARK DELTA BATCHES
              </span>
            </div>

            {/* Measured Rollback Latency */}
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                padding: '10px 12px',
                backgroundColor: 'var(--bg-inset)',
                border:
                  cutover.last_rollback_ms !== null && cutover.last_rollback_ms < 1000
                    ? '1px solid var(--status-nominal-border)'
                    : '1px solid var(--border-hairline)',
                borderRadius: 'var(--radius-xs)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="oc-section-label">ROLLBACK LATENCY</span>
                <Activity
                  size={12}
                  style={{
                    color:
                      cutover.last_rollback_ms !== null && cutover.last_rollback_ms < 1000
                        ? 'var(--status-nominal)'
                        : 'var(--text-muted)',
                  }}
                />
              </div>
              <div
                className="oc-mono oc-tabular"
                style={{
                  fontSize: 20,
                  fontWeight: 700,
                  color:
                    cutover.last_rollback_ms === null
                      ? 'var(--text-secondary)'
                      : cutover.last_rollback_ms < 1000
                        ? 'var(--status-nominal)'
                        : 'var(--status-critical)',
                }}
              >
                {cutover.last_rollback_ms !== null ? `${cutover.last_rollback_ms} ms` : '— ms'}
              </div>
              <span
                className="oc-mono"
                style={{
                  fontSize: 10,
                  color:
                    cutover.last_rollback_ms !== null && cutover.last_rollback_ms < 1000
                      ? 'var(--status-nominal)'
                      : 'var(--text-muted)',
                }}
              >
                {cutover.last_rollback_ms !== null && cutover.last_rollback_ms < 1000
                  ? 'PASS · < 1000ms SLA'
                  : 'TARGET < 1000ms SLA'}
              </span>
            </div>

            {/* Stage & Lock Summary */}
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
                padding: '10px 12px',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-hairline)',
                borderRadius: 'var(--radius-xs)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="oc-section-label">FSM AUTHORITY</span>
                {cutover.stage === 'DECOMMISSIONED' ? (
                  <Lock size={12} style={{ color: 'var(--status-nominal)' }} />
                ) : (
                  <ShieldCheck size={12} style={{ color: 'var(--status-info)' }} />
                )}
              </div>
              <div
                className="oc-mono"
                style={{
                  fontSize: 12.5,
                  fontWeight: 700,
                  color: 'var(--text-primary)',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
                title={cutover.stage}
              >
                {cutover.stage}
              </div>
              <span className="oc-mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                {isTerminalStage ? 'TERMINAL · RE-RUN ABOVE' : 'DUAL-ORIGIN ARMED'}
              </span>
            </div>
          </div>

          {/* Action Bar */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              flexWrap: 'wrap',
              paddingTop: 10,
              borderTop: '1px solid var(--border-hairline)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className={`oc-btn ${isShadowStepNext ? 'oc-btn--cta' : ''}`}
                disabled={isBusy || isTerminalStage}
                onClick={() => void handleCutoverAction('shadow')}
              >
                <Layers size={13} />
                <span>
                  {busyAction === 'cutover:shadow' ? 'Starting Shadow Test…' : '1. Start Shadow Test (0%)'}
                </span>
              </button>

              <button
                type="button"
                className={`oc-btn ${isAdvanceStepNext ? 'oc-btn--cta' : 'oc-btn--primary'}`}
                disabled={isBusy || isTerminalStage || cutover.stage === 'LEGACY_DRAIN_READONLY'}
                onClick={() => void handleCutoverAction('advance')}
              >
                <ArrowRight size={13} />
                <span>
                  {busyAction === 'cutover:advance' ? 'Shifting Traffic…' : '2. Shift Next Cohort'}
                </span>
              </button>

              <button
                type="button"
                className={`oc-btn ${isDecommissionStepNext ? 'oc-btn--cta' : 'oc-btn--nominal'}`}
                disabled={isBusy || isTerminalStage}
                onClick={() => void handleCutoverAction('decommission')}
              >
                <CheckCircle2 size={13} />
                <span>
                  {busyAction === 'cutover:decommission'
                    ? 'Retiring Legacy…'
                    : '3. Retire Legacy Site'}
                </span>
              </button>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              {isTerminalStage ? (
                <button
                  type="button"
                  className="oc-btn"
                  disabled={isBusy}
                  onClick={() => void handleRunPipeline(selectedAdapter)}
                >
                  <RefreshCw size={13} />
                  <span>Reset Fresh Cutover Session</span>
                </button>
              ) : null}

              <button
                type="button"
                className="oc-btn oc-btn--danger"
                disabled={isBusy || isTerminalStage}
                onClick={() => void handleCutoverAction('rollback')}
              >
                {busyAction === 'cutover:rollback' ? (
                  <RefreshCw size={13} />
                ) : (
                  <RotateCcw size={13} />
                )}
                <span>
                  {busyAction === 'cutover:rollback'
                    ? 'Rolling Back…'
                    : 'Instant Rollback (< 1s)'}
                </span>
              </button>
            </div>
          </div>

          {!conformance.passed ? (
            <div
              className="oc-mono"
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 6,
                fontSize: 11,
                color: 'var(--status-critical)',
              }}
            >
              <XCircle size={13} />
              <span>SPI conformance gate failed; parity certification blocked.</span>
            </div>
          ) : null}
          {conformance.passed && parityCert.overall_verdict === 'PASS' ? (
            <div
              className="oc-mono"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                fontSize: 11,
                color: 'var(--text-muted)',
              }}
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <FileCheck2 size={12} style={{ color: 'var(--status-nominal)' }} />
                <span>
                  S13 parity certificate bound to S20 cutover session; zero-privilege SPI enforced.
                </span>
              </span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                <Cpu size={12} />
                <span>Bitemporal Commit Guarded</span>
              </span>
            </div>
          ) : null}
        </div>
      </PanelCard>
    </div>
  );
}

export default MigrationWorkbenchView;
