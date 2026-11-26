import type { GovernanceBridge } from './platform/types.js';

export type AutonomyTier = 'A0' | 'A1' | 'A2' | 'A3' | 'A4';
export type BlastRadiusTier = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type BreakerState = 'ARMED_NOMINAL' | 'TRIPPED_FROZEN';

export interface BrlcCoord {
  brand: string;
  region: string;
  locale: string;
  channel: string;
}

export interface AuditEventRecord {
  id: string;
  event_id: string;
  subsystem: string;
  guarantee: string;
  timestamp_ms: number;
  tx: number;
  digest_hex: string;
  summary: string;
  payload: Record<string, unknown>;
}

export interface SubsystemNodeSummary {
  id: string;
  code: string;
  name: string;
  layer: number;
  phi: number;
  milestone: string;
  packages: string[];
  dependencies: string[];
  exports: string[];
  status: 'VERIFIED' | 'ACTIVE' | 'FROZEN';
  tcb_ring: string;
}

export interface RoleCapabilitySummary {
  role: string;
  token_id: string;
  token_digest_hex: string;
  actions: string[];
  forbidden_l0_excluded: boolean;
  session_id: string;
  protocol_family: string;
}

export interface DossierSignOffView {
  dossier_id: string;
  title: string;
  proposer_id: string;
  ceremony_kind: string;
  fsm_state: string;
  required_quorum_m: number;
  collected_signer_ids: string[];
  expires_at_ns: number;
  issued_at_ns: number;
  chain_verified: boolean;
  receipt_count: number;
  blast_radius: {
    diff_digest_hex: string;
    computed_tier: BlastRadiusTier;
    impact_score_bps: number;
    affected_nodes: Array<{ id: string; label: string; kind: string; changed: boolean }>;
    affected_edges: Array<{ id: string; source: string; target: string; role: string }>;
    affected_coords: BrlcCoord[];
    affected_routes: string[];
    affected_claim_ids: string[];
    affected_memory_ids: string[];
    proof_receipt_digest_hex: string;
  };
  last_decision_error?: { code: string; message: string } | null;
}

export interface DualSurfaceSnapshot {
  coord: BrlcCoord;
  route_path: string;
  tx_commit_hex: string;
  human_ir_digest_hex: string;
  agent_ir_digest_hex: string;
  parity_proof_digest_hex: string;
  parity_passed: boolean;
  claims: Array<{
    claim_id: string;
    statement: string;
    evidence_id: string;
    polarity: string;
    human_bound: boolean;
    agent_bound: boolean;
  }>;
  human_render: {
    headline: string;
    subheadline: string;
    design_tokens: Record<string, string>;
    contrast_ratio_milli: number;
    wcag_level: string;
    affordances: Array<{ id: string; label: string; action: string }>;
  };
  agent_surface_ir: Record<string, unknown>;
  mcp_frame: Record<string, unknown>;
  a2a_card: Record<string, unknown>;
  ocap_frame: Record<string, unknown>;
  envelope_last_test?: {
    mode: string;
    admitted: boolean;
    error_code?: string;
    message: string;
    envelope_digest_hex: string;
  } | null;
}

export interface MigrationWorkbenchState {
  selected_adapter: 'sitecore' | 'umbraco' | 'optimizely' | 'generic-web';
  conformance: {
    adapter_id: string;
    passed: boolean;
    zero_vendor_leakage_passed: boolean;
    determinism_check_passed: boolean;
    read_only_safety_passed: boolean;
    domain_coverage: Record<string, string>;
    node_count: number;
    quarantined_count: number;
    quarantined_items?: Array<{
      id: string;
      kind: string;
      reason: string;
      disposition: string;
    }>;
  };
  parity_cert: {
    cert_id: string;
    overall_verdict: string;
    cert_routing: string;
    cert_semantic: string;
    cert_behavior: string;
    digest_hex: string;
    waivers?: Array<{
      id: string;
      plane: string;
      reason: string;
    }>;
  };
  cutover: {
    session_id: string;
    stage: string;
    traffic_pct: number;
    shadow_error_delta_bps: number;
    last_rollback_ms: number | null;
    cdc_synced_count: number;
    fsm_history: string[];
  };
}

export interface ExtensionHotSwapView {
  extensions: Array<{
    extension_id: string;
    family: string;
    active_epoch: number;
    semver: string;
    status: string;
    target_layer: number;
    target_ring: string;
    manifest_digest_hex: string;
  }>;
  active_swap: {
    swap_id: string;
    extension_id: string;
    family: string;
    old_epoch: number;
    new_epoch: number;
    phase: string;
    in_flight_old_epoch: number;
    drain_deadline_utc_ms: number;
    state_digest_hex: string;
  } | null;
  last_error?: { code: string; message: string } | null;
}

export interface CompanyTeamsState {
  engineering: {
    fsm_state: string;
    dag_acyclic: boolean;
    scheduled_waves: number;
    last_promotion_digest_hex: string;
  };
  growth: {
    active_experiments: number;
    claim_grounded_pct: number;
    latest_variant: string;
    fsm_state: string;
    target_coord?: BrlcCoord;
  };
  delivery: {
    active_tenants: number;
    last_tenant_id: string;
    cutover_cap_chain_verified: boolean;
  };
  self_improvement: {
    loop_stage: string;
    last_l0_attack_result: {
      decision: string;
      error_codes: string[];
      veto_axioms: string[];
      rejection_digest_hex: string;
      message: string;
    } | null;
    last_l2_promotion: {
      decision: string;
      admitted_layer: number;
      receipt_digest_hex: string;
    } | null;
  };
}

export interface WorkbenchSnapshot {
  platform: 'objectcore.ai';
  booted: boolean;
  genesis_id: string;
  genesis_stage: string;
  tcb_root_anchor_hex: string;
  frontier_epoch: number;
  tx_counter: number;
  autonomy_tier: AutonomyTier;
  autonomy_ceiling: AutonomyTier;
  breaker_state: BreakerState;
  breaker_reason: string | null;
  coord: BrlcCoord;
  subsystems: SubsystemNodeSummary[];
  role_capabilities: RoleCapabilitySummary[];
  dossier: DossierSignOffView;
  dual_surface: DualSurfaceSnapshot;
  migration: MigrationWorkbenchState;
  extensions: ExtensionHotSwapView;
  company: CompanyTeamsState;
  audit_events: AuditEventRecord[];
}

export type AdapterKey = MigrationWorkbenchState['selected_adapter'];
export type EnvelopeTestMode = 'valid' | 'tampered-sig' | 'empty-proofs';
export type DossierVoteRole = 'custodian1' | 'custodian2' | 'proposer';
export type DossierDecision = 'APPROVE' | 'REJECT';
export type CutoverAction = 'shadow' | 'advance' | 'rollback' | 'decommission';
export type HotSwapAction =
  | 'begin'
  | 'drain'
  | 'clear-inflight'
  | 'cutover'
  | 'retire'
  | 'rollback'
  | 'test-l0-forbidden';

export interface WorkbenchRuntime {
  getSnapshot(): WorkbenchSnapshot;
  subscribe(listener: (event: AuditEventRecord, snapshot: WorkbenchSnapshot) => void): () => void;
  setCoordinate(coord: BrlcCoord): WorkbenchSnapshot;
  testAgentEnvelope(mode: EnvelopeTestMode): WorkbenchSnapshot;
  assembleNewDossier(): WorkbenchSnapshot;
  submitDossierVote(params: { role: DossierVoteRole; decision: DossierDecision }): WorkbenchSnapshot;
  calibrateAutonomy(params: { targetTier: AutonomyTier; quorumSigned?: boolean }): WorkbenchSnapshot;
  tripCircuitBreaker(reasonCode?: string): WorkbenchSnapshot;
  resetCircuitBreaker(params: { caller: 'human' | 'agent' }): WorkbenchSnapshot;
  runMigrationAdapter(adapterKey: AdapterKey): Promise<WorkbenchSnapshot>;
  stepCutover(action: CutoverAction): WorkbenchSnapshot;
  runCompanyAction(params: { team?: string; action: string }): Promise<WorkbenchSnapshot>;
  stepExtensionHotSwap(params: { action: HotSwapAction; targetLayer?: number; extensionId?: string }): WorkbenchSnapshot;
  getGovernanceBridge(): GovernanceBridge;
}
