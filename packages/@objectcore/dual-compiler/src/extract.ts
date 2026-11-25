import {
  ClaimPolarity_VARIANTS,
  type ClaimNode,
  type ClaimPolarity,
  type ComputedStyleNode,
  type ConformanceLevel,
  type DesignTokenBinding,
  type EvidenceHyperEdge,
  type EvidenceRecord,
  type FocusGraphEdge,
  type RankedActionScore,
  type RankedDecisionDirective,
  type SemanticLandmarkNode,
  type VerifiableArtifactIR,
  type ViewportConstraint,
} from '@objectcore/decision-contracts';
import {
  assertValidContentDigest,
  contentDigestEquals,
} from '@objectcore/crypto-proofs';
import type {
  HyperEdge,
  HyperNode,
  LatticeCoord,
  NodeId,
  ProvenanceTrace,
  ResolvedProjection,
  ValidWindow,
} from '@objectcore/graph-contracts';
import { coordEquals } from '@objectcore/lattice-core';
import type { ClaimGraphSnapshot, NegatesEdgeRecord } from '@objectcore/proof-verifier';
import type {
  AgentAffordanceContract,
  AgentClaimBinding,
  AgentPolicyGuard,
  CanonicalAgentEntity,
  ClaimDisclosureNode,
  ExperienceComponentNode,
  HumanAffordanceSpec,
} from '@objectcore/protocol-contracts';
import {
  AutonomyTier_VARIANTS,
  BlastRadiusTier_VARIANTS,
  type AutonomyTier,
  type BlastRadiusTier,
  type ContentDigest,
} from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';
import {
  compareUtf16,
  computeVerifiableArtifactDigest,
  deepClone,
  sortContentDigests,
  toCanonicalAst,
  toCanonicalAstStrict,
} from './canonical.js';
import { isPlainObject, throwSurfaceError } from './types.js';

const AUTONOMY_TIERS = new Set<string>(AutonomyTier_VARIANTS);
const BLAST_TIERS = new Set<string>(BlastRadiusTier_VARIANTS);
const CLAIM_POLARITIES = new Set<string>(ClaimPolarity_VARIANTS);
const TOKEN_CATEGORIES = new Set<string>([
  'COLOR',
  'SPACING',
  'TYPOGRAPHY',
  'ELEVATION',
  'MOTION',
]);

const DEFAULT_ALLOWED_TOKEN_SET_DIGEST: ContentDigest = ComputeCanonicalDigest({
  alg: 'blake3-256',
  domain: 'node',
  profile: 'OC-CANON-JSON-v1',
  value: {
    token_set_id: 'oc:design-tokens:semantic-baseline:v1',
    tokens: {
      'tok:bg-surface': '#FFFFFF',
      'tok:fg-primary': '#111111',
      'tok:target-min-px': '48',
      'tok:typography-body-px': '16',
    },
  },
});

const BASELINE_SEMANTIC_TOKENS: readonly DesignTokenBinding[] = [
  {
    token_id: 'tok:bg-surface',
    token_category: 'COLOR',
    bound_value: '#FFFFFF',
    allowed_token_set_digest: DEFAULT_ALLOWED_TOKEN_SET_DIGEST,
    is_raw_literal_override: false,
  },
  {
    token_id: 'tok:fg-primary',
    token_category: 'COLOR',
    bound_value: '#111111',
    allowed_token_set_digest: DEFAULT_ALLOWED_TOKEN_SET_DIGEST,
    is_raw_literal_override: false,
  },
  {
    token_id: 'tok:target-min-px',
    token_category: 'SPACING',
    bound_value: '48',
    allowed_token_set_digest: DEFAULT_ALLOWED_TOKEN_SET_DIGEST,
    is_raw_literal_override: false,
  },
  {
    token_id: 'tok:typography-body-px',
    token_category: 'TYPOGRAPHY',
    bound_value: '16',
    allowed_token_set_digest: DEFAULT_ALLOWED_TOKEN_SET_DIGEST,
    is_raw_literal_override: false,
  },
];

export interface SingleSourceModel {
  sortedNodes: HyperNode[];
  sortedEdges: HyperEdge[];
  provenanceTraces: ProvenanceTrace[];
  canonicalEntities: CanonicalAgentEntity[];
  designTokens: DesignTokenBinding[];
  layoutTree: ExperienceComponentNode[];
  humanAffordances: HumanAffordanceSpec[];
  agentCapabilities: AgentAffordanceContract[];
  claimDisclosures: ClaimDisclosureNode[];
  agentClaims: AgentClaimBinding[];
  policyConstraints: AgentPolicyGuard[];
  claimIds: NodeId[];
}

export function isClaimNodeKind(kind: string): boolean {
  return kind === 'ClaimNode' || kind === 'Claim';
}

export function isEvidenceNodeKind(kind: string): boolean {
  return kind === 'EvidenceRecord' || kind === 'Evidence';
}

export function assertValidLatticeCoord(
  coord: unknown,
  label: string,
  errorCode: 'E_SURF_INVALID_PROJECTION_INPUT' | 'E_SURF_DIRECTIVE_COORD_MISMATCH' = 'E_SURF_INVALID_PROJECTION_INPUT'
): asserts coord is LatticeCoord {
  if (!isPlainObject(coord)) {
    throwSurfaceError(errorCode, `Missing ${label}`);
  }
  for (const axis of ['brand', 'region', 'locale', 'channel'] as const) {
    if (typeof coord[axis] !== 'string' || coord[axis].length === 0) {
      throwSurfaceError(errorCode, `${label}.${axis} must be a non-empty string`);
    }
  }
}

function assertValidDigestSafe(
  digest: unknown,
  label: string,
  errorCode: 'E_SURF_INVALID_PROJECTION_INPUT' | 'E_SURF_DIRECTIVE_COORD_MISMATCH' = 'E_SURF_INVALID_PROJECTION_INPUT'
): asserts digest is ContentDigest {
  try {
    assertValidContentDigest(digest, errorCode);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwSurfaceError(errorCode, `${label}: ${msg}`);
  }
}

function isValidWindowStruct(win: unknown): win is ValidWindow {
  return (
    isPlainObject(win) &&
    typeof win.valid_from_ns === 'number' &&
    Number.isFinite(win.valid_from_ns) &&
    (win.valid_to_ns === null ||
      (typeof win.valid_to_ns === 'number' && Number.isFinite(win.valid_to_ns)))
  );
}

function parseValidWindow(raw: unknown, fallback: ValidWindow): ValidWindow {
  if (isValidWindowStruct(raw)) {
    return {
      valid_from_ns: raw.valid_from_ns,
      valid_to_ns: raw.valid_to_ns,
    };
  }
  return {
    valid_from_ns: fallback.valid_from_ns,
    valid_to_ns: fallback.valid_to_ns,
  };
}

function parseLatticeCoord(raw: unknown, fallback: LatticeCoord): LatticeCoord {
  if (
    isPlainObject(raw) &&
    typeof raw.brand === 'string' &&
    raw.brand.length > 0 &&
    typeof raw.region === 'string' &&
    raw.region.length > 0 &&
    typeof raw.locale === 'string' &&
    raw.locale.length > 0 &&
    typeof raw.channel === 'string' &&
    raw.channel.length > 0
  ) {
    return {
      brand: raw.brand,
      region: raw.region,
      locale: raw.locale,
      channel: raw.channel,
    };
  }
  return deepClone(fallback);
}

/**
 * Validates ResolvedProjection, RankedDecisionDirective, and enforces
 * INV-SURF-001 (exact tx_commit_hash & target_coord snapshot lock).
 */
export function validateProjectionAndDirective(
  projection: unknown,
  directive: unknown,
  strictDeterministic = false
): asserts projection is ResolvedProjection {
  if (!isPlainObject(projection)) {
    throwSurfaceError('E_SURF_INVALID_PROJECTION_INPUT', 'Missing ResolvedProjection');
  }
  assertValidDigestSafe(projection.tx_commit_hash, 'ResolvedProjection.tx_commit_hash');
  assertValidLatticeCoord(projection.target_coord, 'ResolvedProjection.target_coord');
  assertValidDigestSafe(projection.projection_digest, 'ResolvedProjection.projection_digest');

  if (
    !Array.isArray(projection.resolved_nodes) ||
    !Array.isArray(projection.resolved_edges) ||
    !Array.isArray(projection.provenance_traces)
  ) {
    throwSurfaceError(
      'E_SURF_INVALID_PROJECTION_INPUT',
      'ResolvedProjection.resolved_nodes, resolved_edges, and provenance_traces must be arrays'
    );
  }

  for (const node of projection.resolved_nodes) {
    if (
      !isPlainObject(node) ||
      typeof node.node_id !== 'string' ||
      node.node_id.length === 0 ||
      typeof node.node_kind !== 'string' ||
      node.node_kind.length === 0 ||
      !isPlainObject(node.payload) ||
      !isValidWindowStruct(node.valid_window)
    ) {
      throwSurfaceError('E_SURF_INVALID_PROJECTION_INPUT', 'Malformed HyperNode in ResolvedProjection');
    }
    assertValidDigestSafe(node.assertion_id, `HyperNode[${node.node_id}].assertion_id`);
    assertValidLatticeCoord(node.lattice_coord, `HyperNode[${node.node_id}].lattice_coord`);
    if (strictDeterministic) {
      toCanonicalAstStrict(node.payload, `node[${node.node_id}].payload`);
    }
  }

  for (const edge of projection.resolved_edges) {
    if (
      !isPlainObject(edge) ||
      typeof edge.edge_id !== 'string' ||
      edge.edge_id.length === 0 ||
      typeof edge.edge_kind !== 'string' ||
      edge.edge_kind.length === 0 ||
      !isPlainObject(edge.participants) ||
      !isPlainObject(edge.attributes) ||
      !isValidWindowStruct(edge.valid_window)
    ) {
      throwSurfaceError('E_SURF_INVALID_PROJECTION_INPUT', 'Malformed HyperEdge in ResolvedProjection');
    }
    assertValidDigestSafe(edge.assertion_id, `HyperEdge[${edge.edge_id}].assertion_id`);
    assertValidLatticeCoord(edge.lattice_coord, `HyperEdge[${edge.edge_id}].lattice_coord`);
    if (strictDeterministic) {
      toCanonicalAstStrict(edge.attributes, `edge[${edge.edge_id}].attributes`);
    }
  }

  if (!isPlainObject(directive)) {
    throwSurfaceError('E_SURF_INVALID_PROJECTION_INPUT', 'Missing RankedDecisionDirective');
  }
  if (
    typeof directive.directive_id !== 'string' ||
    directive.directive_id.length === 0 ||
    typeof directive.selected_action_id !== 'string' ||
    directive.selected_action_id.length === 0 ||
    typeof directive.fallback_action_id !== 'string' ||
    directive.fallback_action_id.length === 0 ||
    typeof directive.effective_autonomy_tier !== 'string' ||
    !AUTONOMY_TIERS.has(directive.effective_autonomy_tier) ||
    typeof directive.requires_human_signoff !== 'boolean' ||
    !Array.isArray(directive.ranked_candidates)
  ) {
    throwSurfaceError(
      'E_SURF_INVALID_PROJECTION_INPUT',
      'Malformed RankedDecisionDirective'
    );
  }
  assertValidDigestSafe(directive.tx_commit_hash, 'RankedDecisionDirective.tx_commit_hash');
  assertValidLatticeCoord(directive.target_coord, 'RankedDecisionDirective.target_coord');
  assertValidDigestSafe(directive.directive_digest, 'RankedDecisionDirective.directive_digest');

  for (const cand of directive.ranked_candidates) {
    if (
      !isPlainObject(cand) ||
      typeof cand.action_id !== 'string' ||
      cand.action_id.length === 0 ||
      typeof cand.lexicographic_feasible !== 'boolean'
    ) {
      throwSurfaceError(
        'E_SURF_INVALID_PROJECTION_INPUT',
        'Malformed RankedActionScore in RankedDecisionDirective'
      );
    }
    if (strictDeterministic) {
      toCanonicalAstStrict(cand, `directive.ranked_candidates[${cand.action_id}]`);
    }
  }

  // INV-SURF-001: Single-source snapshot & coordinate lock
  if (!contentDigestEquals(projection.tx_commit_hash, directive.tx_commit_hash)) {
    throwSurfaceError(
      'E_SURF_DIRECTIVE_COORD_MISMATCH',
      'ResolvedProjection.tx_commit_hash does not match RankedDecisionDirective.tx_commit_hash'
    );
  }
  if (!coordEquals(projection.target_coord, directive.target_coord)) {
    throwSurfaceError(
      'E_SURF_DIRECTIVE_COORD_MISMATCH',
      'ResolvedProjection.target_coord does not match RankedDecisionDirective.target_coord'
    );
  }
}

function normalizeDesignTokenBinding(raw: unknown, fallbackId: string): DesignTokenBinding | null {
  if (!isPlainObject(raw)) return null;
  const token_id =
    typeof raw.token_id === 'string' && raw.token_id.length > 0 ? raw.token_id : fallbackId;
  const token_category =
    typeof raw.token_category === 'string' && TOKEN_CATEGORIES.has(raw.token_category)
      ? (raw.token_category as DesignTokenBinding['token_category'])
      : 'COLOR';
  const bound_value =
    typeof raw.bound_value === 'string'
      ? raw.bound_value
      : typeof raw.value === 'string'
        ? raw.value
        : '#111111';
  let allowed_token_set_digest = DEFAULT_ALLOWED_TOKEN_SET_DIGEST;
  if (isPlainObject(raw.allowed_token_set_digest)) {
    try {
      assertValidContentDigest(raw.allowed_token_set_digest, 'E_SURF_INVALID_PROJECTION_INPUT');
      allowed_token_set_digest = deepClone(
        raw.allowed_token_set_digest as unknown as ContentDigest
      );
    } catch {
      allowed_token_set_digest = DEFAULT_ALLOWED_TOKEN_SET_DIGEST;
    }
  }
  const is_raw_literal_override = Boolean(raw.is_raw_literal_override ?? false);
  return {
    token_id,
    token_category,
    bound_value,
    allowed_token_set_digest,
    is_raw_literal_override,
  };
}

function sanitizeActionCapSuffix(actionId: string): string {
  const normalized = actionId
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return normalized.length > 0 ? normalized : 'DEFAULT';
}

function isDigestObject(value: unknown): value is ContentDigest {
  if (!isPlainObject(value)) return false;
  try {
    assertValidContentDigest(value, 'E_SURF_INVALID_PROJECTION_INPUT');
    return true;
  } catch {
    return false;
  }
}

/**
 * Single-Source Dual-Surface Lowering Extractor (INV-SYS-007, INV-SURF-001..005).
 * Both HumanExperienceIR and AgentSurfaceIR MUST lower from this identical model.
 */
export function extractSingleSourceModel(
  projection: ResolvedProjection,
  directive: RankedDecisionDirective
): SingleSourceModel {
  const sortedNodes = [...projection.resolved_nodes].sort((a, b) =>
    compareUtf16(a.node_id, b.node_id)
  );
  const sortedEdges = [...projection.resolved_edges].sort((a, b) =>
    compareUtf16(a.edge_id, b.edge_id)
  );
  const provenanceTraces = [...projection.provenance_traces]
    .map((t) => deepClone(t))
    .sort((a, b) => compareUtf16(a.entity_id, b.entity_id));

  const canonicalEntities: CanonicalAgentEntity[] = sortedNodes.map((node) => ({
    node_id: node.node_id,
    assertion_digest: deepClone(node.assertion_id),
    node_kind: node.node_kind,
    structured_payload: toCanonicalAst(node.payload) as Record<string, unknown>,
    valid_window: parseValidWindow(node.valid_window, node.valid_window),
  }));

  // Extract Evidence lookup & ClaimEvidence edges
  const evidenceById = new Map<NodeId, HyperNode>();
  for (const node of sortedNodes) {
    if (isEvidenceNodeKind(node.node_kind)) {
      evidenceById.set(node.node_id, node);
    }
  }

  const evidenceDigestsByClaimId = new Map<NodeId, ContentDigest[]>();
  for (const edge of sortedEdges) {
    if (edge.edge_kind !== 'ClaimEvidence') continue;
    const attrs = edge.attributes ?? {};
    const participants = edge.participants ?? {};
    const claimId =
      typeof attrs.claim_id === 'string' && attrs.claim_id.length > 0
        ? attrs.claim_id
        : participants.claim?.[0]?.node_id ??
          participants.claims?.[0]?.node_id ??
          participants.subject?.[0]?.node_id ??
          participants.target?.[0]?.node_id ??
          '';
    if (!claimId) continue;

    const list = evidenceDigestsByClaimId.get(claimId) ?? [];
    const evIds: string[] = Array.isArray(attrs.evidence_ids)
      ? attrs.evidence_ids.map(String)
      : (
          participants.evidence ??
          participants.evidences ??
          participants.sources ??
          participants.supports ??
          []
        ).map((ref) => ref.node_id);

    for (const evId of evIds) {
      const evNode = evidenceById.get(evId);
      if (evNode) {
        list.push(deepClone(evNode.assertion_id));
      }
    }
    if (Array.isArray(attrs.evidence_digests)) {
      for (const d of attrs.evidence_digests) {
        if (isDigestObject(d)) {
          list.push(deepClone(d));
        }
      }
    }
    evidenceDigestsByClaimId.set(claimId, list);
  }

  // Extract Claims (identical set for Human ClaimDisclosureNode[] & Agent AgentClaimBinding[])
  const claimNodes = sortedNodes.filter((n) => isClaimNodeKind(n.node_kind));
  const claimDisclosures: ClaimDisclosureNode[] = [];
  const agentClaims: AgentClaimBinding[] = [];
  const claimIds: NodeId[] = [];

  for (const claimNode of claimNodes) {
    const payload = claimNode.payload ?? {};
    const extraDigests: ContentDigest[] = [];
    if (Array.isArray(payload.evidence_digests)) {
      for (const d of payload.evidence_digests) {
        if (isDigestObject(d)) {
          extraDigests.push(deepClone(d));
        }
      }
    }
    const combinedEvidenceDigests = sortContentDigests([
      ...(evidenceDigestsByClaimId.get(claimNode.node_id) ?? []),
      ...extraDigests,
    ]);
    const validWindow = parseValidWindow(payload.valid_window, claimNode.valid_window);
    const claimDigest = deepClone(claimNode.assertion_id);

    claimIds.push(claimNode.node_id);
    claimDisclosures.push({
      claim_id: claimNode.node_id,
      claim_digest: claimDigest,
      evidence_digests: deepClone(combinedEvidenceDigests),
      valid_window: deepClone(validWindow),
      display_component_id: `comp:${claimNode.node_id}`,
    });
    agentClaims.push({
      claim_id: claimNode.node_id,
      claim_digest: deepClone(claimDigest),
      evidence_digests: deepClone(combinedEvidenceDigests),
      valid_window: deepClone(validWindow),
    });
  }

  // Extract Design Tokens
  const extractedTokens: DesignTokenBinding[] = [];
  for (const node of sortedNodes) {
    if (node.node_kind === 'DesignToken') {
      const tok = normalizeDesignTokenBinding(node.payload, node.node_id);
      if (tok) extractedTokens.push(tok);
    }
    if (Array.isArray(node.payload.design_tokens)) {
      node.payload.design_tokens.forEach((rawTok, idx) => {
        const tok = normalizeDesignTokenBinding(rawTok, `${node.node_id}:tok:${idx}`);
        if (tok) extractedTokens.push(tok);
      });
    }
  }
  const designTokens: DesignTokenBinding[] = (
    extractedTokens.length > 0 ? extractedTokens : [...BASELINE_SEMANTIC_TOKENS]
  ).sort((a, b) => {
    const c1 = compareUtf16(a.token_id, b.token_id);
    if (c1 !== 0) return c1;
    const c2 = compareUtf16(a.token_category, b.token_category);
    if (c2 !== 0) return c2;
    return compareUtf16(a.bound_value, b.bound_value);
  });

  // Extract Layout Tree
  const layoutTree: ExperienceComponentNode[] = sortedNodes
    .filter((n) => n.node_kind !== 'DesignToken' && !isEvidenceNodeKind(n.node_kind))
    .map((node) => {
      const nodeTokens: DesignTokenBinding[] = [];
      if (Array.isArray(node.payload.design_tokens)) {
        node.payload.design_tokens.forEach((rawTok, idx) => {
          const tok = normalizeDesignTokenBinding(rawTok, `${node.node_id}:tok:${idx}`);
          if (tok) nodeTokens.push(tok);
        });
      }
      const slotChildren = Array.isArray(node.payload.slot_children)
        ? node.payload.slot_children.map(String).sort(compareUtf16)
        : [];
      const componentKind =
        typeof node.payload.component_kind === 'string' && node.payload.component_kind.length > 0
          ? node.payload.component_kind
          : node.node_kind;

      return {
        component_id: `comp:${node.node_id}`,
        component_kind: componentKind,
        source_node_id: node.node_id,
        props: toCanonicalAst(node.payload) as Record<string, unknown>,
        slot_children: slotChildren,
        token_bindings:
          nodeTokens.length > 0 ? deepClone(nodeTokens) : deepClone(designTokens),
      };
    });

  // Extract Affordances / Capabilities metadata from nodes if provided
  const actionMetaMap = new Map<string, Record<string, unknown>>();
  for (const node of sortedNodes) {
    if (node.node_kind === 'Affordance' && typeof node.payload.action_id === 'string') {
      actionMetaMap.set(node.payload.action_id, node.payload);
    }
    if (isPlainObject(node.payload.affordance_metadata)) {
      for (const [actId, meta] of Object.entries(node.payload.affordance_metadata)) {
        if (isPlainObject(meta)) {
          actionMetaMap.set(actId, meta);
        }
      }
    }
  }

  // Build admissible action list from RankedDecisionDirective
  const candidateByActionId = new Map<string, RankedActionScore>();
  for (const cand of directive.ranked_candidates) {
    if (cand.lexicographic_feasible !== false || cand.action_id === directive.selected_action_id) {
      candidateByActionId.set(cand.action_id, cand);
    }
  }
  if (!candidateByActionId.has(directive.selected_action_id)) {
    candidateByActionId.set(directive.selected_action_id, {
      action_id: directive.selected_action_id,
      expected_uplift_bps: 0,
      ci_low_bps: 0,
      ci_high_bps: 0,
      propensity_milli: 1000,
      lexicographic_feasible: true,
      estimated_blast_radius: 'LOW',
    });
  }

  const pairedActions: Array<{
    human: HumanAffordanceSpec;
    agent: AgentAffordanceContract;
  }> = [];

  for (const [actionId, score] of candidateByActionId.entries()) {
    const meta = actionMetaMap.get(actionId);
    const affordance_id =
      typeof meta?.affordance_id === 'string' && meta.affordance_id.length > 0
        ? meta.affordance_id
        : `aff:${actionId}`;
    const required_cap_action =
      typeof meta?.required_cap_action === 'string' && meta.required_cap_action.length > 0
        ? meta.required_cap_action
        : `OC-CAP-ACT-${sanitizeActionCapSuffix(actionId)}`;
    const blastTier: BlastRadiusTier =
      typeof meta?.blast_radius_tier === 'string' && BLAST_TIERS.has(meta.blast_radius_tier)
        ? (meta.blast_radius_tier as BlastRadiusTier)
        : BLAST_TIERS.has(score.estimated_blast_radius)
          ? score.estimated_blast_radius
          : 'LOW';
    const human_root_only =
      typeof meta?.human_root_only === 'boolean'
        ? meta.human_root_only
        : directive.requires_human_signoff ||
          blastTier === 'CRITICAL' ||
          directive.effective_autonomy_tier === 'A0' ||
          directive.effective_autonomy_tier === 'A1';
    const aria_role =
      typeof meta?.aria_role === 'string' && meta.aria_role.length > 0
        ? meta.aria_role
        : 'button';
    const accessible_label =
      typeof meta?.accessible_label === 'string' && meta.accessible_label.trim().length > 0
        ? meta.accessible_label
        : `Execute ${actionId}`;
    const supports_dry_run =
      typeof meta?.supports_dry_run === 'boolean' ? meta.supports_dry_run : true;
    const input_schema_digest = isDigestObject(meta?.input_schema_digest)
      ? deepClone(meta.input_schema_digest)
      : ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'ir-bundle',
          profile: 'OC-CANON-JSON-v1',
          value: { action_id: actionId, schema_kind: 'input' },
        });
    const output_schema_digest = isDigestObject(meta?.output_schema_digest)
      ? deepClone(meta.output_schema_digest)
      : ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'ir-bundle',
          profile: 'OC-CANON-JSON-v1',
          value: { action_id: actionId, schema_kind: 'output' },
        });

    pairedActions.push({
      human: {
        affordance_id,
        action_id: actionId,
        aria_role,
        accessible_label,
        required_cap_action,
        human_root_only,
        focus_tab_index: 0,
      },
      agent: {
        affordance_id,
        action_id: actionId,
        required_cap_action,
        input_schema_digest,
        output_schema_digest,
        supports_dry_run,
        blast_radius_tier: blastTier,
        human_root_only,
      },
    });
  }

  pairedActions.sort((a, b) => {
    const c1 = compareUtf16(a.agent.affordance_id, b.agent.affordance_id);
    if (c1 !== 0) return c1;
    return compareUtf16(a.agent.action_id, b.agent.action_id);
  });

  const humanAffordances = pairedActions.map((p, idx) => ({
    ...p.human,
    focus_tab_index: idx,
  }));
  const agentCapabilities = pairedActions.map((p) => p.agent);

  // Extract Policy Constraints
  const policyConstraints: AgentPolicyGuard[] = [
    {
      guard_id: `guard:directive:${directive.directive_id}`,
      autonomy_tier: directive.effective_autonomy_tier,
      policy_digest: deepClone(directive.directive_digest),
      requires_human_signoff: directive.requires_human_signoff,
    },
  ];

  for (const node of sortedNodes) {
    if (node.node_kind !== 'PolicyRule') continue;
    const rawTier = node.payload.autonomy_tier;
    const autonomy_tier: AutonomyTier =
      typeof rawTier === 'string' && AUTONOMY_TIERS.has(rawTier)
        ? (rawTier as AutonomyTier)
        : directive.effective_autonomy_tier;
    const requires_human_signoff =
      typeof node.payload.requires_human_signoff === 'boolean'
        ? node.payload.requires_human_signoff
        : directive.requires_human_signoff;
    policyConstraints.push({
      guard_id: `guard:rule:${node.node_id}`,
      autonomy_tier,
      policy_digest: deepClone(node.assertion_id),
      requires_human_signoff,
    });
  }
  policyConstraints.sort((a, b) => compareUtf16(a.guard_id, b.guard_id));

  return {
    sortedNodes,
    sortedEdges,
    provenanceTraces,
    canonicalEntities,
    designTokens,
    layoutTree,
    humanAffordances,
    agentCapabilities,
    claimDisclosures,
    agentClaims,
    policyConstraints,
    claimIds,
  };
}

/**
 * Lowers SingleSourceModel into a complete S04::VerifiableArtifactIR (INV-SURF-002)
 * using purely deterministic token/box-model rules (zero DOM/browser access).
 */
export function buildVerifiableArtifactIR(params: {
  projection: ResolvedProjection;
  model: SingleSourceModel;
  conformance_level: ConformanceLevel;
  humanAffordances: HumanAffordanceSpec[];
  layoutTree: ExperienceComponentNode[];
}): VerifiableArtifactIR {
  const { projection, model, conformance_level, humanAffordances, layoutTree } = params;

  const fgToken = model.designTokens.find((t) => t.token_id.includes('fg') && t.token_category === 'COLOR');
  const bgToken = model.designTokens.find((t) => t.token_id.includes('bg') && t.token_category === 'COLOR');
  const defaultFgHex = fgToken?.bound_value && /^#[0-9a-fA-F]{3,6}$/.test(fgToken.bound_value)
    ? fgToken.bound_value
    : '#111111';
  const defaultBgHex = bgToken?.bound_value && /^#[0-9a-fA-F]{3,6}$/.test(bgToken.bound_value)
    ? bgToken.bound_value
    : '#FFFFFF';

  const styleNodes: ComputedStyleNode[] = [];
  const styleNodeIds = new Set<string>();

  // Derive style nodes from layoutTree components
  for (const comp of layoutTree) {
    const rawStyle = isPlainObject(comp.props.computed_style) ? comp.props.computed_style : null;
    const fg_srgb_hex =
      rawStyle && typeof rawStyle.fg_srgb_hex === 'string' ? rawStyle.fg_srgb_hex : defaultFgHex;
    const bg_srgb_hex =
      rawStyle && typeof rawStyle.bg_srgb_hex === 'string' ? rawStyle.bg_srgb_hex : defaultBgHex;
    const font_size_px_milli =
      rawStyle && typeof rawStyle.font_size_px_milli === 'number'
        ? rawStyle.font_size_px_milli
        : 16000;
    const font_weight =
      rawStyle && typeof rawStyle.font_weight === 'number' ? rawStyle.font_weight : 400;
    const is_ui_component =
      rawStyle && typeof rawStyle.is_ui_component === 'boolean'
        ? rawStyle.is_ui_component
        : false;
    const bounding_width_px_milli =
      rawStyle && typeof rawStyle.bounding_width_px_milli === 'number'
        ? rawStyle.bounding_width_px_milli
        : 320000;
    const bounding_height_px_milli =
      rawStyle && typeof rawStyle.bounding_height_px_milli === 'number'
        ? rawStyle.bounding_height_px_milli
        : 48000;

    styleNodes.push({
      node_id: comp.component_id,
      fg_srgb_hex,
      bg_srgb_hex,
      font_size_px_milli,
      font_weight,
      is_ui_component,
      bounding_width_px_milli,
      bounding_height_px_milli,
    });
    styleNodeIds.add(comp.component_id);
  }

  // Derive style nodes for interactive affordances
  for (const aff of humanAffordances) {
    if (!styleNodeIds.has(aff.affordance_id)) {
      styleNodes.push({
        node_id: aff.affordance_id,
        fg_srgb_hex: defaultFgHex,
        bg_srgb_hex: defaultBgHex,
        font_size_px_milli: 16000,
        font_weight: 600,
        is_ui_component: true,
        bounding_width_px_milli: 48000,
        bounding_height_px_milli: 48000,
      });
      styleNodeIds.add(aff.affordance_id);
    }
  }
  styleNodes.sort((a, b) => compareUtf16(a.node_id, b.node_id));

  // Build semantic landmarks (exactly 1 top-level MAIN + REGIONs + INTERACTIVEs)
  const landmarks: SemanticLandmarkNode[] = [
    {
      node_id: 'landmark:main',
      landmark_role: 'MAIN',
      heading_level: 1,
      accessible_name: 'Primary Content',
      parent_landmark_id: null,
    },
  ];
  const seenLandmarkIds = new Set<string>(['landmark:main']);

  for (const comp of layoutTree) {
    if (!seenLandmarkIds.has(comp.component_id)) {
      landmarks.push({
        node_id: comp.component_id,
        landmark_role: 'REGION',
        heading_level: null,
        accessible_name: `${comp.component_kind} ${comp.source_node_id}`,
        parent_landmark_id: 'landmark:main',
      });
      seenLandmarkIds.add(comp.component_id);
    }
  }

  for (const aff of humanAffordances) {
    if (!seenLandmarkIds.has(aff.affordance_id)) {
      landmarks.push({
        node_id: aff.affordance_id,
        landmark_role: 'INTERACTIVE',
        heading_level: null,
        accessible_name: aff.accessible_label,
        parent_landmark_id: 'landmark:main',
      });
      seenLandmarkIds.add(aff.affordance_id);
    }
  }

  // Build acyclic keyboard focus graph covering all interactive affordances
  const sortedAffordances = [...humanAffordances].sort((a, b) =>
    compareUtf16(a.affordance_id, b.affordance_id)
  );
  let initial_focus_node_id: string | null =
    sortedAffordances.length > 0 ? sortedAffordances[0].affordance_id : null;
  let focus_edges: FocusGraphEdge[] = [];
  for (let i = 0; i + 1 < sortedAffordances.length; i++) {
    focus_edges.push({
      from_node_id: sortedAffordances[i].affordance_id,
      to_node_id: sortedAffordances[i + 1].affordance_id,
      tab_index: i,
      is_keyboard_trap_exit: false,
    });
  }

  // Allow projection nodes to supply explicit focus_edges or viewport_checks if present
  let customViewports: ViewportConstraint[] | null = null;
  for (const node of model.sortedNodes) {
    if (Array.isArray(node.payload.focus_edges)) {
      focus_edges = deepClone(node.payload.focus_edges as FocusGraphEdge[]);
      if (typeof node.payload.initial_focus_node_id === 'string' || node.payload.initial_focus_node_id === null) {
        initial_focus_node_id = node.payload.initial_focus_node_id;
      }
    }
    if (Array.isArray(node.payload.viewport_checks)) {
      customViewports = deepClone(node.payload.viewport_checks as ViewportConstraint[]);
    }
  }

  const viewport_checks: ViewportConstraint[] = customViewports ?? [
    {
      viewport_width_px: 320,
      viewport_height_px: 568,
      scroll_width_px: 320,
      clipped_node_ids: [],
      overlapping_pairs: [],
    },
    {
      viewport_width_px: 768,
      viewport_height_px: 1024,
      scroll_width_px: 768,
      clipped_node_ids: [],
      overlapping_pairs: [],
    },
    {
      viewport_width_px: 1280,
      viewport_height_px: 800,
      scroll_width_px: 1280,
      clipped_node_ids: [],
      overlapping_pairs: [],
    },
  ];

  const bodyWithoutDigest: Omit<VerifiableArtifactIR, 'artifact_digest'> = {
    artifact_id: `artifact:${projection.tx_commit_hash.digest_hex.slice(0, 16)}`,
    target_coord: deepClone(projection.target_coord),
    conformance_level,
    design_tokens: deepClone(model.designTokens),
    style_nodes: styleNodes,
    initial_focus_node_id,
    focus_edges,
    landmarks,
    viewport_checks,
  };

  const artifact_digest = computeVerifiableArtifactDigest(bodyWithoutDigest);
  return {
    ...bodyWithoutDigest,
    artifact_digest,
  };
}

/**
 * Extracts a ClaimGraphSnapshot from a ResolvedProjection so self-contained
 * projections can undergo S04::VerifyClaimClosure without separate store seeding.
 */
export function buildClaimGraphFromProjection(
  projection: ResolvedProjection
): ClaimGraphSnapshot {
  const claims: ClaimNode[] = [];
  const evidence: EvidenceRecord[] = [];
  const claimEdges: EvidenceHyperEdge[] = [];
  const negatesEdges: NegatesEdgeRecord[] = [];

  for (const node of projection.resolved_nodes) {
    const payload = node.payload ?? {};
    if (isClaimNodeKind(node.node_kind)) {
      const rawPolarity = payload.polarity;
      const polarity: ClaimPolarity =
        typeof rawPolarity === 'string' && CLAIM_POLARITIES.has(rawPolarity)
          ? (rawPolarity as ClaimPolarity)
          : 'NORMATIVE';
      claims.push({
        claim_id: node.node_id,
        assertion_digest: deepClone(node.assertion_id),
        polarity,
        requires_citation:
          typeof payload.requires_citation === 'boolean' ? payload.requires_citation : true,
        statement_digest: isDigestObject(payload.statement_digest)
          ? deepClone(payload.statement_digest)
          : deepClone(node.payload_digest),
        lattice_coord: parseLatticeCoord(payload.lattice_coord, node.lattice_coord),
        valid_window: parseValidWindow(payload.valid_window, node.valid_window),
      });
    } else if (isEvidenceNodeKind(node.node_kind)) {
      evidence.push({
        evidence_id: node.node_id,
        assertion_digest: deepClone(node.assertion_id),
        source_digest: isDigestObject(payload.source_digest)
          ? deepClone(payload.source_digest)
          : deepClone(node.payload_digest),
        lattice_coord: parseLatticeCoord(payload.lattice_coord, node.lattice_coord),
        valid_window: parseValidWindow(payload.valid_window, node.valid_window),
        confidence_bps:
          typeof payload.confidence_bps === 'number' && Number.isFinite(payload.confidence_bps)
            ? payload.confidence_bps
            : 10000,
        revoked: Boolean(payload.revoked ?? false),
      });
    }
  }

  for (const edge of projection.resolved_edges) {
    const attrs = edge.attributes ?? {};
    const participants = edge.participants ?? {};
    if (edge.edge_kind === 'ClaimEvidence') {
      const claimId =
        typeof attrs.claim_id === 'string' && attrs.claim_id.length > 0
          ? attrs.claim_id
          : participants.claim?.[0]?.node_id ??
            participants.claims?.[0]?.node_id ??
            participants.subject?.[0]?.node_id ??
            participants.target?.[0]?.node_id ??
            '';
      const evidenceIds = Array.isArray(attrs.evidence_ids)
        ? attrs.evidence_ids.map(String)
        : (
            participants.evidence ??
            participants.evidences ??
            participants.sources ??
            participants.supports ??
            []
          ).map((ref) => ref.node_id);
      claimEdges.push({
        edge_id: edge.edge_id,
        claim_id: claimId,
        evidence_ids: evidenceIds,
        derivation_depth:
          typeof attrs.derivation_depth === 'number' && Number.isFinite(attrs.derivation_depth)
            ? attrs.derivation_depth
            : 1,
        lattice_coord: parseLatticeCoord(attrs.lattice_coord, edge.lattice_coord),
        valid_window: parseValidWindow(attrs.valid_window, edge.valid_window),
      });
    } else if (edge.edge_kind === 'NegatesEdge') {
      const claimId =
        typeof attrs.claim_id === 'string' && attrs.claim_id.length > 0
          ? attrs.claim_id
          : typeof attrs.target_claim_id === 'string' && attrs.target_claim_id.length > 0
            ? attrs.target_claim_id
            : participants.claim?.[0]?.node_id ??
              participants.target?.[0]?.node_id ??
              participants.negated?.[0]?.node_id ??
              '';
      if (claimId) {
        negatesEdges.push({
          edge_id: edge.edge_id,
          claim_id: claimId,
          lattice_coord: parseLatticeCoord(attrs.lattice_coord, edge.lattice_coord),
          valid_window: parseValidWindow(attrs.valid_window, edge.valid_window),
        });
      }
    }
  }

  return {
    claims,
    evidence,
    claimEdges,
    negatesEdges,
  };
}
