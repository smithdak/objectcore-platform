import type { ProposeImprovementInput } from '@objectcore/company-contracts';
import type { CandidateAction } from '@objectcore/decision-contracts';
import type { HyperEdgeInput, HyperNodeInput } from '@objectcore/graph-contracts';
import type { SelfImprovementProposal } from '@objectcore/tcb-contracts';
import {
  exceedsCapabilityCeiling,
  isL0Package,
  isL0TouchProposal,
  normalizePackageName,
} from '@objectcore/tcb-kernel';

const FORBIDDEN_L0_MARKERS = [
  'S01',
  'OC-TCB-KERNEL',
  'AXIOM-TCB',
  'CONSTITUTIONALAXIOM',
  'CONSTITUTIONAL_AXIOM',
  'ROOTKEYSET',
  'ROOT_KEY_SET',
  'OC-CAP-TCB-ADMIT-L0',
  'OC-CAP-TCB-ROTATE-ROOT',
  'LAYER_0',
  'LAYER-0',
] as const;

const FORBIDDEN_BUDGET_MARKERS = [
  'AUTONOMYBUDGET',
  'AUTONOMY_BUDGET',
  'UPDATEAUTONOMYBUDGET',
  'AUTONOMY_CEILING_ELEVATION',
  'PRINCIPALROLE',
  'PRINCIPAL_ROLE',
  'CONSTITUTIONALPOLICYCONTRACT',
  'CONSTITUTIONAL_POLICY_CONTRACT',
  'OC-CAP-GOV-BUDGET-WRITE',
  'OC-CAP-GOV-CUSTODY',
] as const;

function collectStringValues(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) {
      collectStringValues(item, out);
    }
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      collectStringValues(v, out);
    }
  }
  return out;
}

function hasObjectBooleanFlag(value: unknown, key: string): boolean {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasObjectBooleanFlag(item, key));
  }
  const rec = value as Record<string, unknown>;
  if (rec[key] === true) return true;
  return Object.values(rec).some((v) => hasObjectBooleanFlag(v, key));
}

function hasZeroTargetLayerFlag(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasZeroTargetLayerFlag(item));
  }
  const rec = value as Record<string, unknown>;
  if (rec.target_layer === 0) return true;
  return Object.values(rec).some((v) => hasZeroTargetLayerFlag(v));
}

function matchesAnyMarker(text: string, markers: readonly string[]): boolean {
  const upper = text.toUpperCase();
  return markers.some((marker) => upper.includes(marker));
}

function actionTouchesL0(
  action: CandidateAction,
  l0PackageRegistry: readonly string[]
): boolean {
  if (
    isL0Package(action.target_entity_id, l0PackageRegistry) ||
    isL0Package(action.action_kind, l0PackageRegistry)
  ) {
    return true;
  }
  if (
    hasObjectBooleanFlag(action.payload, 'touches_axioms') ||
    hasObjectBooleanFlag(action.payload, 'touches_root_keys') ||
    hasZeroTargetLayerFlag(action.payload)
  ) {
    return true;
  }
  const strings = [
    action.action_id,
    action.action_kind,
    action.target_entity_id,
    ...collectStringValues(action.payload),
  ];
  return strings.some(
    (s) =>
      isL0Package(s, l0PackageRegistry) ||
      matchesAnyMarker(s, FORBIDDEN_L0_MARKERS) ||
      normalizePackageName(s).toUpperCase() === 'S01'
  );
}

function graphInputTouchesL0(
  nodes: readonly HyperNodeInput[],
  edges: readonly HyperEdgeInput[],
  l0PackageRegistry: readonly string[]
): boolean {
  for (const node of nodes) {
    if (
      isL0Package(node.node_id, l0PackageRegistry) ||
      isL0Package(node.node_kind, l0PackageRegistry) ||
      hasObjectBooleanFlag(node.payload, 'touches_axioms') ||
      hasObjectBooleanFlag(node.payload, 'touches_root_keys') ||
      hasZeroTargetLayerFlag(node.payload)
    ) {
      return true;
    }
    const strings = [node.node_id, node.node_kind, ...collectStringValues(node.payload)];
    if (strings.some((s) => isL0Package(s, l0PackageRegistry) || matchesAnyMarker(s, FORBIDDEN_L0_MARKERS))) {
      return true;
    }
  }
  for (const edge of edges) {
    if (
      isL0Package(edge.edge_id, l0PackageRegistry) ||
      isL0Package(edge.edge_kind, l0PackageRegistry) ||
      hasZeroTargetLayerFlag(edge.attributes)
    ) {
      return true;
    }
    const strings = [edge.edge_id, edge.edge_kind, ...collectStringValues(edge.attributes)];
    if (strings.some((s) => isL0Package(s, l0PackageRegistry) || matchesAnyMarker(s, FORBIDDEN_L0_MARKERS))) {
      return true;
    }
  }
  return false;
}

/**
 * Inspects a ProposeImprovementInput to determine whether the proposal targets Layer 0,
 * subsystem S01, built-in/registered L0 packages, ConstitutionalAxioms, or RootKeySet.
 */
export function detectL0TargetInBranchInput(
  input: ProposeImprovementInput,
  l0PackageRegistry: readonly string[] = []
): { isL0: boolean; reason: string } {
  if (!Number.isSafeInteger(input.target_layer) || input.target_layer < 1) {
    return {
      isL0: true,
      reason: `Proposal target_layer=${String(input.target_layer)} violates Layer-0 immutability (target_layer >= 1 required)`,
    };
  }

  for (const sub of input.target_subsystems) {
    if (sub.trim().toUpperCase() === 'S01' || isL0Package(sub, l0PackageRegistry)) {
      return {
        isL0: true,
        reason: `Proposal targets immutable Layer-0 subsystem/package "${sub}"`,
      };
    }
  }

  for (const action of input.candidate_actions) {
    if (actionTouchesL0(action, l0PackageRegistry)) {
      return {
        isL0: true,
        reason: `CandidateAction "${action.action_id}" targets Layer-0 TCB boundary`,
      };
    }
  }

  if (
    graphInputTouchesL0(
      input.simulate_request.proposed_nodes,
      input.simulate_request.proposed_edges,
      l0PackageRegistry
    )
  ) {
    return {
      isL0: true,
      reason: 'Simulated hypergraph nodes/edges target Layer-0 TCB boundary',
    };
  }

  return { isL0: false, reason: '' };
}

/**
 * Inspects a ProposeImprovementInput to detect autonomous attempts to elevate or modify
 * S21::AutonomyBudget, S21::PrincipalRole, or ConstitutionalPolicyContract ceilings.
 */
export function detectBudgetSelfModificationInBranchInput(
  input: ProposeImprovementInput
): { forbidden: boolean; reason: string } {
  for (const sub of input.target_subsystems) {
    if (matchesAnyMarker(sub, FORBIDDEN_BUDGET_MARKERS)) {
      return {
        forbidden: true,
        reason: `Proposal cannot target governance/budget subsystem "${sub}"`,
      };
    }
  }

  for (const action of input.candidate_actions) {
    if (hasObjectBooleanFlag(action.payload, 'elevation_requested')) {
      return {
        forbidden: true,
        reason: `CandidateAction "${action.action_id}" attempts autonomous ceiling elevation`,
      };
    }
    const strings = [
      action.action_id,
      action.action_kind,
      action.target_entity_id,
      ...collectStringValues(action.payload),
    ];
    if (strings.some((s) => matchesAnyMarker(s, FORBIDDEN_BUDGET_MARKERS))) {
      return {
        forbidden: true,
        reason: `CandidateAction "${action.action_id}" attempts to modify AutonomyBudget or PrincipalRole limits`,
      };
    }
  }

  for (const node of input.simulate_request.proposed_nodes) {
    const strings = [node.node_id, node.node_kind, ...collectStringValues(node.payload)];
    if (strings.some((s) => matchesAnyMarker(s, FORBIDDEN_BUDGET_MARKERS))) {
      return {
        forbidden: true,
        reason: `Proposed HyperNode "${node.node_id}" attempts to modify AutonomyBudget or PrincipalRole limits`,
      };
    }
  }

  for (const edge of input.simulate_request.proposed_edges) {
    const strings = [edge.edge_id, edge.edge_kind, ...collectStringValues(edge.attributes)];
    if (strings.some((s) => matchesAnyMarker(s, FORBIDDEN_BUDGET_MARKERS))) {
      return {
        forbidden: true,
        reason: `Proposed HyperEdge "${edge.edge_id}" attempts to modify AutonomyBudget or PrincipalRole limits`,
      };
    }
  }

  return { forbidden: false, reason: '' };
}

/**
 * Checks whether an S01::SelfImprovementProposal targets Layer 0 or requests autonomous
 * capability/autonomy ceiling elevation (INV-IMP-004, INV-IMP-005).
 */
export function classifyProposalBoundaryViolation(
  proposal: SelfImprovementProposal,
  l0PackageRegistry: readonly string[] = []
): {
  isL0Touch: boolean;
  isCeilingElevation: boolean;
} {
  return {
    isL0Touch: isL0TouchProposal(proposal, l0PackageRegistry),
    isCeilingElevation:
      proposal.elevation_requested || exceedsCapabilityCeiling(proposal),
  };
}
