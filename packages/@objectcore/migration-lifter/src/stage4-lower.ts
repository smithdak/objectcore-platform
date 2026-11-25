import type {
  LiftPolicy,
  LoweredPolicyRef,
  QuarantinedEffect,
  SymbolicVetoInvariant,
  StructuralCausalModel,
} from '@objectcore/decision-contracts';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type {
  ActionDef,
  CanonicalMap,
  FSMEventSpec,
  GuardAST,
  LatticeCoord,
  ProofCarryingGuard,
  StatechartSpec,
  StateDef,
  TransitionDef,
  VerifiedSpecReceipt,
} from '@objectcore/graph-contracts';
import type {
  ExperienceAction,
  IRBundle,
  IRDecisionTree,
  IRExperiencePolicy,
  IRIdentityPolicy,
  IRPredicate,
  IRWorkflow,
  OpaquePredicate,
} from '@objectcore/ir-contracts';
import type { NeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import type { CapabilityToken, PrincipalId } from '@objectcore/tcb-contracts';
import {
  ALL_LATTICE_SCOPE,
  buildRequiredLatticeScopeFromCoord,
} from './auth.js';
import {
  compareUtf16,
  computeLiftDigest,
  computeSourceProvenanceDigest,
  convertIrDigestToContentDigest,
  makeS02EdgeId,
  makeS02NodeId,
  toCanonicalValue,
} from './canonical.js';
import { createQuarantinedEffectArtifact } from './stage1-decompose.js';
import { isPolicyDropped, type InferredBrlcContext } from './stage3-lattice.js';
import {
  throwLiftError,
  type PendingEdgeAssertion,
  type PendingNodeAssertion,
} from './types.js';

export interface DroppedStage4Item {
  readonly ir_node_id: string;
  readonly ir_domain: 'routes' | 'identity_policies' | 'experience_policies' | 'workflows';
  readonly source_provenance_digest: ReturnType<typeof computeSourceProvenanceDigest>;
}

export interface Stage4LowerResult {
  readonly pendingNodes: PendingNodeAssertion[];
  readonly pendingEdges: PendingEdgeAssertion[];
  readonly loweredPolicies: LoweredPolicyRef[];
  readonly loweredMachineReceipts: VerifiedSpecReceipt[];
  readonly workflowQuarantinedEffects: QuarantinedEffect[];
  readonly droppedItems: DroppedStage4Item[];
  readonly extraReverseLinks: Map<
    string,
    { irNodeIds: string[]; relatedEdgeIds: string[]; loweredMachineIds?: string[]; loweredPolicyIds?: string[] }
  >;
}

const VALID_EXPERIENCE_ACTIONS = new Set<string>([
  'RenderVariant',
  'HideNode',
  'RedirectAction',
  'SetContextAttribute',
  'CompositeAction',
  'NoOp',
]);

function isOpaquePredicate(pred: IRPredicate): pred is OpaquePredicate {
  return (
    pred !== null &&
    typeof pred === 'object' &&
    'predicate_id' in pred &&
    'fallback_result' in pred &&
    !('kind' in pred)
  );
}

function validateExperienceAction(action: ExperienceAction | null | undefined, policyId: string): void {
  if (
    !action ||
    typeof action !== 'object' ||
    typeof action.kind !== 'string' ||
    !VALID_EXPERIENCE_ACTIONS.has(action.kind)
  ) {
    throwLiftError(
      'E_LIFT_POLICY_TOTALITY_VIOLATION',
      `IRExperiencePolicy "${policyId}" has invalid or missing ExperienceAction`
    );
  }
}

function verifyDecisionTreeTotality(
  tree: IRDecisionTree | null | undefined,
  policyId: string,
  visited: Set<string>,
  collectedPredicates: IRPredicate[],
  collectedActions: ExperienceAction[]
): void {
  if (!tree || typeof tree !== 'object' || typeof tree.node_id !== 'string' || tree.node_id.length === 0) {
    throwLiftError(
      'E_LIFT_POLICY_TOTALITY_VIOLATION',
      `IRExperiencePolicy "${policyId}" contains malformed or missing decision tree node`
    );
  }
  if (visited.has(tree.node_id)) {
    throwLiftError(
      'E_LIFT_POLICY_TOTALITY_VIOLATION',
      `IRExperiencePolicy "${policyId}" contains cycle at decision node "${tree.node_id}"`
    );
  }
  visited.add(tree.node_id);

  if ('action' in tree) {
    validateExperienceAction(tree.action, policyId);
    collectedActions.push(tree.action);
    visited.delete(tree.node_id);
    return;
  }

  if (!('predicate' in tree) || !tree.predicate || !('on_true' in tree) || !('on_false' in tree)) {
    throwLiftError(
      'E_LIFT_POLICY_TOTALITY_VIOLATION',
      `IRExperiencePolicy "${policyId}" branch node "${tree.node_id}" is incomplete`
    );
  }

  validatePredicateTotality(tree.predicate, policyId);
  collectedPredicates.push(tree.predicate);
  verifyDecisionTreeTotality(tree.on_true, policyId, visited, collectedPredicates, collectedActions);
  verifyDecisionTreeTotality(tree.on_false, policyId, visited, collectedPredicates, collectedActions);
  visited.delete(tree.node_id);
}

function validatePredicateTotality(pred: IRPredicate, policyId: string): void {
  if (!pred || typeof pred !== 'object') {
    throwLiftError(
      'E_LIFT_POLICY_TOTALITY_VIOLATION',
      `IRExperiencePolicy "${policyId}" has null/invalid predicate`
    );
  }
  if (isOpaquePredicate(pred)) {
    if (typeof pred.fallback_result !== 'boolean' || !pred.fragment_ref) {
      throwLiftError(
        'E_LIFT_POLICY_TOTALITY_VIOLATION',
        `IRExperiencePolicy "${policyId}" OpaquePredicate "${pred.predicate_id}" lacks deterministic boolean fallback_result`
      );
    }
    return;
  }
  const kind = (pred as { kind?: unknown }).kind;
  if (typeof kind !== 'string') {
    throwLiftError(
      'E_LIFT_POLICY_TOTALITY_VIOLATION',
      `IRExperiencePolicy "${policyId}" predicate missing kind`
    );
  }
  if (kind === 'And' || kind === 'Or') {
    const ops = (pred as { operands?: IRPredicate[]; args?: IRPredicate[] }).operands ??
      (pred as { args?: IRPredicate[] }).args;
    if (Array.isArray(ops)) {
      for (const op of ops) validatePredicateTotality(op, policyId);
    }
  } else if (kind === 'Not') {
    const op = (pred as { operand?: IRPredicate; arg?: IRPredicate }).operand ??
      (pred as { arg?: IRPredicate }).arg;
    if (!op) {
      throwLiftError(
        'E_LIFT_POLICY_TOTALITY_VIOLATION',
        `IRExperiencePolicy "${policyId}" Not predicate missing operand`
      );
    }
    validatePredicateTotality(op, policyId);
  }
}

function irPredicateToSymbolicAst(pred: IRPredicate): CanonicalMap {
  if (isOpaquePredicate(pred)) {
    return toCanonicalValue({
      kind: 'OPAQUE_FALLBACK',
      predicate_id: pred.predicate_id,
      fallback_result: pred.fallback_result,
    }) as CanonicalMap;
  }
  return toCanonicalValue({
    op: 'AND',
    clauses: [
      {
        field: 'action_kind',
        comparator: 'NEQ',
        value: '__FORBIDDEN_BY_POLICY__',
      },
      {
        ir_predicate: pred,
      },
    ],
  }) as CanonicalMap;
}

function irPredicateToGuardAst(pred: IRPredicate): GuardAST {
  if (isOpaquePredicate(pred)) {
    return {
      kind: 'CMP',
      op: 'EQ',
      left: { literal: pred.fallback_result },
      right: { literal: true },
    };
  }
  switch (pred.kind) {
    case 'And': {
      const ops = (pred as { operands?: IRPredicate[]; args?: IRPredicate[] }).operands ??
        (pred as { args?: IRPredicate[] }).args ?? [];
      return {
        kind: 'AND',
        operands: ops.map(irPredicateToGuardAst),
      };
    }
    case 'Or': {
      const ops = (pred as { operands?: IRPredicate[]; args?: IRPredicate[] }).operands ??
        (pred as { args?: IRPredicate[] }).args ?? [];
      return {
        kind: 'OR',
        operands: ops.map(irPredicateToGuardAst),
      };
    }
    case 'Not': {
      const op = (pred as { operand?: IRPredicate; arg?: IRPredicate }).operand ??
        (pred as { arg?: IRPredicate }).arg;
      return {
        kind: 'NOT',
        operand: op ? irPredicateToGuardAst(op) : { kind: 'AND', operands: [] },
      };
    }
    case 'ContextCompare': {
      const p = pred as { key?: string; field?: string; op?: string; value?: unknown };
      const attrPath = `event_payload.${p.key ?? p.field ?? 'context'}`;
      return {
        kind: 'CMP',
        op: typeof p.op === 'string' ? p.op.toUpperCase() : 'EQ',
        left: { attr: attrPath },
        right: { literal: p.value ?? true },
      };
    }
    default:
      return {
        kind: 'CMP',
        op: 'EQ',
        left: { literal: true },
        right: { literal: true },
      };
  }
}

function buildMachineId(workflowId: string): string {
  const cleaned = workflowId
    .toUpperCase()
    .replace(/[^A-Z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  const hashSuffix = computeLiftDigest({ workflowId }, 'fsm-spec').digest_hex.slice(0, 8).toUpperCase();
  const base = cleaned.length > 0 ? cleaned.slice(0, 24) : 'WORKFLOW';
  return `OC-FSM-${base}-${hashSuffix}`;
}

function mapRoleToCapAction(
  roleIds: readonly string[],
  identityByRoleOrId: ReadonlyMap<string, IRIdentityPolicy>
): string {
  for (const rid of roleIds) {
    const policy = identityByRoleOrId.get(rid);
    if (policy?.oidc_mapping) {
      switch (policy.oidc_mapping.suggested_capability_class) {
        case 'read_author':
          return 'OC-CAP-CONTENT-WRITE';
        case 'reviewer':
          return 'OC-CAP-WORKFLOW-REVIEW';
        case 'publisher':
          return 'OC-CAP-WORKFLOW-PUBLISH';
        case 'admin_restricted':
          return 'OC-CAP-WORKFLOW-ADMIN';
      }
    }
  }
  return 'OC-CAP-FSM-TRANSITION-EXECUTE';
}

function convertWorkflowToStatechart(params: {
  workflow: IRWorkflow;
  liftPolicy: LiftPolicy;
  identityByRoleOrId: ReadonlyMap<string, IRIdentityPolicy>;
  forceCycleRepair: boolean;
}): StatechartSpec {
  const { workflow, liftPolicy, identityByRoleOrId, forceCycleRepair } = params;
  const machineId = buildMachineId(workflow.workflow_id);

  const outgoingCount = new Map<string, number>();
  for (const t of workflow.transitions) {
    outgoingCount.set(t.from_state_id, (outgoingCount.get(t.from_state_id) ?? 0) + 1);
  }

  const states: StateDef[] = [...workflow.states]
    .sort((a, b) => compareUtf16(a.state_id, b.state_id))
    .map((s) => {
      const out = outgoingCount.get(s.state_id) ?? 0;
      const kind: StateDef['kind'] = s.is_terminal
        ? 'TERMINAL'
        : s.is_published_equivalent && out === 0
          ? 'SAFE_REST'
          : s.is_published_equivalent
            ? 'SAFE_REST'
            : 'ATOMIC';
      const entryActions: ActionDef[] = s.auto_actions.map((aid, idx) => ({
        action_id: `act-${s.state_id}-${idx}`,
        kind: 'EMIT_EVENT',
        params: { auto_action_ref: aid },
      }));
      return {
        state_id: s.state_id,
        kind,
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: entryActions,
        exit_actions: [],
      };
    });

  const sortedTransitions = [...workflow.transitions].sort((a, b) =>
    compareUtf16(a.transition_id, b.transition_id)
  );

  const eventMap = new Map<string, FSMEventSpec>();
  const guards: ProofCarryingGuard[] = [];
  const transitions: TransitionDef[] = [];

  for (let idx = 0; idx < sortedTransitions.length; idx++) {
    const tr = sortedTransitions[idx]!;
    const eventType = tr.trigger_name || `EVENT_${tr.transition_id}`;
    if (!eventMap.has(eventType)) {
      eventMap.set(eventType, {
        event_type: eventType,
        payload_schema_id: 'oc-schema-workflow-event-v1',
        is_internal: false,
      });
    }

    const guardId = `guard-${tr.transition_id}`;
    const predicateExpr: GuardAST =
      tr.guard_predicates.length === 0
        ? { kind: 'AND', operands: [] }
        : tr.guard_predicates.length === 1
          ? irPredicateToGuardAst(tr.guard_predicates[0]!)
          : { kind: 'AND', operands: tr.guard_predicates.map(irPredicateToGuardAst) };

    guards.push({
      guard_id: guardId,
      predicate_expr: predicateExpr,
      required_proofs: [],
      required_cap_action: mapRoleToCapAction(tr.allowed_role_ids, identityByRoleOrId),
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    });

    const isSelfLoop = tr.from_state_id === tr.to_state_id;
    const retryBound =
      isSelfLoop && (liftPolicy.auto_repair_workflow_cycles || forceCycleRepair)
        ? Math.max(1, liftPolicy.max_workflow_retry_bound || 1)
        : null;

    transitions.push({
      transition_id: tr.transition_id,
      from_state: tr.from_state_id,
      event_type: eventType,
      guard_id: guardId,
      priority: (idx + 1) * 10,
      to_state: tr.to_state_id,
      kind: 'EXTERNAL',
      transition_actions: tr.side_effect_refs.map((ref, sIdx) => ({
        action_id: `tr-act-${tr.transition_id}-${sIdx}`,
        kind: 'EMIT_EVENT',
        params: { side_effect_ref: ref },
      })),
      max_retry_bound: retryBound,
    });
  }

  return {
    machine_id: machineId,
    semver: '1.0.0',
    initial_state: workflow.initial_state_id,
    max_rtc_microsteps: Math.max(16, states.length * 4),
    states,
    events: [...eventMap.values()].sort((a, b) =>
      compareUtf16(a.event_type, b.event_type)
    ),
    guards,
    transitions,
  };
}

/**
 * Stage 4 (plus Routes & Identity lifting) —
 * Verifies policy totality and lowers IRExperiencePolicy into S05 SymbolicVetoInvariant +
 * StructuralCausalModel, and lowers IRWorkflow into S03 model-checked StatechartSpec +
 * in-flight FSM instances.
 */
export function runStage4Lower(params: {
  bundle: IRBundle;
  liftPolicy: LiftPolicy;
  brlcCtx: InferredBrlcContext;
  validWindow: { valid_from_ns: number; valid_to_ns: number | null };
  canonicalS02ByIrNodeId: ReadonlyMap<string, string>;
  quarantinedIrIds: ReadonlySet<string>;
  fsmEngine: FsmEngine;
  neuroSymbolicEngine: NeuroSymbolicEngine;
  s03CapToken: CapabilityToken;
  s05CapToken: CapabilityToken;
  authorPrincipal: PrincipalId;
  evalTimeNs: number;
}): Stage4LowerResult {
  const {
    bundle,
    liftPolicy,
    brlcCtx,
    validWindow,
    canonicalS02ByIrNodeId,
    quarantinedIrIds,
    fsmEngine,
    neuroSymbolicEngine,
    s03CapToken,
    s05CapToken,
    authorPrincipal,
    evalTimeNs,
  } = params;

  const pendingNodes: PendingNodeAssertion[] = [];
  const pendingEdges: PendingEdgeAssertion[] = [];
  const loweredPolicies: LoweredPolicyRef[] = [];
  const loweredMachineReceipts: VerifiedSpecReceipt[] = [];
  const workflowQuarantinedEffects: QuarantinedEffect[] = [];
  const droppedItems: DroppedStage4Item[] = [];
  const extraReverseLinks = new Map<
    string,
    {
      irNodeIds: string[];
      relatedEdgeIds: string[];
      loweredMachineIds?: string[];
      loweredPolicyIds?: string[];
    }
  >();

  const addReverseLink = (
    s02NodeId: string,
    irNodeId: string,
    opts?: { edgeId?: string; machineId?: string; policyId?: string }
  ) => {
    let entry = extraReverseLinks.get(s02NodeId);
    if (!entry) {
      entry = {
        irNodeIds: [],
        relatedEdgeIds: [],
        loweredMachineIds: [],
        loweredPolicyIds: [],
      };
      extraReverseLinks.set(s02NodeId, entry);
    }
    if (!entry.irNodeIds.includes(irNodeId)) entry.irNodeIds.push(irNodeId);
    if (opts?.edgeId && !entry.relatedEdgeIds.includes(opts.edgeId)) {
      entry.relatedEdgeIds.push(opts.edgeId);
    }
    if (opts?.machineId && !entry.loweredMachineIds!.includes(opts.machineId)) {
      entry.loweredMachineIds!.push(opts.machineId);
    }
    if (opts?.policyId && !entry.loweredPolicyIds!.includes(opts.policyId)) {
      entry.loweredPolicyIds!.push(opts.policyId);
    }
  };

  // Domain 5: Routes & HostBindings
  if (bundle.routes.table_id) {
    if (isPolicyDropped(bundle.routes.table_id, 'routes', liftPolicy.drop_policy_rules)) {
      droppedItems.push({
        ir_node_id: bundle.routes.table_id,
        ir_domain: 'routes',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[bundle.routes.table_id],
          { ir_node_id: bundle.routes.table_id, bundle_hash: bundle.bundle_hash }
        ),
      });
    } else {
      const tableNodeId = makeS02NodeId('route-table', bundle.routes.table_id);
      pendingNodes.push({
        node: {
          node_id: tableNodeId,
          node_kind: 'RouteTable',
          payload: toCanonicalValue({
            ir_node_id: bundle.routes.table_id,
            host_bindings: bundle.routes.host_bindings,
            entry_count: bundle.routes.entries.length,
            unknown_fields: bundle.routes.unknown_fields,
          }) as CanonicalMap,
        },
        coord: brlcCtx.defaultCoord,
        irNodeIds: [bundle.routes.table_id],
        irDomain: 'routes',
      });
    }
  }

  const sortedRoutes = [...bundle.routes.entries].sort((a, b) =>
    compareUtf16(a.route_id, b.route_id)
  );
  for (const route of sortedRoutes) {
    if (isPolicyDropped(route.route_id, 'routes', liftPolicy.drop_policy_rules)) {
      droppedItems.push({
        ir_node_id: route.route_id,
        ir_domain: 'routes',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[route.route_id],
          { ir_node_id: route.route_id, bundle_hash: bundle.bundle_hash }
        ),
      });
      continue;
    }

    const rCoord = brlcCtx.routeCoords.get(route.route_id) ?? brlcCtx.defaultCoord;
    const routeNodeId = makeS02NodeId('route', route.route_id);
    pendingNodes.push({
      node: {
        node_id: routeNodeId,
        node_kind: 'RouteEntry',
        payload: toCanonicalValue({
          ir_node_id: route.route_id,
          host_pattern: route.host_pattern,
          path_pattern: route.path_pattern,
          query_matchers: route.query_matchers,
          locale: route.locale,
          precedence_rank: route.precedence_rank,
          specificity_tuple: route.specificity_tuple,
          disposition: route.disposition,
          target_entity_id: route.target_entity_id,
          redirect_target_url: route.redirect_target_url,
          status_code: route.status_code,
          canonical_url: route.canonical_url,
          hreflang_alternates: route.hreflang_alternates,
          preserve_query_string: route.preserve_query_string,
        }) as CanonicalMap,
      },
      coord: rCoord,
      irNodeIds: [route.route_id],
      irDomain: 'routes',
    });

    if (route.target_entity_id) {
      const targetS02NodeId = canonicalS02ByIrNodeId.get(route.target_entity_id);
      if (targetS02NodeId) {
        const routeEdgeId = makeS02EdgeId('route-target', {
          routeNodeId,
          targetS02NodeId,
        });
        pendingEdges.push({
          edge: {
            edge_id: routeEdgeId,
            edge_kind: 'RouteTargetEdge',
            participants: {
              route: [{ node_id: routeNodeId, pinned_assertion_id: null }],
              target: [{ node_id: targetS02NodeId, pinned_assertion_id: null }],
            },
            attributes: toCanonicalValue({
              precedence_rank: route.precedence_rank,
              disposition: route.disposition,
            }) as CanonicalMap,
          },
          coord: rCoord,
          relatedS02NodeIds: [routeNodeId, targetS02NodeId],
        });
        addReverseLink(routeNodeId, route.route_id, { edgeId: routeEdgeId });
        addReverseLink(targetS02NodeId, route.target_entity_id, { edgeId: routeEdgeId });
      }
    }
  }

  // Domain 7: IRIdentityPolicy lifting
  const identityByRoleOrId = new Map<string, IRIdentityPolicy>();
  const sortedIdentities = [...bundle.identity_policies].sort((a, b) =>
    compareUtf16(a.policy_id, b.policy_id)
  );
  for (const idPol of sortedIdentities) {
    identityByRoleOrId.set(idPol.policy_id, idPol);
    identityByRoleOrId.set(idPol.external_role_name, idPol);

    if (isPolicyDropped(idPol.policy_id, 'identity_policies', liftPolicy.drop_policy_rules)) {
      droppedItems.push({
        ir_node_id: idPol.policy_id,
        ir_domain: 'identity_policies',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[idPol.policy_id],
          { ir_node_id: idPol.policy_id, bundle_hash: bundle.bundle_hash }
        ),
      });
      continue;
    }

    const idNodeId = makeS02NodeId('identity-policy', idPol.policy_id);
    // Preserve explicit deny precedence over allow
    const orderedRules = [...idPol.abac_rules].sort((a, b) => {
      if (a.effect === b.effect) return compareUtf16(a.resource_selector, b.resource_selector);
      return a.effect === 'deny' ? -1 : 1;
    });
    pendingNodes.push({
      node: {
        node_id: idNodeId,
        node_kind: 'IdentityPolicy',
        payload: toCanonicalValue({
          ir_node_id: idPol.policy_id,
          subject_kind: idPol.subject_kind,
          external_role_name: idPol.external_role_name,
          oidc_mapping: idPol.oidc_mapping,
          abac_rules: orderedRules,
          privilege_scope_summary: idPol.privilege_scope_summary,
          unknown_fields: idPol.unknown_fields,
        }) as CanonicalMap,
      },
      coord: brlcCtx.defaultCoord,
      irNodeIds: [idPol.policy_id],
      irDomain: 'identity_policies',
    });
  }

  // Domain 3: IRExperiencePolicy -> S05 SymbolicVetoInvariant + StructuralCausalModel
  const sortedPolicies = [...bundle.experience_policies].sort((a, b) =>
    compareUtf16(a.policy_id, b.policy_id)
  );
  for (const policy of sortedPolicies) {
    if (isPolicyDropped(policy.policy_id, 'experience_policies', liftPolicy.drop_policy_rules)) {
      droppedItems.push({
        ir_node_id: policy.policy_id,
        ir_domain: 'experience_policies',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[policy.policy_id],
          { ir_node_id: policy.policy_id, bundle_hash: bundle.bundle_hash }
        ),
      });
      continue;
    }

    validateExperienceAction(policy.default_action, policy.policy_id);
    const collectedPredicates: IRPredicate[] = [];
    const collectedActions: ExperienceAction[] = [];
    verifyDecisionTreeTotality(
      policy.decision_tree,
      policy.policy_id,
      new Set(),
      collectedPredicates,
      collectedActions
    );

    const scopeCoord: LatticeCoord =
      brlcCtx.entityCoords.get(policy.target_scope.target_node_id) ?? brlcCtx.defaultCoord;

    const symbolicGateRuleIds: string[] = [];
    if (collectedPredicates.length === 0) {
      const invId = `inv-${policy.policy_id}-default`;
      const invariant: SymbolicVetoInvariant = {
        invariant_id: invId,
        dialect: 'CONJUNCTIVE_PREDICATE',
        rule_ast: toCanonicalValue({
          op: 'AND',
          clauses: [{ field: 'action_kind', comparator: 'NEQ', value: '__NEVER__' }],
        }) as CanonicalMap,
        lattice_scope: ALL_LATTICE_SCOPE,
        hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
        max_solver_steps: 64,
      };
      neuroSymbolicEngine.RegisterSymbolicInvariant({
        invariant,
        author_principal: authorPrincipal,
        eval_time_ns: evalTimeNs,
        cap_token: s05CapToken,
      });
      symbolicGateRuleIds.push(invId);
    } else {
      for (let idx = 0; idx < collectedPredicates.length; idx++) {
        const pred = collectedPredicates[idx]!;
        const invId = `inv-${policy.policy_id}-${idx}`;
        const invariant: SymbolicVetoInvariant = {
          invariant_id: invId,
          dialect: 'CONJUNCTIVE_PREDICATE',
          rule_ast: irPredicateToSymbolicAst(pred),
          lattice_scope: buildRequiredLatticeScopeFromCoord(scopeCoord, null),
          hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
          max_solver_steps: 256,
        };
        neuroSymbolicEngine.RegisterSymbolicInvariant({
          invariant,
          author_principal: authorPrincipal,
          eval_time_ns: evalTimeNs,
          cap_token: s05CapToken,
        });
        symbolicGateRuleIds.push(invId);
      }
    }

    const causalPolicyId = `causal-${policy.policy_id}`;
    const causalModelBody = {
      model_id: causalPolicyId,
      semver: '1.0.0',
      variables: [
        {
          var_name: 'brlc_context',
          role: 'CONFOUNDER' as const,
          domain_kind: 'CATEGORICAL' as const,
          parent_vars: [],
        },
        {
          var_name: 'experience_variant',
          role: 'TREATMENT' as const,
          domain_kind: 'CATEGORICAL' as const,
          parent_vars: ['brlc_context'],
        },
        {
          var_name: 'conversion_outcome',
          role: 'OUTCOME' as const,
          domain_kind: 'CONTINUOUS_MILLI' as const,
          parent_vars: ['brlc_context', 'experience_variant'],
        },
      ],
      treatment_var: 'experience_variant',
      outcome_var: 'conversion_outcome',
      min_propensity_milli: 50,
    };
    const causalModel: StructuralCausalModel = {
      ...causalModelBody,
      model_digest: computeLiftDigest(causalModelBody, 'node'),
    };
    const causalCheck = neuroSymbolicEngine.ValidateCausalModel(causalModel);
    if (!causalCheck.acyclic) {
      throwLiftError(
        'E_LIFT_POLICY_TOTALITY_VIOLATION',
        `Lowered StructuralCausalModel "${causalPolicyId}" failed acyclicity validation`
      );
    }

    const policyDigest = computeLiftDigest(
      {
        ir_policy_id: policy.policy_id,
        symbolic_gate_rule_ids: symbolicGateRuleIds,
        causal_policy_id: causalPolicyId,
        causal_model_digest: causalModel.model_digest,
        default_action: policy.default_action,
      },
      'proof-node'
    );

    loweredPolicies.push({
      ir_policy_id: policy.policy_id,
      symbolic_gate_rule_ids: symbolicGateRuleIds,
      causal_policy_id: causalPolicyId,
      policy_digest: policyDigest,
    });

    const polNodeId = makeS02NodeId('experience-policy', policy.policy_id);
    pendingNodes.push({
      node: {
        node_id: polNodeId,
        node_kind: 'LoweredPolicy',
        payload: toCanonicalValue({
          ir_node_id: policy.policy_id,
          target_scope: policy.target_scope,
          evaluation_mode: policy.evaluation_mode,
          symbolic_gate_rule_ids: symbolicGateRuleIds,
          causal_policy_id: causalPolicyId,
          causal_model: causalModel,
          default_action: policy.default_action,
          policy_digest: policyDigest,
          unknown_fields: policy.unknown_fields,
        }) as CanonicalMap,
      },
      coord: scopeCoord,
      irNodeIds: [policy.policy_id],
      irDomain: 'experience_policies',
      loweredPolicyIds: [policy.policy_id, causalPolicyId, ...symbolicGateRuleIds],
    });
  }

  // Domain 4: IRWorkflow -> S03 StatechartSpec + Model Check + Register + InFlight Instances
  const knownSideEffectIds = new Set(bundle.side_effects.map((se) => se.effect_id));
  const sortedWorkflows = [...bundle.workflows].sort((a, b) =>
    compareUtf16(a.workflow_id, b.workflow_id)
  );

  for (const wf of sortedWorkflows) {
    if (isPolicyDropped(wf.workflow_id, 'workflows', liftPolicy.drop_policy_rules)) {
      droppedItems.push({
        ir_node_id: wf.workflow_id,
        ir_domain: 'workflows',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[wf.workflow_id],
          { ir_node_id: wf.workflow_id, bundle_hash: bundle.bundle_hash }
        ),
      });
      continue;
    }

    // Quarantine unmappable workflow actions referencing quarantined or unknown side effects
    for (const tr of wf.transitions) {
      for (const seRef of tr.side_effect_refs) {
        if (quarantinedIrIds.has(seRef) || (!knownSideEffectIds.has(seRef) && seRef.startsWith('opaque:'))) {
          const { quarantined, artifactNode } = createQuarantinedEffectArtifact({
            irNodeId: wf.workflow_id,
            reason: 'UNMAPPABLE_WORKFLOW_ACTION',
            fragment: null,
            sourceProvenance: bundle.provenance_index[wf.workflow_id],
            bundleHash: bundle.bundle_hash,
            coord: brlcCtx.defaultCoord,
            extraIoContract: {
              transition_id: tr.transition_id,
              side_effect_ref: seRef,
            },
          });
          workflowQuarantinedEffects.push(quarantined);
          pendingNodes.push({
            ...artifactNode,
            irDomain: 'workflows',
          });
        }
      }
    }

    const spec = convertWorkflowToStatechart({
      workflow: wf,
      liftPolicy,
      identityByRoleOrId,
      forceCycleRepair: false,
    });

    const mcReport = fsmEngine.VerifyStatechartModel(spec);
    if (!mcReport.passed) {
      const reasons = mcReport.violations
        .map((v) => `${v.error_code}: ${v.description}`)
        .join('; ');
      throwLiftError(
        'E_LIFT_WORKFLOW_MODEL_CHECK_FAILED',
        `Workflow "${wf.workflow_id}" (${spec.machine_id}) failed S03 static model check: ${reasons}`
      );
    }

    let receipt: VerifiedSpecReceipt;
    try {
      receipt = fsmEngine.RegisterStateMachine({
        spec,
        max_states_checked: 65_536,
        eval_time_ns: evalTimeNs,
        cap_token: s03CapToken,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      throwLiftError(
        'E_LIFT_WORKFLOW_MODEL_CHECK_FAILED',
        `Workflow "${wf.workflow_id}" failed S03 RegisterStateMachine: ${message}`
      );
    }

    loweredMachineReceipts.push(receipt);

    const wfNodeId = makeS02NodeId('workflow', wf.workflow_id);
    pendingNodes.push({
      node: {
        node_id: wfNodeId,
        node_kind: 'WorkflowMachine',
        payload: toCanonicalValue({
          ir_node_id: wf.workflow_id,
          name: wf.name,
          machine_id: spec.machine_id,
          spec_digest: receipt.spec_digest,
          initial_state_id: wf.initial_state_id,
          state_count: wf.states.length,
          transition_count: wf.transitions.length,
          in_flight_count: wf.in_flight_instances.length,
          unknown_fields: wf.unknown_fields,
        }) as CanonicalMap,
      },
      coord: brlcCtx.defaultCoord,
      irNodeIds: [wf.workflow_id],
      irDomain: 'workflows',
      loweredMachineIds: [spec.machine_id],
    });

    const sortedInFlight = [...wf.in_flight_instances].sort((a, b) =>
      compareUtf16(a.instance_id, b.instance_id)
    );
    for (const snap of sortedInFlight) {
      const instCoord =
        brlcCtx.entityCoords.get(snap.target_entity_id) ?? brlcCtx.defaultCoord;
      const subjectDigest = convertIrDigestToContentDigest(snap.payload_digest, 'node');
      try {
        fsmEngine.InstantiateMachine({
          instance_id: snap.instance_id,
          machine_id: spec.machine_id,
          spec_digest: receipt.spec_digest,
          subject_entity_id: snap.target_entity_id,
          subject_digest: subjectDigest,
          lattice_coord: instCoord,
          valid_window: validWindow,
          required_quorum_m: snap.pending_approvals > 0 ? snap.pending_approvals : null,
          eval_time_ns: evalTimeNs,
          cap_token: s03CapToken,
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        throwLiftError(
          'E_LIFT_WORKFLOW_MODEL_CHECK_FAILED',
          `In-flight workflow snapshot "${snap.instance_id}" failed S03 InstantiateMachine: ${message}`
        );
      }

      const snapNodeId = makeS02NodeId('workflow-snapshot', {
        workflowId: wf.workflow_id,
        instanceId: snap.instance_id,
      });
      pendingNodes.push({
        node: {
          node_id: snapNodeId,
          node_kind: 'InFlightWorkflowSnapshot',
          payload: toCanonicalValue({
            workflow_id: wf.workflow_id,
            machine_id: spec.machine_id,
            instance_id: snap.instance_id,
            target_entity_id: snap.target_entity_id,
            entity_revision: snap.entity_revision,
            current_state_id: snap.current_state_id,
            entered_at: snap.entered_at,
            assigned_principal_refs: snap.assigned_principal_refs,
            pending_approvals: snap.pending_approvals,
            payload_digest: snap.payload_digest,
          }) as CanonicalMap,
        },
        coord: instCoord,
        irNodeIds: [wf.workflow_id],
        irDomain: 'workflows',
        loweredMachineIds: [spec.machine_id],
      });

      const snapEdgeId = makeS02EdgeId('workflow-instance', {
        wfNodeId,
        snapNodeId,
      });
      pendingEdges.push({
        edge: {
          edge_id: snapEdgeId,
          edge_kind: 'WorkflowInstanceEdge',
          participants: {
            machine: [{ node_id: wfNodeId, pinned_assertion_id: null }],
            instance: [{ node_id: snapNodeId, pinned_assertion_id: null }],
          },
          attributes: toCanonicalValue({
            instance_id: snap.instance_id,
            current_state_id: snap.current_state_id,
            pending_approvals: snap.pending_approvals,
          }) as CanonicalMap,
        },
        coord: instCoord,
        relatedS02NodeIds: [wfNodeId, snapNodeId],
      });
      addReverseLink(wfNodeId, wf.workflow_id, {
        edgeId: snapEdgeId,
        machineId: spec.machine_id,
      });
      addReverseLink(snapNodeId, wf.workflow_id, {
        edgeId: snapEdgeId,
        machineId: spec.machine_id,
      });
    }
  }

  return {
    pendingNodes,
    pendingEdges,
    loweredPolicies,
    loweredMachineReceipts,
    workflowQuarantinedEffects,
    droppedItems,
    extraReverseLinks,
  };
}
