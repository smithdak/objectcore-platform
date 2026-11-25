import {
  IdempotencyHint_VARIANTS,
  IRPurityTag_VARIANTS,
  PIIClassification_VARIANTS,
  type ClosureAuditResult,
  type ContractExecutionContext,
  type DanglingExternalRef,
  type IRBundle,
  type IRCompositionNode,
  type IRDecisionTree,
  type IRDigest,
  type IRFieldType,
  type IRNodeId,
  type IRPredicate,
  type IRRouteEntry,
  type IRValidationReport,
  type IRValidationViolation,
  type OpaquePredicate,
  type ValidateIRBundleInput,
} from '@objectcore/ir-contracts';
import {
  assertCanonicalEncoding,
  canonicalizeJsonV1Text,
  compareUtf16,
  ComputeIRBundleHash,
} from './canonical.js';
import { isValidHex64 } from './hash.js';

const PURITY_TAGS = new Set<string>(IRPurityTag_VARIANTS);
const PII_CLASSES = new Set<string>(PIIClassification_VARIANTS);
const IDEMPOTENCY_HINTS = new Set<string>(IdempotencyHint_VARIANTS);
const EXPERIENCE_ACTION_KINDS = new Set<string>([
  'RenderVariant',
  'HideNode',
  'RedirectAction',
  'SetContextAttribute',
  'CompositeAction',
  'NoOp',
]);
const IMPERATIVE_PREDICATE_KINDS = new Set<string>([
  'imperative',
  'eval',
  'script',
  'arbitrary_code',
]);

const RESERVED_CODEC_PREFIX = '__oc_codec_v';
const PHASH_16_REGEX = /^[0-9a-f]{16}$/;
const FOCAL_EPSILON = 1e-12;

// Secret leakage detection patterns
const PEM_KEY_REGEX = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const RAW_TOKEN_REGEX =
  /\b(?:sk_live_[A-Za-z0-9]{10,}|sk_test_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,})/;
const URL_CREDENTIALS_REGEX = /https?:\/\/[^/\s:@]+:[^/\s@]+@/;
const AUTH_HEADER_SECRET_REGEX = /^(?:bearer\s+\S{8,}|basic\s+[A-Za-z0-9+/=]{8,}|.*password=\S+)/i;
const SENSITIVE_KEY_REGEX =
  /^(?:password|passwd|raw_password|client_secret|private_key|secret_key|api_secret|access_token|refresh_token|bearer_token|signing_secret)$/i;
const VAULT_REF_PREFIXES = ['vault://', 'oc:secret:', 'env:', 'kms://', 'secret-ref:'];

function isSafeVaultReference(val: string): boolean {
  const trimmed = val.trim();
  if (trimmed.length === 0) return true;
  return VAULT_REF_PREFIXES.some((prefix) => trimmed.startsWith(prefix));
}

function scanValueForSecretLeak(value: unknown, keyName?: string): string | null {
  if (typeof value === 'string') {
    if (keyName && SENSITIVE_KEY_REGEX.test(keyName) && !isSafeVaultReference(value)) {
      return `Raw credential value found under sensitive key "${keyName}"`;
    }
    if (PEM_KEY_REGEX.test(value)) {
      return 'Raw PEM private key material detected';
    }
    if (RAW_TOKEN_REGEX.test(value)) {
      return 'Raw API token or JWT credential detected';
    }
    if (URL_CREDENTIALS_REGEX.test(value)) {
      return 'Embedded username:password credentials detected in URL';
    }
    if (keyName === 'auth_mode' && AUTH_HEADER_SECRET_REGEX.test(value.trim())) {
      return 'Inline credential material detected in EndpointDescriptor.auth_mode';
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = scanValueForSecretLeak(item);
      if (hit) return hit;
    }
    return null;
  }
  if (value !== null && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const hit = scanValueForSecretLeak(v, k);
      if (hit) return hit;
    }
  }
  return null;
}

interface NodeRefCheck {
  referencing_node_id: IRNodeId;
  referencing_field: string;
  target_id: IRNodeId;
  domain: string;
}

function collectDefinedNodeIds(bundle: IRBundle): Set<IRNodeId> {
  const ids = new Set<IRNodeId>();

  for (const schema of bundle.schemas) {
    ids.add(schema.schema_id);
  }
  for (const entity of bundle.entities) {
    ids.add(entity.entity_id);
  }
  const collectCompNode = (node: IRCompositionNode): void => {
    ids.add(node.node_id);
    for (const child of node.children) {
      collectCompNode(child);
    }
  };
  for (const tree of bundle.compositions) {
    ids.add(tree.tree_id);
    for (const slotNodes of Object.values(tree.root_slots)) {
      for (const node of slotNodes) {
        collectCompNode(node);
      }
    }
  }
  for (const policy of bundle.experience_policies) {
    ids.add(policy.policy_id);
  }
  for (const wf of bundle.workflows) {
    ids.add(wf.workflow_id);
    for (const st of wf.states) {
      ids.add(st.state_id);
    }
    for (const tr of wf.transitions) {
      ids.add(tr.transition_id);
    }
  }
  ids.add(bundle.routes.table_id);
  for (const route of bundle.routes.entries) {
    ids.add(route.route_id);
  }
  for (const asset of bundle.assets) {
    ids.add(asset.asset_id);
  }
  for (const idPolicy of bundle.identity_policies) {
    ids.add(idPolicy.policy_id);
  }
  for (const effect of bundle.side_effects) {
    ids.add(effect.effect_id);
  }

  return ids;
}

function collectNodeReferences(bundle: IRBundle): NodeRefCheck[] {
  const refs: NodeRefCheck[] = [];

  for (const schema of bundle.schemas) {
    for (const parentId of schema.inheritance_parent_ids) {
      refs.push({
        referencing_node_id: schema.schema_id,
        referencing_field: 'inheritance_parent_ids',
        target_id: parentId,
        domain: 'schemas_content',
      });
    }
    for (const mixinId of schema.composition_mixin_ids) {
      refs.push({
        referencing_node_id: schema.schema_id,
        referencing_field: 'composition_mixin_ids',
        target_id: mixinId,
        domain: 'schemas_content',
      });
    }
  }

  for (const entity of bundle.entities) {
    refs.push({
      referencing_node_id: entity.entity_id,
      referencing_field: 'schema_id',
      target_id: entity.schema_id,
      domain: 'schemas_content',
    });
    if (entity.parent_entity_id !== null) {
      refs.push({
        referencing_node_id: entity.entity_id,
        referencing_field: 'parent_entity_id',
        target_id: entity.parent_entity_id,
        domain: 'schemas_content',
      });
    }
  }

  const walkCompNode = (node: IRCompositionNode): void => {
    if (node.component_intent.prop_schema_ref !== null) {
      refs.push({
        referencing_node_id: node.node_id,
        referencing_field: 'component_intent.prop_schema_ref',
        target_id: node.component_intent.prop_schema_ref,
        domain: 'compositions',
      });
    }
    for (const binding of node.data_bindings) {
      if (binding.source_entity_id !== null) {
        refs.push({
          referencing_node_id: node.node_id,
          referencing_field: 'data_bindings.source_entity_id',
          target_id: binding.source_entity_id,
          domain: 'compositions',
        });
      }
    }
    if (node.personalization_policy_ref !== null) {
      refs.push({
        referencing_node_id: node.node_id,
        referencing_field: 'personalization_policy_ref',
        target_id: node.personalization_policy_ref,
        domain: 'compositions',
      });
    }
    for (const child of node.children) {
      walkCompNode(child);
    }
  };

  for (const tree of bundle.compositions) {
    refs.push({
      referencing_node_id: tree.tree_id,
      referencing_field: 'target_entity_id',
      target_id: tree.target_entity_id,
      domain: 'compositions',
    });
    for (const slotNodes of Object.values(tree.root_slots)) {
      for (const node of slotNodes) {
        walkCompNode(node);
      }
    }
  }

  for (const policy of bundle.experience_policies) {
    refs.push({
      referencing_node_id: policy.policy_id,
      referencing_field: 'target_scope.target_node_id',
      target_id: policy.target_scope.target_node_id,
      domain: 'experience_policies',
    });
  }

  for (const wf of bundle.workflows) {
    refs.push({
      referencing_node_id: wf.workflow_id,
      referencing_field: 'initial_state_id',
      target_id: wf.initial_state_id,
      domain: 'workflows',
    });
    for (const st of wf.states) {
      for (const actionId of st.auto_actions) {
        refs.push({
          referencing_node_id: st.state_id,
          referencing_field: 'auto_actions',
          target_id: actionId,
          domain: 'workflows',
        });
      }
    }
    for (const tr of wf.transitions) {
      refs.push({
        referencing_node_id: tr.transition_id,
        referencing_field: 'from_state_id',
        target_id: tr.from_state_id,
        domain: 'workflows',
      });
      refs.push({
        referencing_node_id: tr.transition_id,
        referencing_field: 'to_state_id',
        target_id: tr.to_state_id,
        domain: 'workflows',
      });
      for (const roleId of tr.allowed_role_ids) {
        refs.push({
          referencing_node_id: tr.transition_id,
          referencing_field: 'allowed_role_ids',
          target_id: roleId,
          domain: 'workflows',
        });
      }
      for (const seId of tr.side_effect_refs) {
        refs.push({
          referencing_node_id: tr.transition_id,
          referencing_field: 'side_effect_refs',
          target_id: seId,
          domain: 'workflows',
        });
      }
    }
    for (const inst of wf.in_flight_instances) {
      refs.push({
        referencing_node_id: wf.workflow_id,
        referencing_field: 'in_flight_instances.target_entity_id',
        target_id: inst.target_entity_id,
        domain: 'workflows',
      });
      refs.push({
        referencing_node_id: wf.workflow_id,
        referencing_field: 'in_flight_instances.current_state_id',
        target_id: inst.current_state_id,
        domain: 'workflows',
      });
    }
  }

  for (const host of bundle.routes.host_bindings) {
    if (host.root_entity_id !== null) {
      refs.push({
        referencing_node_id: bundle.routes.table_id,
        referencing_field: 'host_bindings.root_entity_id',
        target_id: host.root_entity_id,
        domain: 'routes',
      });
    }
  }
  for (const entry of bundle.routes.entries) {
    if (entry.target_entity_id !== null) {
      refs.push({
        referencing_node_id: entry.route_id,
        referencing_field: 'target_entity_id',
        target_id: entry.target_entity_id,
        domain: 'routes',
      });
    }
  }

  for (const asset of bundle.assets) {
    for (const edge of asset.usage_edges) {
      refs.push({
        referencing_node_id: asset.asset_id,
        referencing_field: 'usage_edges.source_node_id',
        target_id: edge.source_node_id,
        domain: 'assets',
      });
    }
  }

  return refs;
}

function isDeclaredDangling(ref: NodeRefCheck, danglingRefs: readonly DanglingExternalRef[]): boolean {
  return danglingRefs.some(
    (d) =>
      d.missing_target_id === ref.target_id &&
      (d.referencing_node_id === ref.referencing_node_id || d.referencing_field === ref.referencing_field)
  );
}

/**
 * OC-CTR-IR-001 CheckReferentialClosure:
 * Audits every IRNodeId reference across all 8 domains verifying internal resolution
 * or explicit declaration in dangling_refs.
 */
export function CheckReferentialClosure(
  input: IRBundle,
  _ctx?: ContractExecutionContext
): ClosureAuditResult {
  const defined = collectDefinedNodeIds(input);
  const refs = collectNodeReferences(input);
  const unresolvedSet = new Set<IRNodeId>();

  for (const ref of refs) {
    if (!defined.has(ref.target_id) && !isDeclaredDangling(ref, input.dangling_refs)) {
      unresolvedSet.add(ref.target_id);
    }
  }

  const unresolved_ids = [...unresolvedSet].sort(compareUtf16);
  return {
    closed: unresolved_ids.length === 0,
    unresolved_ids,
    declared_dangling_count: input.dangling_refs.length,
  };
}

function validatePredicateTotality(predicate: IRPredicate, visited: WeakSet<object>): string | null {
  if (typeof predicate !== 'object' || predicate === null) {
    return 'Predicate must be a non-null object';
  }
  if (visited.has(predicate)) {
    return 'Cyclic IRPredicate AST detected';
  }
  visited.add(predicate);

  try {
    const rec = predicate as unknown as Record<string, unknown>;
    if ('predicate_id' in rec || 'fragment_ref' in rec || 'fallback_result' in rec) {
      const opaque = predicate as OpaquePredicate;
      if (typeof opaque.fallback_result !== 'boolean') {
        return `OpaquePredicate "${opaque.predicate_id}" lacks boolean fallback_result`;
      }
      return null;
    }

    const kind = rec.kind;
    if (typeof kind !== 'string') {
      return 'IRPredicate missing kind discriminant';
    }
    if (kind === 'And' || kind === 'Or') {
      const sub = rec.predicates ?? rec.children ?? rec.operands;
      if (Array.isArray(sub)) {
        for (const item of sub) {
          const err = validatePredicateTotality(item as IRPredicate, visited);
          if (err) return err;
        }
        return null;
      }
      if (rec.left !== undefined && rec.right !== undefined) {
        return (
          validatePredicateTotality(rec.left as IRPredicate, visited) ??
          validatePredicateTotality(rec.right as IRPredicate, visited)
        );
      }
      return null;
    }
    if (kind === 'Not') {
      const inner = rec.predicate ?? rec.child ?? rec.operand;
      if (inner !== undefined) {
        return validatePredicateTotality(inner as IRPredicate, visited);
      }
      return null;
    }
    if (
      kind === 'ContextCompare' ||
      kind === 'AudienceSegmentRef' ||
      kind === 'GeoFence' ||
      kind === 'TemporalWindow'
    ) {
      return null;
    }
    return `Unknown IRPredicate kind "${kind}"`;
  } finally {
    visited.delete(predicate);
  }
}

function validateDecisionTreeTotality(tree: IRDecisionTree, visited: WeakSet<object>): string | null {
  if (typeof tree !== 'object' || tree === null) {
    return 'IRDecisionTree node must be a non-null object';
  }
  if (visited.has(tree)) {
    return 'Cyclic IRDecisionTree detected (violates finite termination)';
  }
  visited.add(tree);

  try {
    const rec = tree as unknown as Record<string, unknown>;
    if ('action' in rec && !('on_true' in rec) && !('on_false' in rec)) {
      const action = rec.action as { kind?: unknown } | null | undefined;
      if (!action || typeof action.kind !== 'string' || !EXPERIENCE_ACTION_KINDS.has(action.kind)) {
        return `LeafNode "${String(rec.node_id)}" has invalid ExperienceAction`;
      }
      if (typeof rec.priority !== 'number' || !Number.isFinite(rec.priority)) {
        return `LeafNode "${String(rec.node_id)}" has non-finite priority`;
      }
      return null;
    }

    if ('predicate' in rec && 'on_true' in rec && 'on_false' in rec) {
      if (rec.on_true == null || rec.on_false == null) {
        return `BranchNode "${String(rec.node_id)}" has partial branch (missing on_true or on_false)`;
      }
      const predErr = validatePredicateTotality(rec.predicate as IRPredicate, new WeakSet<object>());
      if (predErr) return predErr;
      const trueErr = validateDecisionTreeTotality(rec.on_true as IRDecisionTree, visited);
      if (trueErr) return trueErr;
      return validateDecisionTreeTotality(rec.on_false as IRDecisionTree, visited);
    }

    return `DecisionTree node "${String(rec.node_id)}" is neither a valid BranchNode nor LeafNode`;
  } finally {
    visited.delete(tree);
  }
}

function validateFieldTypePredicates(fieldType: IRFieldType, visited: WeakSet<object>): string | null {
  if (typeof fieldType !== 'object' || fieldType === null) {
    return 'IRFieldType must be an object';
  }
  if (visited.has(fieldType)) {
    return 'Cyclic IRFieldType detected';
  }
  visited.add(fieldType);
  try {
    if (fieldType.kind === 'Refinement') {
      const predicates = fieldType.predicates;
      if (!Array.isArray(predicates)) {
        return 'RefinementFieldType missing predicates array';
      }
      for (const pred of predicates) {
        const p = pred as { predicate_kind?: unknown; expression?: unknown };
        if (typeof p.predicate_kind !== 'string' || p.predicate_kind.length === 0) {
          return 'IRRefinementPredicate missing predicate_kind';
        }
        if (IMPERATIVE_PREDICATE_KINDS.has(p.predicate_kind.toLowerCase())) {
          return `Non-decidable refinement predicate_kind "${p.predicate_kind}"`;
        }
        if (typeof p.expression !== 'string' || p.expression.length === 0) {
          return 'IRRefinementPredicate missing expression';
        }
      }
      if (fieldType.base && typeof fieldType.base === 'object') {
        return validateFieldTypePredicates(fieldType.base as IRFieldType, visited);
      }
    }
    return null;
  } finally {
    visited.delete(fieldType);
  }
}

function parseRedirectTarget(
  targetUrl: string,
  sourceHostPattern: string
): { host: string; path: string } {
  const trimmed = targetUrl.trim();
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      return { host: parsed.hostname, path: parsed.pathname || '/' };
    } catch {
      return { host: sourceHostPattern, path: trimmed };
    }
  }
  const qIdx = trimmed.indexOf('?');
  const hIdx = trimmed.indexOf('#');
  const cut = Math.min(qIdx === -1 ? trimmed.length : qIdx, hIdx === -1 ? trimmed.length : hIdx);
  const pathOnly = trimmed.slice(0, cut) || '/';
  return { host: sourceHostPattern, path: pathOnly };
}

function hostMatches(pattern: string, targetHost: string): boolean {
  if (pattern === targetHost || pattern === '*') return true;
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1);
    return targetHost.endsWith(suffix) && targetHost.length > suffix.length;
  }
  return false;
}

function detectRedirectCycles(entries: readonly IRRouteEntry[]): IRRouteEntry[] {
  const redirectEntries = entries.filter(
    (e) => e.disposition === 'Redirect3xx' && typeof e.redirect_target_url === 'string'
  );
  if (redirectEntries.length === 0) return [];

  const adj = new Map<string, string[]>();
  const byId = new Map<string, IRRouteEntry>();
  for (const e of redirectEntries) {
    byId.set(e.route_id, e);
    adj.set(e.route_id, []);
  }

  for (const src of redirectEntries) {
    const target = parseRedirectTarget(src.redirect_target_url!, src.host_pattern);
    for (const dst of redirectEntries) {
      if (dst.path_pattern === target.path && hostMatches(dst.host_pattern, target.host)) {
        adj.get(src.route_id)!.push(dst.route_id);
      }
    }
  }

  // 3-color DFS (0 = unvisited, 1 = visiting, 2 = done)
  const color = new Map<string, number>();
  const cycleSources: IRRouteEntry[] = [];

  const dfs = (u: string): boolean => {
    color.set(u, 1);
    for (const v of adj.get(u) ?? []) {
      const c = color.get(v) ?? 0;
      if (c === 1) {
        return true;
      }
      if (c === 0 && dfs(v)) {
        return true;
      }
    }
    color.set(u, 2);
    return false;
  };

  for (const e of redirectEntries) {
    if ((color.get(e.route_id) ?? 0) === 0) {
      if (dfs(e.route_id)) {
        cycleSources.push(e);
      }
    }
  }
  return cycleSources;
}

function checkReservedCodecKeys(
  bag: Record<string, unknown>,
  nodeId: IRNodeId | null,
  domain: string,
  violations: IRValidationViolation[]
): void {
  for (const key of Object.keys(bag)) {
    if (key.startsWith(RESERVED_CODEC_PREFIX)) {
      violations.push({
        error_code: 'E_IR_CANONICAL_ENCODING_FAILED',
        node_id: nodeId,
        domain,
        message: `Unescaped reserved codec key prefix "${RESERVED_CODEC_PREFIX}" in key "${key}"`,
      });
    }
  }
}

/**
 * OC-CTR-IR-001 ValidateIRBundle:
 * Validates structural, cryptographic, purity, decision-tree totality, workflow reachability,
 * route non-ambiguity, asset integrity, and secret-free invariants INV-IR-001 through INV-IR-010.
 */
export function ValidateIRBundle(
  input: ValidateIRBundleInput,
  _ctx?: ContractExecutionContext
): IRValidationReport {
  const { bundle, strict_dangling_blocking } = input;
  const violations: IRValidationViolation[] = [];
  const warnings: string[] = [];

  // 1. Canonical encoding + reserved __oc_codec_v check (INV-IR-002)
  let canonicalValid = true;
  try {
    assertCanonicalEncoding(bundle);
  } catch (err) {
    canonicalValid = false;
    violations.push({
      error_code: 'E_IR_CANONICAL_ENCODING_FAILED',
      node_id: null,
      domain: 'bundle',
      message: err instanceof Error ? err.message : 'Canonical encoding validation failed',
    });
  }

  checkReservedCodecKeys(bundle.unknown_extensions, null, 'bundle', violations);
  for (const s of bundle.schemas) checkReservedCodecKeys(s.unknown_fields, s.schema_id, 'schemas_content', violations);
  for (const e of bundle.entities) checkReservedCodecKeys(e.unknown_fields, e.entity_id, 'schemas_content', violations);
  for (const p of bundle.experience_policies) checkReservedCodecKeys(p.unknown_fields, p.policy_id, 'experience_policies', violations);
  for (const w of bundle.workflows) checkReservedCodecKeys(w.unknown_fields, w.workflow_id, 'workflows', violations);
  checkReservedCodecKeys(bundle.routes.unknown_fields, bundle.routes.table_id, 'routes', violations);
  for (const a of bundle.assets) checkReservedCodecKeys(a.unknown_fields, a.asset_id, 'assets', violations);
  for (const ip of bundle.identity_policies) checkReservedCodecKeys(ip.unknown_fields, ip.policy_id, 'identity_policies', violations);
  for (const se of bundle.side_effects) checkReservedCodecKeys(se.unknown_fields, se.effect_id, 'side_effects', violations);

  // 2. Cryptographic bundle_hash verification (INV-IR-002)
  const hashAlg =
    bundle.bundle_hash?.alg === 'blake3-256' || bundle.bundle_hash?.alg === 'sha2-256'
      ? bundle.bundle_hash.alg
      : 'blake3-256';
  let computedHash: IRDigest = {
    alg: hashAlg,
    domain: 'ir-bundle',
    digest_hex: '0'.repeat(64),
  };

  if (canonicalValid) {
    try {
      computedHash = ComputeIRBundleHash({ alg: hashAlg, bundle });
      if (
        !bundle.bundle_hash ||
        bundle.bundle_hash.domain !== 'ir-bundle' ||
        !isValidHex64(bundle.bundle_hash.digest_hex) ||
        bundle.bundle_hash.digest_hex !== computedHash.digest_hex
      ) {
        violations.push({
          error_code: 'E_IR_DIGEST_MISMATCH',
          node_id: null,
          domain: 'bundle',
          message: `bundle_hash mismatch: expected ${computedHash.digest_hex}, got ${String(bundle.bundle_hash?.digest_hex)}`,
        });
      }
    } catch (err) {
      violations.push({
        error_code: 'E_IR_CANONICAL_ENCODING_FAILED',
        node_id: null,
        domain: 'bundle',
        message: err instanceof Error ? err.message : 'Failed to compute IRBundle hash',
      });
    }
  }

  // 3. Domain 1: Schemas & Content (INV-IR-003)
  for (const schema of bundle.schemas) {
    for (const field of schema.fields) {
      const refErr = validateFieldTypePredicates(field.field_type, new WeakSet<object>());
      if (refErr) {
        violations.push({
          error_code: 'E_IR_CANONICAL_ENCODING_FAILED',
          node_id: schema.schema_id,
          domain: 'schemas_content',
          message: `Field "${field.field_name}": ${refErr}`,
        });
      }
    }
  }

  // 4. Domain 2: Layout Composition Purity (INV-IR-004)
  const validateCompNode = (node: IRCompositionNode): void => {
    checkReservedCodecKeys(node.unknown_fields, node.node_id, 'compositions', violations);
    if (!PURITY_TAGS.has(node.purity)) {
      violations.push({
        error_code: 'E_IR_PURITY_INVARIANT_VIOLATED',
        node_id: node.node_id,
        domain: 'compositions',
        message: `Invalid purity tag "${String(node.purity)}"`,
      });
    } else if (node.purity === 'pure_data' && node.residual_template_ast_or_markup !== null) {
      violations.push({
        error_code: 'E_IR_PURITY_INVARIANT_VIOLATED',
        node_id: node.node_id,
        domain: 'compositions',
        message: 'Node with purity="pure_data" must have residual_template_ast_or_markup == null',
      });
    } else if (
      (node.purity === 'hybrid' || node.purity === 'opaque_imperative') &&
      node.residual_template_ast_or_markup === null
    ) {
      violations.push({
        error_code: 'E_IR_PURITY_INVARIANT_VIOLATED',
        node_id: node.node_id,
        domain: 'compositions',
        message: `Node with purity="${node.purity}" requires non-null residual_template_ast_or_markup`,
      });
    }
    for (const child of node.children) {
      validateCompNode(child);
    }
  };

  for (const tree of bundle.compositions) {
    for (const slotNodes of Object.values(tree.root_slots)) {
      for (const node of slotNodes) {
        validateCompNode(node);
      }
    }
  }

  // 5. Domain 3: Personalization Policy Totality (INV-IR-005)
  for (const policy of bundle.experience_policies) {
    if (
      !policy.default_action ||
      typeof policy.default_action.kind !== 'string' ||
      !EXPERIENCE_ACTION_KINDS.has(policy.default_action.kind)
    ) {
      violations.push({
        error_code: 'E_IR_POLICY_NOT_TOTAL',
        node_id: policy.policy_id,
        domain: 'experience_policies',
        message: 'IRExperiencePolicy lacks valid non-null default_action',
      });
    }
    const treeErr = validateDecisionTreeTotality(policy.decision_tree, new WeakSet<object>());
    if (treeErr) {
      violations.push({
        error_code: 'E_IR_POLICY_NOT_TOTAL',
        node_id: policy.policy_id,
        domain: 'experience_policies',
        message: treeErr,
      });
    }
  }

  // 6. Domain 4: Workflows & Reachability (INV-IR-006)
  for (const wf of bundle.workflows) {
    const stateIds = new Set(wf.states.map((s) => s.state_id));
    if (!stateIds.has(wf.initial_state_id)) {
      violations.push({
        error_code: 'E_IR_WORKFLOW_ORPHAN_STATE',
        node_id: wf.workflow_id,
        domain: 'workflows',
        message: `Workflow "${wf.workflow_id}" references unknown initial_state_id "${wf.initial_state_id}"`,
      });
    }

    const adj = new Map<string, string[]>();
    for (const stId of stateIds) adj.set(stId, []);

    for (const tr of wf.transitions) {
      if (!stateIds.has(tr.from_state_id)) {
        violations.push({
          error_code: 'E_IR_WORKFLOW_ORPHAN_STATE',
          node_id: tr.transition_id,
          domain: 'workflows',
          message: `Transition "${tr.transition_id}" references unknown from_state_id "${tr.from_state_id}"`,
        });
      }
      if (!stateIds.has(tr.to_state_id)) {
        violations.push({
          error_code: 'E_IR_WORKFLOW_ORPHAN_STATE',
          node_id: tr.transition_id,
          domain: 'workflows',
          message: `Transition "${tr.transition_id}" references unknown to_state_id "${tr.to_state_id}"`,
        });
      }
      if (stateIds.has(tr.from_state_id) && stateIds.has(tr.to_state_id)) {
        adj.get(tr.from_state_id)!.push(tr.to_state_id);
      }
      for (const guard of tr.guard_predicates) {
        const gErr = validatePredicateTotality(guard, new WeakSet<object>());
        if (gErr) {
          violations.push({
            error_code: 'E_IR_POLICY_NOT_TOTAL',
            node_id: tr.transition_id,
            domain: 'workflows',
            message: gErr,
          });
        }
      }
    }

    for (const inst of wf.in_flight_instances) {
      if (!stateIds.has(inst.current_state_id)) {
        violations.push({
          error_code: 'E_IR_WORKFLOW_ORPHAN_STATE',
          node_id: wf.workflow_id,
          domain: 'workflows',
          message: `In-flight instance "${inst.instance_id}" references unknown current_state_id "${inst.current_state_id}"`,
        });
      }
    }

    if (stateIds.has(wf.initial_state_id)) {
      const reachable = new Set<string>([wf.initial_state_id]);
      const queue = [wf.initial_state_id];
      while (queue.length > 0) {
        const cur = queue.shift()!;
        for (const next of adj.get(cur) ?? []) {
          if (!reachable.has(next)) {
            reachable.add(next);
            queue.push(next);
          }
        }
      }
      for (const st of wf.states) {
        if (!reachable.has(st.state_id)) {
          violations.push({
            error_code: 'E_IR_WORKFLOW_ORPHAN_STATE',
            node_id: st.state_id,
            domain: 'workflows',
            message: `Workflow state "${st.state_id}" is unreachable from initial_state_id "${wf.initial_state_id}"`,
          });
        }
      }
    }
  }

  // 7. Domain 5: Routing Non-Ambiguity & Cycle-Freedom (INV-IR-007)
  const routeCollisionKeys = new Set<string>();
  for (const entry of bundle.routes.entries) {
    let queryKey = '';
    try {
      queryKey = canonicalizeJsonV1Text(entry.query_matchers);
    } catch {
      queryKey = JSON.stringify(entry.query_matchers);
    }
    const key = `${entry.host_pattern}\0${entry.path_pattern}\0${queryKey}\0${entry.locale ?? ''}\0${entry.precedence_rank}`;
    if (routeCollisionKeys.has(key)) {
      violations.push({
        error_code: 'E_IR_ROUTE_AMBIGUOUS',
        node_id: entry.route_id,
        domain: 'routes',
        message: `Ambiguous equal-rank route entry "${entry.route_id}" colliding on (${entry.host_pattern}, ${entry.path_pattern}, precedence_rank=${entry.precedence_rank})`,
      });
    } else {
      routeCollisionKeys.add(key);
    }
  }
  for (const cycleEntry of detectRedirectCycles(bundle.routes.entries)) {
    violations.push({
      error_code: 'E_IR_ROUTE_REDIRECT_CYCLE',
      node_id: cycleEntry.route_id,
      domain: 'routes',
      message: `Redirect cycle detected involving route "${cycleEntry.route_id}"`,
    });
  }

  // 8. Domain 6: Assets Digest & Focal Bounds (INV-IR-008)
  for (const asset of bundle.assets) {
    const blobDigest = asset.content_blob_ref?.content_digest;
    const shaValid = isValidHex64(asset.sha256_hex);
    const blobHexValid = blobDigest && isValidHex64(blobDigest.digest_hex);
    const shaMatchesBlob =
      blobDigest?.alg !== 'sha2-256' || blobDigest.digest_hex === asset.sha256_hex;
    const lengthValid =
      typeof asset.byte_length === 'number' &&
      asset.byte_length >= 0 &&
      asset.byte_length === asset.content_blob_ref?.byte_length;
    const phashValid = asset.phash_hex === null || PHASH_16_REGEX.test(asset.phash_hex);

    if (!shaValid || !blobHexValid || !shaMatchesBlob || !lengthValid || !phashValid) {
      violations.push({
        error_code: 'E_IR_ASSET_DIGEST_INVALID',
        node_id: asset.asset_id,
        domain: 'assets',
        message: `Asset "${asset.asset_id}" failed sha256_hex, phash_hex, byte_length, or content_blob_ref digest validation`,
      });
    }

    if (asset.focal_rect !== null) {
      const { x_norm, y_norm, width_norm, height_norm } = asset.focal_rect;
      const inBounds =
        Number.isFinite(x_norm) &&
        Number.isFinite(y_norm) &&
        Number.isFinite(width_norm) &&
        Number.isFinite(height_norm) &&
        x_norm >= 0 &&
        x_norm <= 1 &&
        y_norm >= 0 &&
        y_norm <= 1 &&
        width_norm > 0 &&
        width_norm <= 1 &&
        height_norm > 0 &&
        height_norm <= 1 &&
        x_norm + width_norm <= 1 + FOCAL_EPSILON &&
        y_norm + height_norm <= 1 + FOCAL_EPSILON;

      if (!inBounds) {
        violations.push({
          error_code: 'E_IR_FOCAL_RECT_OUT_OF_BOUNDS',
          node_id: asset.asset_id,
          domain: 'assets',
          message: `Asset "${asset.asset_id}" focal_rect falls outside normalized [0,1] bounds`,
        });
      }
    }
  }

  // 9. Domain 7: Identity Policies Secret-Free & Predicate Totality (INV-IR-009)
  for (const idPolicy of bundle.identity_policies) {
    const secretHit = scanValueForSecretLeak(idPolicy);
    if (secretHit) {
      violations.push({
        error_code: 'E_IR_SECRET_LEAK_DETECTED',
        node_id: idPolicy.policy_id,
        domain: 'identity_policies',
        message: secretHit,
      });
    }
    for (const rule of idPolicy.abac_rules) {
      if (rule.condition !== null) {
        const cErr = validatePredicateTotality(rule.condition, new WeakSet<object>());
        if (cErr) {
          violations.push({
            error_code: 'E_IR_POLICY_NOT_TOTAL',
            node_id: idPolicy.policy_id,
            domain: 'identity_policies',
            message: cErr,
          });
        }
      }
    }
  }

  // 10. Domain 8: Side-Effects Secret-Free, PII & Probe Safety (INV-IR-010)
  for (const effect of bundle.side_effects) {
    const secretHit = scanValueForSecretLeak(effect);
    if (secretHit) {
      violations.push({
        error_code: 'E_IR_SECRET_LEAK_DETECTED',
        node_id: effect.effect_id,
        domain: 'side_effects',
        message: secretHit,
      });
    }
    if (!PII_CLASSES.has(effect.pii_classification)) {
      violations.push({
        error_code: 'E_IR_CANONICAL_ENCODING_FAILED',
        node_id: effect.effect_id,
        domain: 'side_effects',
        message: `Invalid pii_classification "${String(effect.pii_classification)}"`,
      });
    }
    if (!IDEMPOTENCY_HINTS.has(effect.idempotency_hint)) {
      violations.push({
        error_code: 'E_IR_CANONICAL_ENCODING_FAILED',
        node_id: effect.effect_id,
        domain: 'side_effects',
        message: `Invalid idempotency_hint "${String(effect.idempotency_hint)}"`,
      });
    }
    if (effect.kind === 'form_submission' && effect.form_schema === null && effect.quarantined_opaque === null) {
      violations.push({
        error_code: 'E_IR_CANONICAL_ENCODING_FAILED',
        node_id: effect.effect_id,
        domain: 'side_effects',
        message: 'form_submission side effect requires form_schema unless quarantined_opaque is set',
      });
    }
    if (effect.kind === 'search_index' && effect.search_schema === null && effect.quarantined_opaque === null) {
      violations.push({
        error_code: 'E_IR_CANONICAL_ENCODING_FAILED',
        node_id: effect.effect_id,
        domain: 'side_effects',
        message: 'search_index side effect requires search_schema unless quarantined_opaque is set',
      });
    }
  }

  // 11. Referential Closure & Dangling Refs (INV-IR-003 .. INV-IR-008)
  const closure = CheckReferentialClosure(bundle);
  for (const unresolvedId of closure.unresolved_ids) {
    violations.push({
      error_code: 'E_IR_DANGLING_REF_UNDECLARED',
      node_id: unresolvedId,
      domain: 'bundle',
      message: `Unresolved IRNodeId "${unresolvedId}" is absent from dangling_refs`,
    });
  }

  for (const dangling of bundle.dangling_refs) {
    if (dangling.severity === 'BLOCKING' || strict_dangling_blocking) {
      violations.push({
        error_code: 'E_IR_DANGLING_REF_UNDECLARED',
        node_id: dangling.referencing_node_id,
        domain: 'bundle',
        message: `Declared dangling reference from "${dangling.referencing_node_id}.${dangling.referencing_field}" to "${dangling.missing_target_id}" (severity=${dangling.severity}, strict_dangling_blocking=${strict_dangling_blocking})`,
      });
    } else {
      warnings.push(
        `Declared WARN dangling reference: ${dangling.referencing_node_id}.${dangling.referencing_field} -> ${dangling.missing_target_id} (${dangling.source_locator_hint})`
      );
    }
  }

  return {
    valid: violations.length === 0,
    bundle_hash: computedHash,
    violations,
    warnings,
  };
}
