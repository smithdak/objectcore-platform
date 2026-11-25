import {
  ComputeBehavioralTraceHash,
  ComputeIRBundleHash,
  compareRouteEntries,
} from '@objectcore/canonical-ir';
import {
  computeCapabilityTokenDigest,
  MAX_DELEGATION_DEPTH,
  NON_DELEGABLE_L0_CAPABILITIES,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import type {
  LaunchTenantCutoverInput,
  ProvisionTenantWorkspaceInput,
} from '@objectcore/company-contracts';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import type { IRBundle, IRDigest } from '@objectcore/ir-contracts';
import { convertIrDigestToContentDigest } from '@objectcore/migration-lifter';
import type {
  AttenuateCapabilityInput,
  CanonicalValueAST,
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
} from '@objectcore/tcb-contracts';
import { CUTOVER_PROVISIONED_ACTIONS, throwDeliveryError } from './types.js';

export function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function deepClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>)) {
    const v = (value as Record<string, unknown>)[key];
    if (v !== undefined) {
      out[key] = deepClone(v);
    }
  }
  return out as T;
}

export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
    return Object.freeze(value);
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    deepFreeze(record[key]);
  }
  return Object.freeze(value);
}

export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number ${String(value)} cannot be canonicalized`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalAst(item === undefined ? null : item));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareUtf16);
    const out: Record<string, CanonicalValueAST> = {};
    for (const k of keys) {
      const v = record[k];
      if (v !== undefined) {
        out[k] = toCanonicalAst(v);
      }
    }
    return out;
  }
  return String(value);
}

export function digestKey(digest: ContentDigest | IRDigest): string {
  return `${digest.alg}:${digest.domain}:${digest.digest_hex}`;
}

export function latticeScopeToCoord(scope: LatticeScopeDescriptor): LatticeCoord {
  const pick = (axis: LatticeScopeDescriptor[keyof LatticeScopeDescriptor]): string => {
    if (axis.mode === 'ALL' || axis.values.length === 0) {
      return '*';
    }
    return axis.values.length === 1 ? axis.values[0] : '*';
  };
  return {
    brand: pick(scope.brand),
    region: pick(scope.region),
    locale: pick(scope.locale),
    channel: pick(scope.channel),
  };
}

/**
 * Computes deterministic child CapabilityToken body and AttenuateCapability params
 * for ProvisionTenantMigrationWorkspace so callers can pre-sign issuer_signature cleanly.
 */
export function buildTenantWorkspaceTokenSpec(input: ProvisionTenantWorkspaceInput): {
  body: CapabilityTokenBody;
  tokenDigest: ContentDigest;
  attenuateInput: Omit<AttenuateCapabilityInput, 'root_key_set'>;
} {
  const parent = input.parent_cap_chain[input.parent_cap_chain.length - 1];
  const attenuatedActions = parent.actions.filter(
    (action) => !NON_DELEGABLE_L0_CAPABILITIES.has(action)
  );
  const childMaxDepth = Math.max(
    0,
    Math.min(parent.max_delegation_depth - 1, MAX_DELEGATION_DEPTH - input.parent_cap_chain.length)
  );
  const revocationEpoch = Math.max(parent.revocation_epoch, input.revocation_frontier.frontier_epoch);
  const tokenId = `tok-deliv-tenant-${input.engagement_id}-${input.tenant_id}`;
  const nonce = `nonce-deliv-tenant-${input.engagement_id}-${input.now_tx}`;

  const body: CapabilityTokenBody = {
    token_id: tokenId,
    issuer: deepClone(parent.subject),
    subject: deepClone(input.delegate_principal),
    actions: [...attenuatedActions],
    lattice_scope: deepClone(input.lattice_scope),
    resource_scope: deepClone(input.resource_scope),
    not_before_tx: parent.not_before_tx,
    not_after_tx: parent.not_after_tx,
    not_before_utc_ms: parent.not_before_utc_ms,
    not_after_utc_ms: parent.not_after_utc_ms,
    max_delegation_depth: childMaxDepth,
    parent_token_hash: deepClone(parent.token_digest),
    root_quorum_hash: deepClone(parent.root_quorum_hash),
    revocation_epoch: revocationEpoch,
    nonce,
  };

  const tokenDigest = computeCapabilityTokenDigest(body, parent.token_digest.alg, 'OC-CANON-JSON-v1');

  const attenuateInput: Omit<AttenuateCapabilityInput, 'root_key_set'> = {
    token_id: tokenId,
    parent_chain: input.parent_cap_chain,
    child_subject: input.delegate_principal,
    attenuated_actions: attenuatedActions,
    attenuated_lattice_scope: input.lattice_scope,
    attenuated_resource_scope: input.resource_scope,
    child_not_before_tx: parent.not_before_tx,
    child_not_after_tx: parent.not_after_tx,
    child_not_before_utc_ms: parent.not_before_utc_ms,
    child_not_after_utc_ms: parent.not_after_utc_ms,
    child_max_delegation_depth: childMaxDepth,
    revocation_epoch: revocationEpoch,
    nonce,
    issuer_signature: input.issuer_signature,
    revocation_frontier: input.revocation_frontier,
    now_tx: input.now_tx,
    now_utc_ms: input.now_utc_ms,
  };

  return { body, tokenDigest, attenuateInput };
}

/**
 * Computes deterministic child CapabilityToken body and AttenuateCapabilityInput
 * for CertifyAndLaunchTenantCutover's 4-action S20 cutover token.
 */
export function buildCutoverTokenSpec(
  input: Pick<
    LaunchTenantCutoverInput,
    'workspace' | 'issuer_signature' | 'root_key_set' | 'revocation_frontier' | 'now_tx' | 'now_utc_ms'
  >,
  parentChain: CapabilityToken[]
): {
  body: CapabilityTokenBody;
  tokenDigest: ContentDigest;
  attenuateInput: AttenuateCapabilityInput;
} {
  const parent = parentChain[parentChain.length - 1];
  const attenuatedActions = [...CUTOVER_PROVISIONED_ACTIONS];
  const childMaxDepth = Math.max(
    0,
    Math.min(parent.max_delegation_depth - 1, MAX_DELEGATION_DEPTH - parentChain.length)
  );
  const revocationEpoch = Math.max(parent.revocation_epoch, input.revocation_frontier.frontier_epoch);
  const tokenId = `tok-deliv-cutover-${input.workspace.engagement_id}-${input.workspace.tenant_id}`;
  const nonce = `nonce-deliv-cutover-${input.workspace.engagement_id}-${input.now_tx}`;

  const body: CapabilityTokenBody = {
    token_id: tokenId,
    issuer: deepClone(parent.subject),
    subject: deepClone(parent.subject),
    actions: [...attenuatedActions],
    lattice_scope: deepClone(input.workspace.lattice_scope),
    resource_scope: deepClone(input.workspace.resource_scope),
    not_before_tx: parent.not_before_tx,
    not_after_tx: parent.not_after_tx,
    not_before_utc_ms: parent.not_before_utc_ms,
    not_after_utc_ms: parent.not_after_utc_ms,
    max_delegation_depth: childMaxDepth,
    parent_token_hash: deepClone(parent.token_digest),
    root_quorum_hash: deepClone(parent.root_quorum_hash),
    revocation_epoch: revocationEpoch,
    nonce,
  };

  const tokenDigest = computeCapabilityTokenDigest(body, parent.token_digest.alg, 'OC-CANON-JSON-v1');

  const attenuateInput: AttenuateCapabilityInput = {
    token_id: tokenId,
    parent_chain: parentChain,
    child_subject: parent.subject,
    attenuated_actions: attenuatedActions,
    attenuated_lattice_scope: input.workspace.lattice_scope,
    attenuated_resource_scope: input.workspace.resource_scope,
    child_not_before_tx: parent.not_before_tx,
    child_not_after_tx: parent.not_after_tx,
    child_not_before_utc_ms: parent.not_before_utc_ms,
    child_not_after_utc_ms: parent.not_after_utc_ms,
    child_max_delegation_depth: childMaxDepth,
    revocation_epoch: revocationEpoch,
    nonce,
    issuer_signature: input.issuer_signature,
    root_key_set: input.root_key_set,
    revocation_frontier: input.revocation_frontier,
    now_tx: input.now_tx,
    now_utc_ms: input.now_utc_ms,
  };

  return { body, tokenDigest, attenuateInput };
}

/** Merges multiple IRBundle snapshot chunks deterministically and recomputes S10 bundle_hash. */
export function mergeSnapshotBundles(
  bundles: readonly IRBundle[],
  ctx?: ContractExecutionContext
): IRBundle {
  if (bundles.length === 0) {
    throwDeliveryError(
      'E_DELIV_LIFT_TRACE_INCOMPLETE',
      'Adapter snapshot() produced zero IRBundle chunks'
    );
  }
  if (bundles.length === 1) {
    return deepClone(bundles[0]);
  }

  const first = bundles[0];
  const dedupById = <T>(items: readonly T[], getId: (item: T) => string): T[] => {
    const map = new Map<string, T>();
    for (const item of items) {
      map.set(getId(item), deepClone(item));
    }
    return [...map.entries()].sort(([a], [b]) => compareUtf16(a, b)).map(([, v]) => v);
  };

  const schemas = dedupById(
    bundles.flatMap((b) => b.schemas),
    (s) => s.schema_id
  );
  const entities = dedupById(
    bundles.flatMap((b) => b.entities),
    (e) => e.entity_id
  );
  const compositions = dedupById(
    bundles.flatMap((b) => b.compositions),
    (c) => c.tree_id
  );
  const experience_policies = dedupById(
    bundles.flatMap((b) => b.experience_policies),
    (p) => p.policy_id
  );
  const workflows = dedupById(
    bundles.flatMap((b) => b.workflows),
    (w) => w.workflow_id
  );
  const assets = dedupById(
    bundles.flatMap((b) => b.assets),
    (a) => a.asset_id
  );
  const identity_policies = dedupById(
    bundles.flatMap((b) => b.identity_policies),
    (p) => p.policy_id
  );
  const side_effects = dedupById(
    bundles.flatMap((b) => b.side_effects),
    (s) => s.effect_id
  );

  const hostBindings = dedupById(
    bundles.flatMap((b) => b.routes.host_bindings),
    (h) => `${h.host_pattern}:${h.site_key}`
  );
  const routeEntries = dedupById(
    bundles.flatMap((b) => b.routes.entries),
    (r) => r.route_id
  ).sort(compareRouteEntries);

  const provenance_index: IRBundle['provenance_index'] = {};
  for (const b of bundles) {
    for (const [k, v] of Object.entries(b.provenance_index)) {
      provenance_index[k] = deepClone(v);
    }
  }

  const dangling_refs = dedupById(
    bundles.flatMap((b) => b.dangling_refs),
    (d) => `${d.referencing_node_id}:${d.referencing_field}:${d.missing_target_id}`
  );

  const unknown_extensions: IRBundle['unknown_extensions'] = {};
  for (const b of bundles) {
    for (const [k, v] of Object.entries(b.unknown_extensions)) {
      unknown_extensions[k] = deepClone(v);
    }
  }

  const routeUnknownFields: IRBundle['routes']['unknown_fields'] = {};
  for (const b of bundles) {
    for (const [k, v] of Object.entries(b.routes.unknown_fields ?? {})) {
      routeUnknownFields[k] = deepClone(v);
    }
  }

  const merged: IRBundle = {
    bundle_hash: deepClone(first.bundle_hash),
    ir_version: first.ir_version,
    adapter_id: first.adapter_id,
    snapshot_epoch: deepClone(bundles[bundles.length - 1].snapshot_epoch),
    fidelity_tier: first.fidelity_tier,
    schemas,
    entities,
    compositions,
    experience_policies,
    workflows,
    routes: {
      table_id: first.routes.table_id,
      host_bindings: hostBindings,
      entries: routeEntries,
      unknown_fields: routeUnknownFields,
    },
    assets,
    identity_policies,
    side_effects,
    provenance_index,
    dangling_refs,
    unknown_extensions,
  };

  merged.bundle_hash = ComputeIRBundleHash(
    { alg: first.bundle_hash.alg, bundle: merged },
    ctx
  );
  return merged;
}

/**
 * Independently computes (expected_ir_bundle_hash, expected_baseline_hash, expected_r1_branch_commit_hash)
 * from S10 and S12 artifacts without echoing MigrationParityCertificate fields (INV-DELIV-004).
 */
export function computeIndependentTripleHashes(
  input: LaunchTenantCutoverInput,
  ctx?: ContractExecutionContext
): {
  expected_ir_bundle_hash: ContentDigest;
  expected_baseline_hash: IRDigest;
  expected_r1_branch_commit_hash: ContentDigest;
} {
  const certInput = input.generate_cert_input;
  const irAlg = certInput.ir_bundle?.bundle_hash?.alg ?? 'blake3-256';
  const computedIrDigest = ComputeIRBundleHash(
    { alg: irAlg, bundle: certInput.ir_bundle },
    ctx
  );
  const expected_ir_bundle_hash = convertIrDigestToContentDigest(computedIrDigest);
  const expected_baseline_hash = ComputeBehavioralTraceHash(certInput.baseline_bundle, ctx);
  const expected_r1_branch_commit_hash = deepClone(certInput.trace_map.branch_commit_hash);

  return {
    expected_ir_bundle_hash,
    expected_baseline_hash,
    expected_r1_branch_commit_hash,
  };
}
