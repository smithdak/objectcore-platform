import {
  AttenuateCapability,
  NON_DELEGABLE_L0_CAPABILITIES,
  VerifyCapability,
  isNormalizedNodePrefixCoveredBy,
  normalizeNodePrefix,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import type { ContractExecutionContext, ProvisionTenantWorkspaceInput, LaunchTenantCutoverInput, TenantMigrationWorkspace } from '@objectcore/company-contracts';
import { formatContentDigestUrn } from '@objectcore/crypto-proofs';
import type {
  CapabilityToken,
  CapabilityVerificationResult,
  LatticeScopeDescriptor,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import { deepClone } from './canonical.js';
import {
  CUTOVER_DELEGATED_LIFECYCLE_CAPABILITIES,
  CUTOVER_EXECUTION_CAPABILITIES,
  throwDeliveryError,
} from './types.js';

const TENANT_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;

/**
 * Validates that tenant_id is non-empty and delimiter-safe (zero slashes, '..', or control chars).
 */
export function validateTenantId(tenantId: unknown): asserts tenantId is string {
  if (
    typeof tenantId !== 'string' ||
    tenantId.length === 0 ||
    tenantId === '.' ||
    tenantId === '..' ||
    tenantId.includes('..') ||
    !TENANT_ID_REGEX.test(tenantId)
  ) {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      `Invalid tenant_id "${String(tenantId)}": must be non-empty and delimiter-safe`
    );
  }
}

/**
 * Enforces INV-DELIV-001 on S01::ResourceScopeDescriptor:
 * - tenant_ids must be EXACT_SET containing strictly [tenant_id]
 * - node_prefixes must be non-empty and every prefix must stay strictly confined within /tenants/<tenant_id>/
 */
export function validateTenantResourceScope(
  tenantId: string,
  resourceScope: ResourceScopeDescriptor | null | undefined
): string[] {
  validateTenantId(tenantId);
  if (!resourceScope || typeof resourceScope !== 'object') {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      'Missing ResourceScopeDescriptor for tenant workspace'
    );
  }
  if (
    resourceScope.tenant_ids?.mode !== 'EXACT_SET' ||
    !Array.isArray(resourceScope.tenant_ids.values) ||
    resourceScope.tenant_ids.values.length !== 1 ||
    resourceScope.tenant_ids.values[0] !== tenantId
  ) {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      `ResourceScopeDescriptor.tenant_ids must be EXACT_SET ["${tenantId}"]`
    );
  }
  if (!Array.isArray(resourceScope.node_prefixes) || resourceScope.node_prefixes.length === 0) {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      `ResourceScopeDescriptor.node_prefixes must include "/tenants/${tenantId}/"`
    );
  }

  const expectedPrefixNormalized = `/tenants/${tenantId}`;
  const normalizedPrefixes: string[] = [];
  let hasTenantRootPrefix = false;

  for (const rawPrefix of resourceScope.node_prefixes) {
    if (typeof rawPrefix !== 'string' || rawPrefix.trim().length === 0 || rawPrefix.trim() === '*') {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        `Wildcard or empty node_prefix "${String(rawPrefix)}" forbidden in tenant ResourceScopeDescriptor`
      );
    }
    let normalized: string;
    try {
      normalized = normalizeNodePrefix(rawPrefix, 'E_TCB_ATTENUATION_VIOLATION');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwDeliveryError('E_DELIV_TENANT_ISOLATION_VIOLATION', msg);
    }
    if (
      normalized !== expectedPrefixNormalized &&
      !normalized.startsWith(`${expectedPrefixNormalized}/`)
    ) {
      throwDeliveryError(
        'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
        `node_prefix "${rawPrefix}" escapes tenant isolation root "/tenants/${tenantId}/"`
      );
    }
    if (normalized === expectedPrefixNormalized) {
      hasTenantRootPrefix = true;
    }
    normalizedPrefixes.push(normalized);
  }

  if (!hasTenantRootPrefix) {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      `ResourceScopeDescriptor.node_prefixes must contain "/tenants/${tenantId}/"`
    );
  }

  return normalizedPrefixes;
}

/**
 * Validates an existing TenantMigrationWorkspace against INV-DELIV-001 (non-trunk branch,
 * EXACT_SET tenant_ids, /tenants/<tenant_id>/ node_prefixes, and matching token scope).
 */
export function validateTenantWorkspaceIsolation(
  workspace: TenantMigrationWorkspace,
  existingWorkspaces?: Iterable<TenantMigrationWorkspace>
): void {
  if (!workspace || typeof workspace !== 'object') {
    throwDeliveryError('E_DELIV_TENANT_ISOLATION_VIOLATION', 'Missing TenantMigrationWorkspace');
  }
  validateTenantId(workspace.tenant_id);
  if (!workspace.branch || workspace.branch.branch_id === 'trunk') {
    throwDeliveryError(
      'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
      'TenantMigrationWorkspace branch_id cannot be "trunk"'
    );
  }
  const normalizedPrefixes = validateTenantResourceScope(workspace.tenant_id, workspace.resource_scope);
  validateTenantResourceScope(workspace.tenant_id, workspace.tenant_cap_token?.resource_scope);

  if (existingWorkspaces) {
    for (const other of existingWorkspaces) {
      if (other.tenant_id === workspace.tenant_id) {
        continue;
      }
      if (other.branch.branch_id === workspace.branch.branch_id) {
        throwDeliveryError(
          'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
          `Branch "${workspace.branch.branch_id}" collides with tenant "${other.tenant_id}"`
        );
      }
      const otherPrefixes = other.resource_scope.node_prefixes.map((p) =>
        normalizeNodePrefix(p, 'E_TCB_ATTENUATION_VIOLATION')
      );
      for (const p of normalizedPrefixes) {
        for (const op of otherPrefixes) {
          if (isNormalizedNodePrefixCoveredBy(p, op) || isNormalizedNodePrefixCoveredBy(op, p)) {
            throwDeliveryError(
              'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
              `Tenant "${workspace.tenant_id}" prefix "${p}" overlaps tenant "${other.tenant_id}" prefix "${op}"`
            );
          }
        }
      }
    }
  }
}

/**
 * Deterministically constructs the attenuated tenant workspace CapabilityTokenBody
 * so callers can pre-sign it for ProvisionTenantMigrationWorkspace.
 */
export function buildTenantWorkspaceTokenBody(
  input: Pick<
    ProvisionTenantWorkspaceInput,
    | 'engagement_id'
    | 'tenant_id'
    | 'lattice_scope'
    | 'resource_scope'
    | 'parent_cap_chain'
    | 'delegate_principal'
  >,
  options?: {
    tokenId?: string;
    nonce?: string;
    actions?: readonly string[];
  }
): CapabilityTokenBody {
  if (!Array.isArray(input.parent_cap_chain) || input.parent_cap_chain.length === 0) {
    throwDeliveryError(
      'E_DELIV_UNAUTHORIZED_CAPABILITY',
      'ProvisionTenantWorkspaceInput.parent_cap_chain must be non-empty'
    );
  }
  const parent = input.parent_cap_chain[input.parent_cap_chain.length - 1]!;
  const actions = options?.actions
    ? [...options.actions]
    : parent.actions.filter((action) => !NON_DELEGABLE_L0_CAPABILITIES.has(action));

  return {
    token_id: options?.tokenId ?? `tok-tenant-${input.engagement_id}-${input.tenant_id}`,
    issuer: deepClone(parent.subject),
    subject: deepClone(input.delegate_principal),
    actions,
    lattice_scope: deepClone(input.lattice_scope),
    resource_scope: deepClone(input.resource_scope),
    not_before_tx: parent.not_before_tx,
    not_after_tx: parent.not_after_tx,
    not_before_utc_ms: parent.not_before_utc_ms,
    not_after_utc_ms: parent.not_after_utc_ms,
    max_delegation_depth: Math.max(0, Math.min(parent.max_delegation_depth - 1, 7)),
    parent_token_hash: deepClone(parent.token_digest),
    root_quorum_hash: parent.root_quorum_hash ? deepClone(parent.root_quorum_hash) : null,
    revocation_epoch: parent.revocation_epoch,
    nonce: options?.nonce ?? `nonce-tenant-${input.engagement_id}-${input.tenant_id}`,
  };
}

/**
 * Deterministically constructs the 4-action cutover execution CapabilityTokenBody
 * (`[OC-CAP-CUTOVER-INIT, OC-CAP-CUTOVER-ADVANCE, OC-CAP-FSM-INSTANCE-CREATE, OC-CAP-FSM-TRANSITION-EXECUTE]`)
 * attenuated from `workspace.tenant_cap_token` in CertifyAndLaunchTenantCutover.
 */
export function buildCutoverExecutionTokenBody(
  workspace: Pick<
    TenantMigrationWorkspace,
    'engagement_id' | 'tenant_id' | 'lattice_scope' | 'resource_scope' | 'tenant_cap_token'
  >,
  options?: {
    tokenId?: string;
    nonce?: string;
  }
): CapabilityTokenBody {
  const parent = workspace.tenant_cap_token;
  return {
    token_id: options?.tokenId ?? `tok-cutover-${workspace.engagement_id}-${workspace.tenant_id}`,
    issuer: deepClone(parent.subject),
    subject: deepClone(parent.subject),
    actions: [...CUTOVER_EXECUTION_CAPABILITIES],
    lattice_scope: deepClone(workspace.lattice_scope),
    resource_scope: deepClone(workspace.resource_scope),
    not_before_tx: parent.not_before_tx,
    not_after_tx: parent.not_after_tx,
    not_before_utc_ms: parent.not_before_utc_ms,
    not_after_utc_ms: parent.not_after_utc_ms,
    max_delegation_depth: Math.max(0, Math.min(parent.max_delegation_depth - 1, 7)),
    parent_token_hash: deepClone(parent.token_digest),
    root_quorum_hash: parent.root_quorum_hash ? deepClone(parent.root_quorum_hash) : null,
    revocation_epoch: parent.revocation_epoch,
    nonce: options?.nonce ?? `nonce-cutover-${workspace.engagement_id}-${workspace.tenant_id}`,
  };
}

/**
 * Deterministically constructs the delegated cutover lifecycle CapabilityTokenBody
 * covering `[OC-CAP-CUTOVER-SHADOW, OC-CAP-CUTOVER-CDC-SYNC, OC-CAP-CUTOVER-ROLLBACK, OC-CAP-CUTOVER-DECOMMISSION]`.
 */
export function buildCutoverLifecycleTokenBody(
  workspace: Pick<
    TenantMigrationWorkspace,
    'engagement_id' | 'tenant_id' | 'lattice_scope' | 'resource_scope' | 'tenant_cap_token'
  >,
  options?: {
    tokenId?: string;
    nonce?: string;
    actions?: readonly string[];
  }
): CapabilityTokenBody {
  const parent = workspace.tenant_cap_token;
  return {
    token_id:
      options?.tokenId ?? `tok-cutover-lifecycle-${workspace.engagement_id}-${workspace.tenant_id}`,
    issuer: deepClone(parent.subject),
    subject: deepClone(parent.subject),
    actions: options?.actions
      ? [...options.actions]
      : [...CUTOVER_DELEGATED_LIFECYCLE_CAPABILITIES],
    lattice_scope: deepClone(workspace.lattice_scope),
    resource_scope: deepClone(workspace.resource_scope),
    not_before_tx: parent.not_before_tx,
    not_after_tx: parent.not_after_tx,
    not_before_utc_ms: parent.not_before_utc_ms,
    not_after_utc_ms: parent.not_after_utc_ms,
    max_delegation_depth: Math.max(0, Math.min(parent.max_delegation_depth - 1, 7)),
    parent_token_hash: deepClone(parent.token_digest),
    root_quorum_hash: parent.root_quorum_hash ? deepClone(parent.root_quorum_hash) : null,
    revocation_epoch: parent.revocation_epoch,
    nonce: options?.nonce ?? `nonce-cutover-lifecycle-${workspace.engagement_id}-${workspace.tenant_id}`,
  };
}

/**
 * Builds the tenant-isolated ResourceScopeDescriptor passed to S20 CutoverOrchestrator
 * so VerifyCapability enforces tenant_ids == EXACT_SET [tenant_id] and /tenants/<tenant_id>/.
 */
export function buildS20TenantResourceScope(
  workspace: Pick<TenantMigrationWorkspace, 'tenant_id' | 'resource_scope'>
): ResourceScopeDescriptor {
  const subsystemIds =
    workspace.resource_scope.subsystem_ids.mode === 'ALL'
      ? { mode: 'EXACT_SET' as const, values: ['S20'] }
      : {
          mode: 'EXACT_SET' as const,
          values: workspace.resource_scope.subsystem_ids.values.includes('S20')
            ? ['S20']
            : [...workspace.resource_scope.subsystem_ids.values, 'S20'],
        };
  return {
    tenant_ids: { mode: 'EXACT_SET', values: [workspace.tenant_id] },
    subsystem_ids: subsystemIds,
    node_prefixes: [`/tenants/${workspace.tenant_id}/`],
    max_blast_radius_tier: 'LOW',
  };
}

/** Tracks parent -> child CapabilityToken delegation chains indexed by leaf token_digest URN. */
export class TokenChainStore {
  private readonly chainsByDigest = new Map<string, CapabilityToken[]>();

  registerChain(chain: readonly CapabilityToken[]): void {
    if (chain.length === 0) return;
    for (let i = 0; i < chain.length; i++) {
      const token = chain[i]!;
      const urn = formatContentDigestUrn(token.token_digest);
      this.chainsByDigest.set(
        urn,
        chain.slice(0, i + 1).map((t) => deepClone(t))
      );
    }
  }

  registerChild(parentChain: readonly CapabilityToken[], child: CapabilityToken): CapabilityToken[] {
    this.registerChain(parentChain);
    const fullChain = [...parentChain, child].map((t) => deepClone(t));
    this.chainsByDigest.set(formatContentDigestUrn(child.token_digest), fullChain);
    return fullChain;
  }

  resolve(
    token: CapabilityToken,
    externalResolver?: (t: CapabilityToken) => CapabilityToken[]
  ): CapabilityToken[] {
    const urn = formatContentDigestUrn(token.token_digest);
    const known = this.chainsByDigest.get(urn);
    if (known && known.length > 0) {
      return known.map((t) => deepClone(t));
    }
    if (externalResolver) {
      const resolved = externalResolver(token);
      if (resolved.length > 0) {
        return resolved.map((t) => deepClone(t));
      }
    }
    return [deepClone(token)];
  }
}

export function verifyDeliveryAction(params: {
  tokenChain: CapabilityToken[];
  requiredAction: string;
  requiredLatticeScope: LatticeScopeDescriptor;
  requiredResourceScope: ResourceScopeDescriptor;
  rootKeySet: RootKeySet | undefined;
  revocationFrontier: RevocationFrontier | undefined;
  nowTx: number;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
}): CapabilityVerificationResult {
  if (!params.rootKeySet || !params.revocationFrontier) {
    throwDeliveryError(
      'E_DELIV_UNAUTHORIZED_CAPABILITY',
      `RootKeySet and RevocationFrontier are required to verify "${params.requiredAction}"`
    );
  }
  try {
    return VerifyCapability(
      {
        token_chain: params.tokenChain,
        required_action: params.requiredAction,
        required_lattice_scope: params.requiredLatticeScope,
        required_resource_scope: params.requiredResourceScope,
        root_key_set: params.rootKeySet,
        revocation_frontier: params.revocationFrontier,
        now_tx: params.nowTx,
        now_utc_ms: params.nowUtcMs,
      },
      params.ctx
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwDeliveryError(
      'E_DELIV_UNAUTHORIZED_CAPABILITY',
      `Capability "${params.requiredAction}" denied: ${msg}`
    );
  }
}

export function attenuateTenantTokenOrThrow(params: {
  body: CapabilityTokenBody;
  parentChain: CapabilityToken[];
  issuerSignature: ProvisionTenantWorkspaceInput['issuer_signature'];
  rootKeySet: RootKeySet | undefined;
  revocationFrontier: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  errorCode: 'E_DELIV_UNAUTHORIZED_CAPABILITY' | 'E_DELIV_CUTOVER_CAP_PROVISION_FAILED';
  ctx?: ContractExecutionContext;
}): CapabilityToken {
  if (!params.rootKeySet) {
    throwDeliveryError(
      params.errorCode,
      `RootKeySet is required to attenuate CapabilityToken "${params.body.token_id}"`
    );
  }
  try {
    return AttenuateCapability(
      {
        token_id: params.body.token_id,
        parent_chain: params.parentChain,
        child_subject: params.body.subject,
        attenuated_actions: params.body.actions,
        attenuated_lattice_scope: params.body.lattice_scope,
        attenuated_resource_scope: params.body.resource_scope,
        child_not_before_tx: params.body.not_before_tx,
        child_not_after_tx: params.body.not_after_tx,
        child_not_before_utc_ms: params.body.not_before_utc_ms,
        child_not_after_utc_ms: params.body.not_after_utc_ms,
        child_max_delegation_depth: params.body.max_delegation_depth,
        revocation_epoch: params.body.revocation_epoch,
        nonce: params.body.nonce,
        issuer_signature: params.issuerSignature,
        root_key_set: params.rootKeySet,
        revocation_frontier: params.revocationFrontier,
        now_tx: params.nowTx,
        now_utc_ms: params.nowUtcMs,
      },
      params.ctx
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwDeliveryError(
      params.errorCode,
      `Failed to attenuate CapabilityToken "${params.body.token_id}": ${msg}`
    );
  }
}
