import {
  normalizeNodePrefix,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import {
  ContractError,
  type TenantMigrationWorkspace,
} from '@objectcore/company-contracts';
import { findPiiViolation } from '@objectcore/memory-ledger';
import type {
  CapabilityToken,
  ContractExecutionContext,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import { deepClone } from './canonical.js';
import {
  throwDeliveryError,
  type DeliveryEngagementRecord,
  type DeliveryTeamAppOptions,
} from './types.js';

const TENANT_ID_REGEX = /^[a-zA-Z0-9._-]+$/;

const FORBIDDEN_PATTERN_KEYS = new Set<string>([
  'tenant_id',
  'tenant_ids',
  'raw_tenant_id',
  'customer_tenant_id',
  'engagement_id',
  'source_url',
  'source_locator',
  'base_endpoint',
  'auth_secret_ref',
  'password',
  'passwd',
  'secret',
  'api_key',
  'apikey',
  'private_key',
  'access_token',
  'refresh_token',
  'client_secret',
  'bearer_token',
  'credentials',
  'authorization',
  'cookie',
]);

const URL_PATTERN = /\b(?:https?|wss?|ftp):\/\/\S+/i;
const PRIVATE_KEY_PATTERN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const BEARER_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/-]{8,}/i;
const SECRET_TOKEN_PATTERN = /\b(?:sk_live_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b/;

export function validateTenantIdFormat(tenantId: unknown): asserts tenantId is string {
  if (typeof tenantId !== 'string' || tenantId.length === 0 || !TENANT_ID_REGEX.test(tenantId)) {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      `Invalid tenant_id "${String(tenantId)}"; must be non-empty alphanumeric/._- identifier`
    );
  }
  if (tenantId === '.' || tenantId === '..') {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      `Invalid tenant_id "${tenantId}"; path traversal segments forbidden`
    );
  }
}

/**
 * Enforces INV-DELIV-001:
 * - Non-empty EXACT_SET tenant_ids matching exactly [tenantId]
 * - Delimiter-safe /tenants/<tenantId>/ node_prefixes
 */
export function enforceTenantResourceScopeIsolation(
  tenantId: string,
  resourceScope: ResourceScopeDescriptor | null | undefined
): void {
  validateTenantIdFormat(tenantId);

  if (!resourceScope || typeof resourceScope !== 'object') {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      'Missing ResourceScopeDescriptor for tenant isolation'
    );
  }

  const tenantAxis = resourceScope.tenant_ids;
  if (!tenantAxis || typeof tenantAxis !== 'object') {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      'Missing ResourceScopeDescriptor.tenant_ids'
    );
  }

  if (tenantAxis.mode === 'ALL') {
    throwDeliveryError(
      'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
      `ResourceScopeDescriptor.tenant_ids.mode "ALL" is forbidden for tenant "${tenantId}"`
    );
  }

  if (tenantAxis.mode !== 'EXACT_SET' || !Array.isArray(tenantAxis.values) || tenantAxis.values.length === 0) {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      `ResourceScopeDescriptor.tenant_ids must be a non-empty EXACT_SET for tenant "${tenantId}"`
    );
  }

  for (const val of tenantAxis.values) {
    if (typeof val !== 'string' || val.length === 0) {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        'ResourceScopeDescriptor.tenant_ids.values must contain non-empty strings'
      );
    }
    if (val !== tenantId) {
      throwDeliveryError(
        'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
        `Cross-tenant access blocked: ResourceScopeDescriptor targets "${val}" inside tenant "${tenantId}" workspace`
      );
    }
  }

  if (!Array.isArray(resourceScope.node_prefixes) || resourceScope.node_prefixes.length === 0) {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      `ResourceScopeDescriptor.node_prefixes must be non-empty for tenant "${tenantId}"`
    );
  }

  const expectedRawPrefix = `/tenants/${tenantId}/`;
  const expectedNormalizedPrefix = `/tenants/${tenantId}`;

  for (const rawPrefix of resourceScope.node_prefixes) {
    if (typeof rawPrefix !== 'string' || rawPrefix.length === 0) {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        'ResourceScopeDescriptor.node_prefixes entries must be non-empty strings'
      );
    }

    let normalized: string;
    try {
      normalized = normalizeNodePrefix(rawPrefix, 'E_TCB_CAPABILITY_DENIED');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwDeliveryError('E_DELIV_TENANT_ISOLATION_VIOLATION', msg);
    }

    if (rawPrefix.startsWith('/tenants/') && !rawPrefix.startsWith(expectedRawPrefix)) {
      throwDeliveryError(
        'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
        `Cross-tenant node_prefix "${rawPrefix}" blocked for tenant "${tenantId}"`
      );
    }

    if (
      !rawPrefix.startsWith(expectedRawPrefix) ||
      (normalized !== expectedNormalizedPrefix && !normalized.startsWith(expectedRawPrefix))
    ) {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        `node_prefix "${rawPrefix}" must be delimiter-safe under "${expectedRawPrefix}"`
      );
    }
  }
}

/**
 * Validates TenantMigrationWorkspace cryptographic isolation and branch consistency (INV-DELIV-001).
 */
export function enforceWorkspaceIsolation(
  workspace: TenantMigrationWorkspace | null | undefined,
  existingRecord?: DeliveryEngagementRecord
): asserts workspace is TenantMigrationWorkspace {
  if (!workspace || typeof workspace !== 'object') {
    throwDeliveryError('E_DELIV_TENANT_ISOLATION_VIOLATION', 'Missing TenantMigrationWorkspace');
  }
  if (typeof workspace.engagement_id !== 'string' || workspace.engagement_id.length === 0) {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      'TenantMigrationWorkspace.engagement_id must be non-empty'
    );
  }

  validateTenantIdFormat(workspace.tenant_id);

  if (!workspace.branch || typeof workspace.branch.branch_id !== 'string' || workspace.branch.branch_id.length === 0) {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      'TenantMigrationWorkspace is missing SpeculativeBranch'
    );
  }

  if (workspace.branch.branch_id === 'trunk') {
    throwDeliveryError(
      'E_DELIV_TENANT_ISOLATION_VIOLATION',
      'TenantMigrationWorkspace cannot target "trunk"; isolated speculative branch required'
    );
  }

  enforceTenantResourceScopeIsolation(workspace.tenant_id, workspace.resource_scope);

  if (!workspace.tenant_cap_token || !workspace.tenant_cap_token.resource_scope) {
    throwDeliveryError(
      'E_DELIV_UNAUTHORIZED_CAPABILITY',
      'TenantMigrationWorkspace is missing tenant_cap_token'
    );
  }

  enforceTenantResourceScopeIsolation(workspace.tenant_id, workspace.tenant_cap_token.resource_scope);

  if (existingRecord) {
    if (existingRecord.tenant_id !== workspace.tenant_id) {
      throwDeliveryError(
        'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
        `Engagement "${workspace.engagement_id}" belongs to tenant "${existingRecord.tenant_id}", not "${workspace.tenant_id}"`
      );
    }
    if (existingRecord.workspace.branch.branch_id !== workspace.branch.branch_id) {
      throwDeliveryError(
        'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
        `Engagement "${workspace.engagement_id}" branch "${workspace.branch.branch_id}" mismatches provisioned branch "${existingRecord.workspace.branch.branch_id}"`
      );
    }
  }
}

export function resolveTrustAnchors(
  options: DeliveryTeamAppOptions | undefined,
  inputRootKeySet?: RootKeySet,
  inputRevocationFrontier?: RevocationFrontier,
  fallbackChain?: readonly CapabilityToken[]
): {
  rootKeySet: RootKeySet | undefined;
  revocationFrontier: RevocationFrontier | undefined;
} {
  const rootKeySet =
    inputRootKeySet ??
    (options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet);
  const revocationFrontier =
    inputRevocationFrontier ??
    (options?.getRevocationFrontier
      ? options.getRevocationFrontier()
      : options?.revocationFrontier);

  if (rootKeySet || options?.requireTcbVerification === true) {
    return { rootKeySet, revocationFrontier };
  }

  if (fallbackChain && fallbackChain.length > 0) {
    const firstRoot = fallbackChain.find((t) => t.issuer.principal_class === 'HUMAN_ROOT')?.issuer;
    if (firstRoot) {
      return {
        rootKeySet: {
          root_set_digest: deepClone(firstRoot.trust_anchor_digest),
          active_principals: [deepClone(firstRoot)],
          epoch: 1,
        },
        revocationFrontier,
      };
    }
  }

  return { rootKeySet, revocationFrontier };
}

export function authorizeDeliveryCapability(params: {
  tokenChain: CapabilityToken[];
  requiredAction: string;
  requiredLatticeScope: LatticeScopeDescriptor;
  requiredResourceScope: ResourceScopeDescriptor;
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  options?: DeliveryTeamAppOptions;
  ctx?: ContractExecutionContext;
}): PrincipalId {
  const {
    tokenChain,
    requiredAction,
    requiredLatticeScope,
    requiredResourceScope,
    rootKeySet: explicitRootKeySet,
    revocationFrontier: explicitFrontier,
    nowTx,
    nowUtcMs,
    options,
    ctx,
  } = params;

  if (!Array.isArray(tokenChain) || tokenChain.length === 0) {
    throwDeliveryError(
      'E_DELIV_UNAUTHORIZED_CAPABILITY',
      `Missing CapabilityToken chain for "${requiredAction}"`
    );
  }

  const { rootKeySet, revocationFrontier } = resolveTrustAnchors(
    options,
    explicitRootKeySet,
    explicitFrontier,
    tokenChain
  );

  if (!rootKeySet || !revocationFrontier) {
    if (options?.requireTcbVerification === true) {
      throwDeliveryError(
        'E_DELIV_UNAUTHORIZED_CAPABILITY',
        `RootKeySet and RevocationFrontier are required to verify "${requiredAction}"`
      );
    }
    const leaf = tokenChain[tokenChain.length - 1];
    if (!leaf.actions.includes(requiredAction)) {
      throwDeliveryError(
        'E_DELIV_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken does not authorize "${requiredAction}"`
      );
    }
    if (
      nowTx < leaf.not_before_tx ||
      nowTx > leaf.not_after_tx ||
      nowUtcMs < leaf.not_before_utc_ms ||
      nowUtcMs > leaf.not_after_utc_ms
    ) {
      throwDeliveryError(
        'E_DELIV_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${leaf.token_id}" expired at (${nowTx}, ${nowUtcMs})`
      );
    }
    return leaf.subject;
  }

  try {
    const res = VerifyCapability(
      {
        token_chain: tokenChain,
        required_action: requiredAction,
        required_lattice_scope: requiredLatticeScope,
        required_resource_scope: requiredResourceScope,
        root_key_set: rootKeySet,
        revocation_frontier: revocationFrontier,
        now_tx: nowTx,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );
    return res.leaf_subject;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (err instanceof ContractError) {
      throwDeliveryError('E_DELIV_UNAUTHORIZED_CAPABILITY', msg);
    }
    throwDeliveryError('E_DELIV_UNAUTHORIZED_CAPABILITY', msg);
  }
}

/**
 * Scans a structured payload for PII, tenant identifiers, source URLs, or credentials (INV-DELIV-006).
 * Returns a human-readable violation reason if detected, or null when clean.
 */
export function scanForPiiOrTenantLeak(
  value: unknown,
  forbiddenTenantIds: readonly string[],
  path = 'payload',
  depth = 0
): string | null {
  if (depth > 32) {
    return `Exceeded maximum payload scan depth at ${path}`;
  }

  if (depth === 0) {
    const s08Violation = findPiiViolation(value);
    if (s08Violation) {
      return `S08 PII detector matched: ${s08Violation}`;
    }
  }

  if (value === null || value === undefined) {
    return null;
  }

  if (typeof value === 'string') {
    if (URL_PATTERN.test(value)) {
      return `Source URL detected at ${path}`;
    }
    if (PRIVATE_KEY_PATTERN.test(value) || BEARER_PATTERN.test(value) || SECRET_TOKEN_PATTERN.test(value)) {
      return `Credential or secret token detected at ${path}`;
    }
    for (const tid of forbiddenTenantIds) {
      if (tid.length > 0) {
        if (value === tid || value.includes(`/tenants/${tid}`)) {
          return `Tenant identifier "${tid}" leaked at ${path}`;
        }
      }
    }
    return null;
  }

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = scanForPiiOrTenantLeak(value[i], forbiddenTenantIds, `${path}[${i}]`, depth + 1);
      if (hit) return hit;
    }
    return null;
  }

  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const lower = k.toLowerCase();
      if (FORBIDDEN_PATTERN_KEYS.has(lower) && v !== null && v !== undefined && v !== '') {
        return `Disallowed PII/tenant/credential key "${k}" at ${path}.${k}`;
      }
      const hit = scanForPiiOrTenantLeak(v, forbiddenTenantIds, `${path}.${k}`, depth + 1);
      if (hit) return hit;
    }
  }

  return null;
}
