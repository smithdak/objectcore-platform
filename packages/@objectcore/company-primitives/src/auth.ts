import {
  isExactPrincipalMatch,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import type {
  ConstitutionalPolicyContract,
  ContractExecutionContext,
  PrincipalRole,
  RoleBindingEntry,
} from '@objectcore/company-contracts';
import type {
  CapabilityToken,
  CapabilityVerificationResult,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  CEREMONY_ALLOWED_ROLES,
  DEFAULT_S21_RESOURCE_SCOPE,
  throwGovError,
  type CompanyGovernanceServiceOptions,
} from './types.js';

export interface ResolvedGovernanceTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

/** Resolves trust anchors from explicit operation inputs or service options. */
export function resolveGovernanceTrustAnchors(
  options?: CompanyGovernanceServiceOptions,
  inputRootKeySet?: RootKeySet,
  inputFrontier?: RevocationFrontier,
  inputTrustedVerifiers?: TrustedVerifierRegistry
): ResolvedGovernanceTrustAnchors {
  return {
    rootKeySet:
      inputRootKeySet ??
      (options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet),
    revocationFrontier:
      inputFrontier ??
      (options?.getRevocationFrontier
        ? options.getRevocationFrontier()
        : options?.revocationFrontier),
    committedMerkleRoots: options?.getCommittedMerkleRoots
      ? options.getCommittedMerkleRoots()
      : options?.committedMerkleRoots,
    trustedVerifiers:
      inputTrustedVerifiers ??
      (options?.getTrustedVerifiers
        ? options.getTrustedVerifiers()
        : options?.trustedVerifiers),
  };
}

/** Verifies S01 capability token chain for a governance operation, throwing E_GOV_UNAUTHORIZED_CAPABILITY on failure. */
export function authorizeGovernanceCapability(params: {
  tokenChain: CapabilityToken[];
  requiredAction: string;
  requiredLatticeScope: LatticeScopeDescriptor;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
  options?: CompanyGovernanceServiceOptions;
}): CapabilityVerificationResult {
  const {
    tokenChain,
    requiredAction,
    requiredLatticeScope,
    rootKeySet,
    revocationFrontier,
    nowTx,
    nowUtcMs,
    ctx,
    options,
  } = params;

  const requiredResourceScope: ResourceScopeDescriptor =
    options?.requiredResourceScope ?? DEFAULT_S21_RESOURCE_SCOPE;

  try {
    return VerifyCapability(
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
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwGovError('E_GOV_UNAUTHORIZED_CAPABILITY', msg);
  }
}

/** Finds a RoleBindingEntry in ConstitutionalPolicyContract matching the given PrincipalId. */
export function findRoleBinding(
  policy: ConstitutionalPolicyContract,
  principal: PrincipalId
): RoleBindingEntry | undefined {
  if (!Array.isArray(policy.role_bindings)) {
    return undefined;
  }
  return policy.role_bindings.find((entry) =>
    isExactPrincipalMatch(entry.principal, principal)
  );
}

/** Returns true iff principal is HUMAN_ROOT and holds at least one of the allowed PrincipalRoles. */
export function hasAnyAllowedRole(
  policy: ConstitutionalPolicyContract,
  principal: PrincipalId,
  allowedRoles: readonly PrincipalRole[]
): boolean {
  if (principal.principal_class !== 'HUMAN_ROOT') {
    return false;
  }
  const binding = findRoleBinding(policy, principal);
  if (!binding || binding.principal.principal_class !== 'HUMAN_ROOT') {
    return false;
  }
  return allowedRoles.some((role) => binding.roles.includes(role));
}

/**
 * Validates that principal is HUMAN_ROOT and holds at least one required PrincipalRole,
 * rejecting AUTONOMOUS_AGENT with E_GOV_SELF_ESCALATION_FORBIDDEN (when rejectAgentAsSelfEscalation=true)
 * or E_GOV_INELIGIBLE_ROLE.
 */
export function assertEligibleHumanRole(params: {
  policy: ConstitutionalPolicyContract;
  principal: PrincipalId;
  allowedRoles: readonly PrincipalRole[];
  contextLabel: string;
  rejectAgentAsSelfEscalation?: boolean;
}): void {
  const {
    policy,
    principal,
    allowedRoles,
    contextLabel,
    rejectAgentAsSelfEscalation = false,
  } = params;

  if (!principal || typeof principal !== 'object') {
    throwGovError('E_GOV_INELIGIBLE_ROLE', `Missing principal for ${contextLabel}`);
  }

  if (principal.principal_class === 'AUTONOMOUS_AGENT') {
    if (rejectAgentAsSelfEscalation) {
      throwGovError(
        'E_GOV_SELF_ESCALATION_FORBIDDEN',
        `AUTONOMOUS_AGENT "${principal.id}" is forbidden from ${contextLabel}`
      );
    }
    throwGovError(
      'E_GOV_INELIGIBLE_ROLE',
      `AUTONOMOUS_AGENT "${principal.id}" does not hold HUMAN_ROOT role for ${contextLabel}`
    );
  }

  if (principal.principal_class !== 'HUMAN_ROOT') {
    throwGovError(
      'E_GOV_INELIGIBLE_ROLE',
      `Principal "${principal.id}" (${principal.principal_class}) is not HUMAN_ROOT for ${contextLabel}`
    );
  }

  if (!hasAnyAllowedRole(policy, principal, allowedRoles)) {
    throwGovError(
      'E_GOV_INELIGIBLE_ROLE',
      `HUMAN_ROOT principal "${principal.id}" lacks required role [${allowedRoles.join(', ')}] for ${contextLabel}`
    );
  }
}

/** Returns the allowed PrincipalRoles for a given CeremonyKind, throwing E_GOV_INELIGIBLE_ROLE if unsupported. */
export function getAllowedRolesForCeremony(ceremonyKind: string): readonly PrincipalRole[] {
  const roles = (CEREMONY_ALLOWED_ROLES as Record<string, readonly PrincipalRole[] | undefined>)[
    ceremonyKind
  ];
  if (!roles) {
    throwGovError(
      'E_GOV_INELIGIBLE_ROLE',
      `Unsupported ceremony_kind "${String(ceremonyKind)}"`
    );
  }
  return roles;
}
