import { isAxisScopeRefinedBy, isLatticeScopeRefinedBy } from '@objectcore/crypto-proofs';
import {
  BlastRadiusTier_VARIANTS,
  ContractError,
  type AxisScope,
  type BlastRadiusTier,
  type LatticeScopeDescriptor,
  type ResourceScopeDescriptor,
} from '@objectcore/tcb-contracts';
import {
  BLAST_RADIUS_TIER_ORDER,
  CAPABILITY_ACTION_REGEX,
  type TcbErrorCode,
} from './constants.js';

const BLAST_RADIUS_TIERS = new Set<string>(BlastRadiusTier_VARIANTS);

/** Validate a single action string against the OC-CAP-* grammar. */
export function assertValidAction(action: unknown, errorCode: TcbErrorCode): asserts action is string {
  if (typeof action !== 'string' || !CAPABILITY_ACTION_REGEX.test(action)) {
    throw new ContractError(
      errorCode,
      `Invalid capability action "${String(action)}"; expected ^OC-CAP-[A-Z0-9-]+$`
    );
  }
}

/** Validate a non-empty list of OC-CAP-* capability actions. */
export function validateActionList(actions: unknown, errorCode: TcbErrorCode): string[] {
  if (!Array.isArray(actions) || actions.length === 0) {
    throw new ContractError(errorCode, 'Capability actions must be a non-empty array');
  }
  for (const action of actions) {
    assertValidAction(action, errorCode);
  }
  return [...actions];
}

/** Return true iff every action in narrow is present in wide. */
export function isActionsRefinedBy(narrow: readonly string[], wide: readonly string[]): boolean {
  const wideSet = new Set(wide);
  return narrow.every((action) => wideSet.has(action));
}

function assertValidAxisScope(axis: AxisScope | null | undefined, label: string, errorCode: TcbErrorCode): void {
  if (!axis || typeof axis !== 'object') {
    throw new ContractError(errorCode, `Missing AxisScope for ${label}`);
  }
  if (axis.mode === 'ALL') {
    if (!Array.isArray(axis.values)) {
      throw new ContractError(errorCode, `AxisScope ${label} values must be an array`);
    }
    return;
  }
  if (axis.mode === 'EXACT_SET') {
    if (
      !Array.isArray(axis.values) ||
      axis.values.length === 0 ||
      axis.values.some((v) => typeof v !== 'string' || v.length === 0)
    ) {
      throw new ContractError(
        errorCode,
        `AxisScope ${label} with EXACT_SET must contain at least one non-empty string`
      );
    }
    return;
  }
  throw new ContractError(errorCode, `Unsupported AxisScope mode for ${label}: ${String((axis as AxisScope).mode)}`);
}

/** Validate all four axes of a 4D BRLC LatticeScopeDescriptor. */
export function assertValidLatticeScope(
  scope: LatticeScopeDescriptor | null | undefined,
  errorCode: TcbErrorCode
): asserts scope is LatticeScopeDescriptor {
  if (!scope || typeof scope !== 'object') {
    throw new ContractError(errorCode, 'Missing LatticeScopeDescriptor');
  }
  assertValidAxisScope(scope.brand, 'brand', errorCode);
  assertValidAxisScope(scope.region, 'region', errorCode);
  assertValidAxisScope(scope.locale, 'locale', errorCode);
  assertValidAxisScope(scope.channel, 'channel', errorCode);
}

/** Validate lattice scope structure and check narrow ⊑ wide across all 4D BRLC axes. */
export function assertLatticeScopeRefinedBy(
  narrow: LatticeScopeDescriptor,
  wide: LatticeScopeDescriptor,
  errorCode: TcbErrorCode
): void {
  assertValidLatticeScope(narrow, errorCode);
  assertValidLatticeScope(wide, errorCode);
  if (!isLatticeScopeRefinedBy(narrow, wide)) {
    throw new ContractError(
      errorCode,
      'LatticeScopeDescriptor fails semilattice narrowing relative to parent/grant'
    );
  }
}

/**
 * Normalize and strictly validate a canonical ResourceScopeDescriptor node prefix.
 * Accepts "*" or a canonical absolute path starting with "/" with zero empty, ".", or ".." segments,
 * zero "//" sequences, and trailing slash stripped (except root "/").
 */
export function normalizeNodePrefix(prefix: unknown, errorCode: TcbErrorCode): string {
  if (typeof prefix !== 'string' || prefix.length === 0) {
    throw new ContractError(errorCode, 'node_prefixes entries must be non-empty strings');
  }
  if (prefix === '*') {
    return '*';
  }
  if (!prefix.startsWith('/') || prefix.includes('//')) {
    throw new ContractError(errorCode, `Malformed node_prefix "${prefix}"`);
  }
  const stripped = prefix.length > 1 && prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
  if (stripped === '/') {
    return '/';
  }
  const segments = stripped.slice(1).split('/');
  for (const seg of segments) {
    if (seg === '' || seg === '.' || seg === '..') {
      throw new ContractError(errorCode, `Invalid path segment "${seg}" in node_prefix "${prefix}"`);
    }
  }
  return stripped;
}

/**
 * Path-segment boundary matching for normalized node prefixes:
 * p_p == "*" || p_c == p_p || p_c.startsWith(p_p.rstrip("/") + "/")
 */
export function isNormalizedNodePrefixCoveredBy(childPrefix: string, parentPrefix: string): boolean {
  if (parentPrefix === '*') {
    return true;
  }
  if (childPrefix === '*') {
    return false;
  }
  if (childPrefix === parentPrefix) {
    return true;
  }
  if (parentPrefix === '/') {
    return childPrefix.startsWith('/');
  }
  return childPrefix.startsWith(`${parentPrefix}/`);
}

function assertValidBlastRadiusTier(
  tier: unknown,
  errorCode: TcbErrorCode
): asserts tier is BlastRadiusTier {
  if (typeof tier !== 'string' || !BLAST_RADIUS_TIERS.has(tier)) {
    throw new ContractError(errorCode, `Invalid BlastRadiusTier: ${String(tier)}`);
  }
}

/** Validate a ResourceScopeDescriptor and return normalized node prefixes. */
export function validateResourceScope(
  scope: ResourceScopeDescriptor | null | undefined,
  errorCode: TcbErrorCode
): string[] {
  if (!scope || typeof scope !== 'object') {
    throw new ContractError(errorCode, 'Missing ResourceScopeDescriptor');
  }
  assertValidAxisScope(scope.tenant_ids, 'tenant_ids', errorCode);
  assertValidAxisScope(scope.subsystem_ids, 'subsystem_ids', errorCode);
  assertValidBlastRadiusTier(scope.max_blast_radius_tier, errorCode);

  if (!Array.isArray(scope.node_prefixes) || scope.node_prefixes.length === 0) {
    throw new ContractError(errorCode, 'ResourceScopeDescriptor.node_prefixes must be a non-empty array');
  }

  return scope.node_prefixes.map((prefix) => normalizeNodePrefix(prefix, errorCode));
}

/**
 * Return true iff narrow <= wide across tenant_ids, subsystem_ids, path-segment-bounded node_prefixes,
 * and max_blast_radius_tier. Throws ContractError(errorCode) if either descriptor is malformed.
 */
export function isResourceScopeRefinedBy(
  narrow: ResourceScopeDescriptor,
  wide: ResourceScopeDescriptor,
  errorCode: TcbErrorCode = 'E_TCB_CAPABILITY_DENIED'
): boolean {
  const narrowPrefixes = validateResourceScope(narrow, errorCode);
  const widePrefixes = validateResourceScope(wide, errorCode);

  if (
    !isAxisScopeRefinedBy(narrow.tenant_ids, wide.tenant_ids) ||
    !isAxisScopeRefinedBy(narrow.subsystem_ids, wide.subsystem_ids)
  ) {
    return false;
  }

  if (BLAST_RADIUS_TIER_ORDER[narrow.max_blast_radius_tier] > BLAST_RADIUS_TIER_ORDER[wide.max_blast_radius_tier]) {
    return false;
  }

  return narrowPrefixes.every((pChild) =>
    widePrefixes.some((pParent) => isNormalizedNodePrefixCoveredBy(pChild, pParent))
  );
}

/** Assert narrow <= wide for ResourceScopeDescriptor, throwing errorCode on any violation. */
export function assertResourceScopeRefinedBy(
  narrow: ResourceScopeDescriptor,
  wide: ResourceScopeDescriptor,
  errorCode: TcbErrorCode
): void {
  if (!isResourceScopeRefinedBy(narrow, wide, errorCode)) {
    throw new ContractError(
      errorCode,
      'ResourceScopeDescriptor fails semilattice narrowing or path-segment boundary check'
    );
  }
}
