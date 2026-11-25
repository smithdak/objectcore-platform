import {
  assertValidContentDigest,
  contentDigestEquals,
  isSamePrincipalIdentity,
  verifyRevocationFrontier,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import {
  ContractError,
  PrincipalClass_VARIANTS,
  type AxisScope,
  type CapabilityToken,
  type CapabilityVerificationResult,
  type ContractExecutionContext,
  type LatticeScopeDescriptor,
  type PrincipalId,
  type ResourceScopeDescriptor,
  type RevocationFrontier,
  type RootKeySet,
  type VerifyCapabilityInput,
  type AttenuateCapabilityInput,
} from '@objectcore/tcb-contracts';
import {
  MAX_CAPABILITY_CHAIN_LENGTH,
  MAX_DELEGATION_DEPTH,
  NON_DELEGABLE_L0_CAPABILITIES,
} from './constants.js';
import { computeCapabilityTokenDigest, type CapabilityTokenBody } from './digest.js';
import {
  assertLatticeScopeRefinedBy,
  assertResourceScopeRefinedBy,
  assertValidAction,
  assertValidLatticeScope,
  isActionsRefinedBy,
  validateActionList,
  validateResourceScope,
} from './scope.js';

const PRINCIPAL_CLASSES = new Set<string>(PrincipalClass_VARIANTS);

/** Exact PrincipalId identity equality including optional kernel_measurement_digest. */
export function isExactPrincipalMatch(a: PrincipalId, b: PrincipalId): boolean {
  if (!isSamePrincipalIdentity(a, b)) {
    return false;
  }
  const ak = a.kernel_measurement_digest ?? null;
  const bk = b.kernel_measurement_digest ?? null;
  if (ak === null && bk === null) {
    return true;
  }
  if (ak === null || bk === null) {
    return false;
  }
  return contentDigestEquals(ak, bk);
}

function assertValidPrincipal(principal: PrincipalId, rootKeySet: RootKeySet, label: string): void {
  if (!principal || typeof principal !== 'object') {
    throw new ContractError('E_TCB_UNTRUSTED_KEY', `Missing ${label} PrincipalId`);
  }
  if (typeof principal.principal_class !== 'string' || !PRINCIPAL_CLASSES.has(principal.principal_class)) {
    throw new ContractError(
      'E_TCB_UNTRUSTED_KEY',
      `Unsupported principal_class for ${label}: ${String(principal.principal_class)}`
    );
  }
  assertValidContentDigest(principal.trust_anchor_digest, 'E_TCB_UNTRUSTED_KEY');
  if (!contentDigestEquals(principal.trust_anchor_digest, rootKeySet.root_set_digest)) {
    throw new ContractError(
      'E_TCB_UNTRUSTED_KEY',
      `${label} trust_anchor_digest does not match active RootKeySet`
    );
  }
  if (principal.principal_class === 'HUMAN_ROOT') {
    const active = rootKeySet.active_principals.some((p) => isExactPrincipalMatch(p, principal));
    if (!active) {
      throw new ContractError(
        'E_TCB_UNTRUSTED_KEY',
        `HUMAN_ROOT ${label} "${principal.id}" is not active in RootKeySet`
      );
    }
  } else if (principal.principal_class === 'SYSTEM_KERNEL') {
    if (!principal.kernel_measurement_digest) {
      throw new ContractError(
        'E_TCB_UNTRUSTED_KEY',
        `SYSTEM_KERNEL ${label} is missing kernel_measurement_digest`
      );
    }
    assertValidContentDigest(principal.kernel_measurement_digest, 'E_TCB_UNTRUSTED_KEY');
  }
}

function assertTokenNotRevoked(token: CapabilityToken, frontier: RevocationFrontier): void {
  const tokenRevoked = frontier.revoked_token_digests.some((revoked) =>
    contentDigestEquals(revoked, token.token_digest)
  );
  if (tokenRevoked) {
    throw new ContractError(
      'E_TCB_TOKEN_REVOKED',
      `CapabilityToken "${token.token_id}" digest is revoked in RevocationFrontier`
    );
  }
  if (
    frontier.revoked_principal_ids.includes(token.issuer.id) ||
    frontier.revoked_principal_ids.includes(token.subject.id) ||
    frontier.revoked_key_ids.includes(token.issuer.key_id) ||
    frontier.revoked_key_ids.includes(token.subject.key_id) ||
    frontier.revoked_key_ids.includes(token.signature.key_id)
  ) {
    throw new ContractError(
      'E_TCB_TOKEN_REVOKED',
      `CapabilityToken "${token.token_id}" principal or key is revoked in RevocationFrontier`
    );
  }
}

function assertNonDelegableL0Capabilities(actions: readonly string[], subject: PrincipalId): void {
  if (subject.principal_class === 'HUMAN_ROOT') {
    return;
  }
  for (const action of actions) {
    if (NON_DELEGABLE_L0_CAPABILITIES.has(action)) {
      throw new ContractError(
        'E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN',
        `Non-HUMAN_ROOT principal "${subject.id}" (${subject.principal_class}) cannot hold "${action}"`
      );
    }
  }
}

function assertDualClockWindowActive(
  notBeforeTx: number,
  notAfterTx: number,
  notBeforeUtcMs: number,
  notAfterUtcMs: number,
  nowTx: number,
  nowUtcMs: number,
  tokenId: string
): void {
  if (
    !Number.isFinite(notBeforeTx) ||
    !Number.isFinite(notAfterTx) ||
    !Number.isFinite(notBeforeUtcMs) ||
    !Number.isFinite(notAfterUtcMs) ||
    notBeforeTx > notAfterTx ||
    notBeforeUtcMs > notAfterUtcMs ||
    nowTx < notBeforeTx ||
    nowTx > notAfterTx ||
    nowUtcMs < notBeforeUtcMs ||
    nowUtcMs > notAfterUtcMs
  ) {
    throw new ContractError(
      'E_TCB_TOKEN_EXPIRED',
      `CapabilityToken "${tokenId}" is outside its dual-clock validity window at (${nowTx}, ${nowUtcMs})`
    );
  }
}

function assertValidClockInputs(nowTx: number, nowUtcMs: number): void {
  if (!Number.isFinite(nowTx) || nowTx < 0 || !Number.isFinite(nowUtcMs) || nowUtcMs < 0) {
    throw new ContractError(
      'E_TCB_CAPABILITY_DENIED',
      `Invalid dual-clock evaluation timestamp (${String(nowTx)}, ${String(nowUtcMs)})`
    );
  }
}

function verifySignatureMappingRevocation(
  token: CapabilityToken,
  rootKeySet: RootKeySet,
  frontier: RevocationFrontier,
  nowUtcMs: number,
  ctx?: ContractExecutionContext
): void {
  try {
    VerifySignature(
      {
        digest: token.token_digest,
        signature: token.signature,
        signer: token.issuer,
        root_key_set: rootKeySet,
        revocation_frontier: frontier,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_TCB_KEY_REVOKED') {
      throw new ContractError('E_TCB_TOKEN_REVOKED', err.message);
    }
    throw err;
  }
}

function assertMonotonicHopAttenuation(
  child: CapabilityToken,
  parent: CapabilityToken,
  hopIndex: number
): void {
  if (!child.parent_token_hash || !contentDigestEquals(child.parent_token_hash, parent.token_digest)) {
    throw new ContractError(
      'E_TCB_ATTENUATION_VIOLATION',
      `Hop ${hopIndex} parent_token_hash does not match parent token_digest`
    );
  }

  if (!isExactPrincipalMatch(child.issuer, parent.subject)) {
    throw new ContractError(
      'E_TCB_ATTENUATION_VIOLATION',
      `Hop ${hopIndex} issuer "${child.issuer.id}" does not match parent subject "${parent.subject.id}"`
    );
  }

  if (child.revocation_epoch < parent.revocation_epoch) {
    throw new ContractError(
      'E_TCB_ATTENUATION_VIOLATION',
      `Hop ${hopIndex} revocation_epoch (${child.revocation_epoch}) regresses below parent (${parent.revocation_epoch})`
    );
  }

  const sameRootQuorum =
    (child.root_quorum_hash === null && parent.root_quorum_hash === null) ||
    (child.root_quorum_hash !== null &&
      parent.root_quorum_hash !== null &&
      contentDigestEquals(child.root_quorum_hash, parent.root_quorum_hash));
  if (!sameRootQuorum) {
    throw new ContractError(
      'E_TCB_ATTENUATION_VIOLATION',
      `Hop ${hopIndex} root_quorum_hash does not match parent root_quorum_hash`
    );
  }

  if (!isActionsRefinedBy(child.actions, parent.actions)) {
    throw new ContractError(
      'E_TCB_ATTENUATION_VIOLATION',
      `Hop ${hopIndex} widens actions beyond parent CapabilityToken`
    );
  }

  assertLatticeScopeRefinedBy(
    child.lattice_scope,
    parent.lattice_scope,
    'E_TCB_ATTENUATION_VIOLATION'
  );
  assertResourceScopeRefinedBy(
    child.resource_scope,
    parent.resource_scope,
    'E_TCB_ATTENUATION_VIOLATION'
  );

  if (
    child.not_before_tx < parent.not_before_tx ||
    child.not_after_tx > parent.not_after_tx ||
    child.not_before_utc_ms < parent.not_before_utc_ms ||
    child.not_after_utc_ms > parent.not_after_utc_ms
  ) {
    throw new ContractError(
      'E_TCB_ATTENUATION_VIOLATION',
      `Hop ${hopIndex} widens dual-clock lease window beyond parent CapabilityToken`
    );
  }
}

/**
 * Verifies every hop of a CapabilityToken delegation chain without checking leaf target coverage.
 */
function verifyCapabilityChain(
  tokenChain: readonly CapabilityToken[],
  rootKeySet: RootKeySet,
  frontier: RevocationFrontier,
  nowTx: number,
  nowUtcMs: number,
  maxAllowedLength: number,
  ctx?: ContractExecutionContext
): void {
  verifyRevocationFrontier(frontier, rootKeySet, nowUtcMs);
  assertValidClockInputs(nowTx, nowUtcMs);

  if (!Array.isArray(tokenChain) || tokenChain.length === 0) {
    throw new ContractError('E_TCB_CAPABILITY_DENIED', 'Capability token_chain must be non-empty');
  }
  if (tokenChain.length > maxAllowedLength) {
    throw new ContractError(
      'E_TCB_DELEGATION_DEPTH_EXCEEDED',
      `Capability token_chain length ${tokenChain.length} exceeds maximum ${maxAllowedLength}`
    );
  }

  for (let i = 0; i < tokenChain.length; i++) {
    const token = tokenChain[i];
    if (!token || typeof token !== 'object') {
      throw new ContractError('E_TCB_CAPABILITY_DENIED', `Missing CapabilityToken at hop ${i}`);
    }
    if (typeof token.token_id !== 'string' || token.token_id.length === 0) {
      throw new ContractError('E_TCB_CAPABILITY_DENIED', `Invalid token_id at hop ${i}`);
    }
    if (typeof token.nonce !== 'string' || token.nonce.length === 0) {
      throw new ContractError('E_TCB_CAPABILITY_DENIED', `Invalid nonce at hop ${i}`);
    }
    if (!Number.isSafeInteger(token.revocation_epoch) || token.revocation_epoch < 0) {
      throw new ContractError(
        'E_TCB_CAPABILITY_DENIED',
        `Invalid revocation_epoch at hop ${i}: ${String(token.revocation_epoch)}`
      );
    }
    if (frontier.frontier_epoch < token.revocation_epoch) {
      throw new ContractError(
        'E_TCB_REVOCATION_STALE',
        `RevocationFrontier epoch ${frontier.frontier_epoch} is behind token revocation_epoch ${token.revocation_epoch}`
      );
    }

    assertValidContentDigest(token.token_digest, 'E_TCB_DIGEST_MISMATCH');
    if (token.token_digest.domain !== 'cap-token') {
      throw new ContractError(
        'E_TCB_DIGEST_MISMATCH',
        `CapabilityToken digest domain must be "cap-token", got "${token.token_digest.domain}"`
      );
    }
    if (token.root_quorum_hash !== null) {
      assertValidContentDigest(token.root_quorum_hash, 'E_TCB_DIGEST_MISMATCH');
    }
    if (token.parent_token_hash !== null) {
      assertValidContentDigest(token.parent_token_hash, 'E_TCB_DIGEST_MISMATCH');
    }

    const expectedDigest = computeCapabilityTokenDigest(
      token,
      token.token_digest.alg,
      'OC-CANON-JSON-v1'
    );
    if (!contentDigestEquals(expectedDigest, token.token_digest)) {
      throw new ContractError(
        'E_TCB_DIGEST_MISMATCH',
        `CapabilityToken "${token.token_id}" token_digest does not match canonical body`
      );
    }

    assertTokenNotRevoked(token, frontier);

    if (i === 0) {
      if (
        !Number.isInteger(token.max_delegation_depth) ||
        token.max_delegation_depth < 0 ||
        token.max_delegation_depth > MAX_DELEGATION_DEPTH
      ) {
        throw new ContractError(
          'E_TCB_DELEGATION_DEPTH_EXCEEDED',
          `Root token max_delegation_depth (${token.max_delegation_depth}) must be in [0, ${MAX_DELEGATION_DEPTH}]`
        );
      }
      if (token.parent_token_hash !== null) {
        throw new ContractError(
          'E_TCB_CAPABILITY_DENIED',
          'Root CapabilityToken must have parent_token_hash === null'
        );
      }
      if (token.issuer.principal_class !== 'HUMAN_ROOT') {
        throw new ContractError(
          'E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN',
          `Root CapabilityToken issuer must be HUMAN_ROOT, got ${token.issuer.principal_class}`
        );
      }
    } else {
      const parent = tokenChain[i - 1];
      const maxChildDepth = Math.min(parent.max_delegation_depth - 1, MAX_DELEGATION_DEPTH - i);
      if (
        !Number.isInteger(token.max_delegation_depth) ||
        token.max_delegation_depth < 0 ||
        token.max_delegation_depth > maxChildDepth
      ) {
        throw new ContractError(
          'E_TCB_DELEGATION_DEPTH_EXCEEDED',
          `Hop ${i} max_delegation_depth (${token.max_delegation_depth}) exceeds allowed bound [0, ${maxChildDepth}]`
        );
      }
    }

    verifySignatureMappingRevocation(token, rootKeySet, frontier, nowUtcMs, ctx);
    assertValidPrincipal(token.subject, rootKeySet, `hop[${i}].subject`);

    assertDualClockWindowActive(
      token.not_before_tx,
      token.not_after_tx,
      token.not_before_utc_ms,
      token.not_after_utc_ms,
      nowTx,
      nowUtcMs,
      token.token_id
    );

    const validatedActions = validateActionList(token.actions, 'E_TCB_CAPABILITY_DENIED');
    assertNonDelegableL0Capabilities(validatedActions, token.subject);
    assertValidLatticeScope(token.lattice_scope, 'E_TCB_CAPABILITY_DENIED');
    validateResourceScope(token.resource_scope, 'E_TCB_CAPABILITY_DENIED');

    if (i >= 1) {
      assertMonotonicHopAttenuation(token, tokenChain[i - 1], i);
    }
  }
}

function cloneAxisScope(axis: AxisScope): AxisScope {
  return { mode: axis.mode, values: [...axis.values] };
}

function cloneLatticeScope(scope: LatticeScopeDescriptor): LatticeScopeDescriptor {
  return {
    brand: cloneAxisScope(scope.brand),
    region: cloneAxisScope(scope.region),
    locale: cloneAxisScope(scope.locale),
    channel: cloneAxisScope(scope.channel),
  };
}

function cloneResourceScope(scope: ResourceScopeDescriptor): ResourceScopeDescriptor {
  return {
    tenant_ids: cloneAxisScope(scope.tenant_ids),
    subsystem_ids: cloneAxisScope(scope.subsystem_ids),
    node_prefixes: [...scope.node_prefixes],
    max_blast_radius_tier: scope.max_blast_radius_tier,
  };
}

/**
 * OC-CTR-TCB-001 VerifyCapability:
 * Verifies an attenuated CapabilityToken delegation chain against required_action,
 * 4D BRLC LatticeScopeDescriptor, ResourceScopeDescriptor (with canonical path-segment
 * boundary matching), dual-clock bounds (now_tx, now_utc_ms), and fail-closed RevocationFrontier.
 */
export function VerifyCapability(
  input: VerifyCapabilityInput,
  ctx?: ContractExecutionContext
): CapabilityVerificationResult {
  verifyCapabilityChain(
    input.token_chain,
    input.root_key_set,
    input.revocation_frontier,
    input.now_tx,
    input.now_utc_ms,
    MAX_CAPABILITY_CHAIN_LENGTH,
    ctx
  );

  const root = input.token_chain[0];
  const leaf = input.token_chain[input.token_chain.length - 1];

  assertValidAction(input.required_action, 'E_TCB_CAPABILITY_DENIED');
  if (!leaf.actions.includes(input.required_action)) {
    throw new ContractError(
      'E_TCB_CAPABILITY_DENIED',
      `Leaf CapabilityToken does not authorize required_action "${input.required_action}"`
    );
  }

  assertLatticeScopeRefinedBy(
    input.required_lattice_scope,
    leaf.lattice_scope,
    'E_TCB_CAPABILITY_DENIED'
  );
  assertResourceScopeRefinedBy(
    input.required_resource_scope,
    leaf.resource_scope,
    'E_TCB_CAPABILITY_DENIED'
  );

  return {
    authorized: true,
    leaf_subject: leaf.subject,
    root_issuer: root.issuer,
    effective_actions: [...leaf.actions],
    chain_depth: input.token_chain.length - 1,
    leaf_token_digest: leaf.token_digest,
  };
}

/**
 * OC-CTR-TCB-001 AttenuateCapability:
 * Derives a strictly attenuated child CapabilityToken from a verified parent delegation chain
 * under the capability product semilattice, enforcing MAX_DELEGATION_DEPTH = 8, non-delegable
 * L0 capabilities, canonical node_prefixes sanitization, and pre-signed digest binding.
 */
export function AttenuateCapability(
  input: AttenuateCapabilityInput,
  ctx?: ContractExecutionContext
): CapabilityToken {
  verifyCapabilityChain(
    input.parent_chain,
    input.root_key_set,
    input.revocation_frontier,
    input.now_tx,
    input.now_utc_ms,
    MAX_DELEGATION_DEPTH,
    ctx
  );

  const parent = input.parent_chain[input.parent_chain.length - 1];

  if (parent.max_delegation_depth < 1) {
    throw new ContractError(
      'E_TCB_DELEGATION_DEPTH_EXCEEDED',
      'Parent CapabilityToken has max_delegation_depth === 0; further delegation forbidden'
    );
  }

  const maxAllowedChildDepth = Math.min(
    parent.max_delegation_depth - 1,
    MAX_DELEGATION_DEPTH - input.parent_chain.length
  );
  if (
    !Number.isInteger(input.child_max_delegation_depth) ||
    input.child_max_delegation_depth < 0 ||
    input.child_max_delegation_depth > maxAllowedChildDepth
  ) {
    throw new ContractError(
      'E_TCB_DELEGATION_DEPTH_EXCEEDED',
      `child_max_delegation_depth (${input.child_max_delegation_depth}) must be in [0, ${maxAllowedChildDepth}]`
    );
  }

  if (typeof input.token_id !== 'string' || input.token_id.length === 0) {
    throw new ContractError('E_TCB_ATTENUATION_VIOLATION', 'Child token_id must be a non-empty string');
  }
  if (typeof input.nonce !== 'string' || input.nonce.length === 0) {
    throw new ContractError('E_TCB_ATTENUATION_VIOLATION', 'Child nonce must be a non-empty string');
  }

  if (!Number.isSafeInteger(input.revocation_epoch) || input.revocation_epoch < parent.revocation_epoch) {
    throw new ContractError(
      'E_TCB_ATTENUATION_VIOLATION',
      `Child revocation_epoch (${input.revocation_epoch}) must be >= parent (${parent.revocation_epoch})`
    );
  }
  if (input.revocation_epoch > input.revocation_frontier.frontier_epoch) {
    throw new ContractError(
      'E_TCB_REVOCATION_STALE',
      `Child revocation_epoch (${input.revocation_epoch}) exceeds frontier_epoch (${input.revocation_frontier.frontier_epoch})`
    );
  }

  assertValidPrincipal(input.child_subject, input.root_key_set, 'child_subject');
  if (
    input.revocation_frontier.revoked_principal_ids.includes(input.child_subject.id) ||
    input.revocation_frontier.revoked_key_ids.includes(input.child_subject.key_id)
  ) {
    throw new ContractError(
      'E_TCB_TOKEN_REVOKED',
      `child_subject "${input.child_subject.id}" or key "${input.child_subject.key_id}" is revoked`
    );
  }

  const attenuatedActions = validateActionList(
    input.attenuated_actions,
    'E_TCB_ATTENUATION_VIOLATION'
  );
  assertNonDelegableL0Capabilities(attenuatedActions, input.child_subject);
  if (!isActionsRefinedBy(attenuatedActions, parent.actions)) {
    throw new ContractError(
      'E_TCB_ATTENUATION_VIOLATION',
      'attenuated_actions widens parent CapabilityToken actions'
    );
  }

  assertLatticeScopeRefinedBy(
    input.attenuated_lattice_scope,
    parent.lattice_scope,
    'E_TCB_ATTENUATION_VIOLATION'
  );
  assertResourceScopeRefinedBy(
    input.attenuated_resource_scope,
    parent.resource_scope,
    'E_TCB_ATTENUATION_VIOLATION'
  );

  if (
    !Number.isFinite(input.child_not_before_tx) ||
    !Number.isFinite(input.child_not_after_tx) ||
    !Number.isFinite(input.child_not_before_utc_ms) ||
    !Number.isFinite(input.child_not_after_utc_ms) ||
    input.child_not_before_tx > input.child_not_after_tx ||
    input.child_not_before_utc_ms > input.child_not_after_utc_ms ||
    input.child_not_before_tx < parent.not_before_tx ||
    input.child_not_after_tx > parent.not_after_tx ||
    input.child_not_before_utc_ms < parent.not_before_utc_ms ||
    input.child_not_after_utc_ms > parent.not_after_utc_ms
  ) {
    throw new ContractError(
      'E_TCB_ATTENUATION_VIOLATION',
      'Child dual-clock lease window widens or falls outside parent CapabilityToken bounds'
    );
  }

  const childBody: CapabilityTokenBody = {
    token_id: input.token_id,
    issuer: parent.subject,
    subject: input.child_subject,
    actions: attenuatedActions,
    lattice_scope: cloneLatticeScope(input.attenuated_lattice_scope),
    resource_scope: cloneResourceScope(input.attenuated_resource_scope),
    not_before_tx: input.child_not_before_tx,
    not_after_tx: input.child_not_after_tx,
    not_before_utc_ms: input.child_not_before_utc_ms,
    not_after_utc_ms: input.child_not_after_utc_ms,
    max_delegation_depth: input.child_max_delegation_depth,
    parent_token_hash: parent.token_digest,
    root_quorum_hash: parent.root_quorum_hash,
    revocation_epoch: input.revocation_epoch,
    nonce: input.nonce,
  };

  const tokenDigest = computeCapabilityTokenDigest(
    childBody,
    parent.token_digest.alg,
    'OC-CANON-JSON-v1'
  );

  const candidateChild: CapabilityToken = {
    ...childBody,
    token_digest: tokenDigest,
    signature: input.issuer_signature,
  };

  verifySignatureMappingRevocation(
    candidateChild,
    input.root_key_set,
    input.revocation_frontier,
    input.now_utc_ms,
    ctx
  );

  return candidateChild;
}
