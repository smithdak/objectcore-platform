import {
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
  VerifyQuorumAttestation,
} from '@objectcore/capability-tokens';
import {
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import type { ContractExecutionContext } from '@objectcore/graph-contracts';
import type { ParityWaiver } from '@objectcore/decision-contracts';
import type {
  CapabilityToken,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import { computeParityWaiverDigest } from './canonical.js';
import { throwParityError, type ParityProverOptions } from './types.js';

export const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const DEFAULT_REQUIRED_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S13'] },
  node_prefixes: ['/subsystems/s13'],
  max_blast_radius_tier: 'LOW',
};

export function authorizeParityCapability(params: {
  capToken: CapabilityToken;
  requiredAction: 'OC-CAP-PARITY-CERTIFY' | 'OC-CAP-PARITY-VERIFY';
  requiredLatticeScope?: LatticeScopeDescriptor;
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  nowTx?: number;
  nowUtcMs?: number;
  options?: ParityProverOptions;
  ctx?: ContractExecutionContext;
  requireFullTcb?: boolean;
}): PrincipalId {
  const {
    capToken,
    requiredAction,
    requiredLatticeScope = ALL_LATTICE_SCOPE,
    rootKeySet: inputRootKeySet,
    revocationFrontier: inputFrontier,
    nowTx: explicitNowTx,
    nowUtcMs: explicitNowUtcMs,
    options,
    ctx,
    requireFullTcb = true,
  } = params;

  if (!capToken || typeof capToken !== 'object' || !capToken.token_digest || !capToken.subject) {
    throwParityError(
      'E_PARITY_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for "${requiredAction}"`
    );
  }

  const rootKeySet = inputRootKeySet ?? options?.rootKeySet;
  const revocationFrontier = inputFrontier ?? options?.revocationFrontier;
  const requiredResourceScope =
    options?.requiredResourceScope ?? DEFAULT_REQUIRED_RESOURCE_SCOPE;

  const nowTx =
    explicitNowTx !== undefined && Number.isFinite(explicitNowTx)
      ? explicitNowTx
      : ctx?.txTime !== undefined && Number.isFinite(Number(ctx.txTime))
        ? Number(ctx.txTime)
        : capToken.not_before_tx;

  const nowUtcMs =
    explicitNowUtcMs !== undefined && Number.isFinite(explicitNowUtcMs)
      ? explicitNowUtcMs
      : ctx?.utcNowMs !== undefined && Number.isFinite(ctx.utcNowMs)
        ? ctx.utcNowMs
        : (revocationFrontier?.issued_at_utc_ms ?? capToken.not_before_utc_ms);

  const shouldUseTcb = requireFullTcb || (rootKeySet !== undefined && revocationFrontier !== undefined);

  if (shouldUseTcb) {
    if (!rootKeySet || !revocationFrontier) {
      throwParityError(
        'E_PARITY_UNAUTHORIZED_CAPABILITY',
        'RootKeySet and RevocationFrontier are required for S01::VerifyCapability'
      );
    }

    const tokenChain = options?.resolveTokenChain
      ? options.resolveTokenChain(capToken)
      : [capToken];

    try {
      const result = VerifyCapability(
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
      return result.leaf_subject;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwParityError(
        'E_PARITY_UNAUTHORIZED_CAPABILITY',
        `Capability verification failed for "${requiredAction}": ${msg}`
      );
    }
  }

  // Fallback structural verification for ParityRulePluginInput (which omits RootKeySet/RevocationFrontier)
  try {
    if (!capToken.token_id || typeof capToken.token_id !== 'string') {
      throwParityError('E_PARITY_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing token_id');
    }
    if (!capToken.signature || !capToken.signature.signature_hex) {
      throwParityError('E_PARITY_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing signature');
    }
    const actions = validateActionList(capToken.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwParityError(
        'E_PARITY_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken lacks required action "${requiredAction}"`
      );
    }
    if (
      !Number.isFinite(capToken.not_before_tx) ||
      !Number.isFinite(capToken.not_after_tx) ||
      nowTx < capToken.not_before_tx ||
      nowTx > capToken.not_after_tx ||
      !Number.isFinite(capToken.not_before_utc_ms) ||
      !Number.isFinite(capToken.not_after_utc_ms) ||
      nowUtcMs < capToken.not_before_utc_ms ||
      nowUtcMs > capToken.not_after_utc_ms
    ) {
      throwParityError(
        'E_PARITY_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${capToken.token_id}" is outside dual-clock validity window`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
      throwParityError(
        'E_PARITY_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken lattice_scope does not cover certificate lattice_scope'
      );
    }
    if (!isResourceScopeRefinedBy(requiredResourceScope, capToken.resource_scope, 'E_TCB_CAPABILITY_DENIED')) {
      throwParityError(
        'E_PARITY_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken resource_scope does not cover S13'
      );
    }
    return capToken.subject;
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('[E_PARITY_UNAUTHORIZED_CAPABILITY]')) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwParityError('E_PARITY_UNAUTHORIZED_CAPABILITY', msg);
  }
}

export interface WaiverVerificationOutcome {
  valid: boolean;
  reason?: string;
}

/**
 * Purely verifies a time-bounded HUMAN_ROOT ParityWaiver against S01::VerifySignature
 * (and S01::VerifyQuorumAttestation when quorum_attestation is attached).
 */
export function verifyParityWaiver(params: {
  waiver: ParityWaiver;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
}): WaiverVerificationOutcome {
  const { waiver, rootKeySet, revocationFrontier, nowTx, nowUtcMs, ctx } = params;

  if (
    !waiver ||
    typeof waiver !== 'object' ||
    typeof waiver.waiver_id !== 'string' ||
    waiver.waiver_id.trim().length === 0 ||
    typeof waiver.justification !== 'string' ||
    waiver.justification.trim().length === 0 ||
    !waiver.discrepancy_digest ||
    !waiver.signer ||
    !waiver.signature
  ) {
    return { valid: false, reason: 'Malformed ParityWaiver structure' };
  }

  if (waiver.signer.principal_class !== 'HUMAN_ROOT') {
    return {
      valid: false,
      reason: `ParityWaiver "${waiver.waiver_id}" signer must be HUMAN_ROOT, got "${waiver.signer.principal_class}"`,
    };
  }

  if (
    !Number.isFinite(waiver.issued_at_utc_ms) ||
    !Number.isFinite(waiver.expires_at_utc_ms) ||
    !Number.isFinite(nowUtcMs) ||
    waiver.issued_at_utc_ms > waiver.expires_at_utc_ms ||
    nowUtcMs < waiver.issued_at_utc_ms ||
    nowUtcMs > waiver.expires_at_utc_ms
  ) {
    return {
      valid: false,
      reason: `ParityWaiver "${waiver.waiver_id}" is outside validity window [${waiver.issued_at_utc_ms}, ${waiver.expires_at_utc_ms}] at ${nowUtcMs}`,
    };
  }

  // Verify S01 signature over canonical waiver digest (or directly over discrepancy_digest)
  const waiverBodyDigest = computeParityWaiverDigest(
    waiver,
    waiver.discrepancy_digest.alg
  );

  let signatureValid = false;
  try {
    const res = VerifySignature(
      {
        digest: waiverBodyDigest,
        signature: waiver.signature,
        signer: waiver.signer,
        root_key_set: rootKeySet,
        revocation_frontier: revocationFrontier,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );
    signatureValid = res.valid;
  } catch {
    // Try direct signature over discrepancy_digest (matching S12 ResolutionAttestation pattern)
    try {
      const resDirect = VerifySignature(
        {
          digest: waiver.discrepancy_digest,
          signature: waiver.signature,
          signer: waiver.signer,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      signatureValid = resDirect.valid;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        valid: false,
        reason: `ParityWaiver "${waiver.waiver_id}" signature verification failed: ${msg}`,
      };
    }
  }

  if (!signatureValid) {
    return {
      valid: false,
      reason: `ParityWaiver "${waiver.waiver_id}" signature returned valid=false`,
    };
  }

  if (waiver.quorum_attestation !== null) {
    if (!contentDigestEquals(waiver.quorum_attestation.target_digest, waiver.discrepancy_digest)) {
      return {
        valid: false,
        reason: `ParityWaiver "${waiver.waiver_id}" quorum_attestation target_digest does not match discrepancy_digest`,
      };
    }
    try {
      const qRes = VerifyQuorumAttestation(
        {
          attestation: waiver.quorum_attestation,
          expected_ceremony_kind: waiver.quorum_attestation.ceremony_kind,
          expected_target_digest: waiver.discrepancy_digest,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
          consumed_nonces: [],
        },
        ctx
      );
      if (!qRes.valid) {
        return {
          valid: false,
          reason: `ParityWaiver "${waiver.waiver_id}" quorum attestation returned valid=false`,
        };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        valid: false,
        reason: `ParityWaiver "${waiver.waiver_id}" quorum attestation failed: ${msg}`,
      };
    }
  }

  return { valid: true };
}
