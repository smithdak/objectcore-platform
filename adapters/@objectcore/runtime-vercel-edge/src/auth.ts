import type { ExtensionFamily } from '@objectcore/decision-contracts';
import {
  GLOBAL_LATTICE_SCOPE,
  type ExtensionRegistry,
} from '@objectcore/extension-registry';
import {
  EdgeDispatchMode_VARIANTS,
  type CrossSurfaceParityProof,
  type EdgeDispatchDirective,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  isResourceScopeRefinedBy,
  isValidHex64,
  VerifyCapability,
  VerifyProofReceipt,
} from '@objectcore/tcb-kernel';
import {
  isPlainObject,
  throwEdgeError,
  type EdgeExecutionContext,
  type VercelEdgeRuntimeAdapterOptions,
} from './types.js';

export const DEFAULT_S19_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S19'] },
  node_prefixes: ['/subsystems/s19'],
  max_blast_radius_tier: 'LOW',
};

const EDGE_DISPATCH_MODES = new Set<string>(EdgeDispatchMode_VARIANTS);

/** Builds an exact 4D BRLC LatticeScopeDescriptor from a surface target_coord. */
export function buildLatticeScopeFromCoord(coord: {
  brand: string;
  region: string;
  locale: string;
  channel: string;
}): LatticeScopeDescriptor {
  return {
    brand:
      coord.brand === '*'
        ? { mode: 'ALL', values: [] }
        : { mode: 'EXACT_SET', values: [coord.brand] },
    region:
      coord.region === '*'
        ? { mode: 'ALL', values: [] }
        : { mode: 'EXACT_SET', values: [coord.region] },
    locale:
      coord.locale === '*'
        ? { mode: 'ALL', values: [] }
        : { mode: 'EXACT_SET', values: [coord.locale] },
    channel:
      coord.channel === '*'
        ? { mode: 'ALL', values: [] }
        : { mode: 'EXACT_SET', values: [coord.channel] },
  };
}

/** Resolves dual-clock timestamps from ctx and options deterministically. */
export function resolveEdgeEvalTimestamps(params: {
  ctx?: EdgeExecutionContext;
  revocationFrontier?: RevocationFrontier;
}): { nowTx: number; nowUtcMs: number } {
  const { ctx, revocationFrontier } = params;
  const nowTx =
    ctx?.nowTx !== undefined && Number.isFinite(ctx.nowTx)
      ? ctx.nowTx
      : ctx?.txTime !== undefined && Number.isFinite(Number(ctx.txTime))
        ? Number(ctx.txTime)
        : revocationFrontier?.issued_at_tx ?? 0;

  const nowUtcMs =
    ctx?.utcNowMs !== undefined && Number.isFinite(ctx.utcNowMs)
      ? ctx.utcNowMs
      : ctx?.evalTimeNs !== undefined && Number.isFinite(ctx.evalTimeNs)
        ? Math.floor(ctx.evalTimeNs / 1_000_000)
        : revocationFrontier?.issued_at_utc_ms ?? 0;

  return { nowTx, nowUtcMs };
}

/** Resolves trust anchors from context and adapter options. */
export function resolveEdgeTrustAnchors(
  options?: VercelEdgeRuntimeAdapterOptions,
  ctx?: EdgeExecutionContext
): {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  trustedVerifiers?: TrustedVerifierRegistry;
} {
  return {
    rootKeySet:
      ctx?.rootKeySet ??
      (options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet),
    revocationFrontier:
      ctx?.revocationFrontier ??
      (options?.getRevocationFrontier
        ? options.getRevocationFrontier()
        : options?.revocationFrontier),
    trustedVerifiers:
      ctx?.trustedVerifiers ??
      (options?.getTrustedVerifiers
        ? options.getTrustedVerifiers()
        : options?.trustedVerifiers),
  };
}

/** Resolves the target LatticeScopeDescriptor for an EdgeDispatchDirective. */
export function resolveDirectiveLatticeScope(
  directive: EdgeDispatchDirective
): LatticeScopeDescriptor {
  if (directive.mode === 'HUMAN_EXPERIENCE' && directive.human_surface) {
    return buildLatticeScopeFromCoord(directive.human_surface.target_coord);
  }
  if (directive.mode === 'AGENT_SURFACE' && directive.agent_surface) {
    return buildLatticeScopeFromCoord(directive.agent_surface.target_coord);
  }
  return GLOBAL_LATTICE_SCOPE;
}

/**
 * Authorizes an S19 edge capability (OC-CAP-PLAT-EDGE-DISPATCH or OC-CAP-PLAT-EDGE-STREAM)
 * via S01::VerifyCapability when trust anchors or capability tokens are supplied or required.
 */
export function authorizeEdgeCapability(params: {
  requiredAction: 'OC-CAP-PLAT-EDGE-DISPATCH' | 'OC-CAP-PLAT-EDGE-STREAM';
  directive: EdgeDispatchDirective;
  ctx?: EdgeExecutionContext;
  options?: VercelEdgeRuntimeAdapterOptions;
}): void {
  const { requiredAction, directive, ctx, options } = params;

  const explicitChain =
    ctx?.capTokenChain ??
    (ctx?.capToken ? [ctx.capToken] : undefined) ??
    (options?.getCapTokenChain ? options.getCapTokenChain() : options?.capTokenChain);

  const anchors = resolveEdgeTrustAnchors(options, ctx);
  const mustEnforce =
    options?.requireCapabilityVerification === true ||
    explicitChain !== undefined ||
    anchors.rootKeySet !== undefined;

  if (!mustEnforce) {
    return;
  }

  if (!explicitChain || explicitChain.length === 0) {
    throwEdgeError(
      'E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY',
      `Missing CapabilityToken chain for required action "${requiredAction}"`
    );
  }

  const requiredLatticeScope = resolveDirectiveLatticeScope(directive);
  const requiredResourceScope =
    options?.requiredResourceScope ?? DEFAULT_S19_RESOURCE_SCOPE;
  const { nowTx, nowUtcMs } = resolveEdgeEvalTimestamps({
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  if (anchors.rootKeySet && anchors.revocationFrontier) {
    try {
      VerifyCapability(
        {
          token_chain: explicitChain,
          required_action: requiredAction,
          required_lattice_scope: requiredLatticeScope,
          required_resource_scope: requiredResourceScope,
          root_key_set: anchors.rootKeySet,
          revocation_frontier: anchors.revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      return;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwEdgeError('E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  if (options?.requireCapabilityVerification === true) {
    throwEdgeError(
      'E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY',
      `Both RootKeySet and RevocationFrontier are required to verify "${requiredAction}"`
    );
  }

  // Structural/scope check when a token chain was supplied without RootKeySet
  const leafToken: CapabilityToken = explicitChain[explicitChain.length - 1]!;
  if (
    !leafToken ||
    !Array.isArray(leafToken.actions) ||
    !leafToken.actions.includes(requiredAction)
  ) {
    throwEdgeError(
      'E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY',
      `Caller lacks required capability "${requiredAction}"`
    );
  }
  if (!isLatticeScopeRefinedBy(requiredLatticeScope, leafToken.lattice_scope)) {
    throwEdgeError(
      'E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY',
      `Token lattice_scope does not cover directive target coordinate`
    );
  }
  if (!isResourceScopeRefinedBy(requiredResourceScope, leafToken.resource_scope)) {
    throwEdgeError(
      'E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY',
      `Token resource_scope does not cover S19 edge subsystem`
    );
  }
  if (nowUtcMs > 0 && (nowUtcMs < leafToken.not_before_utc_ms || nowUtcMs > leafToken.not_after_utc_ms)) {
    throwEdgeError(
      'E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${leafToken.token_id}" outside valid UTC time window`
    );
  }
}

/** Validates structural integrity of EdgeDispatchDirective. */
export function validateEdgeDispatchDirective(directive: EdgeDispatchDirective): void {
  if (!isPlainObject(directive)) {
    throwEdgeError(
      'E_PLAT_EDGE_MALFORMED_REQUEST',
      'EdgeDispatchDirective must be a non-null plain object'
    );
  }
  if (
    !isPlainObject(directive.context) ||
    typeof directive.context.request_id !== 'string' ||
    directive.context.request_id.trim().length === 0 ||
    typeof directive.context.normalized_host !== 'string' ||
    typeof directive.context.normalized_path !== 'string' ||
    typeof directive.context.query_canonical !== 'string'
  ) {
    throwEdgeError(
      'E_PLAT_EDGE_MALFORMED_REQUEST',
      'EdgeDispatchDirective.context is missing required normalized fields'
    );
  }
  if (typeof directive.mode !== 'string' || !EDGE_DISPATCH_MODES.has(directive.mode)) {
    throwEdgeError(
      'E_PLAT_EDGE_MALFORMED_REQUEST',
      `Unsupported EdgeDispatchMode "${String(directive.mode)}"`
    );
  }
  if (!Number.isInteger(directive.epoch_id) || directive.epoch_id < 0) {
    throwEdgeError(
      'E_PLAT_EDGE_MALFORMED_REQUEST',
      `EdgeDispatchDirective.epoch_id must be a non-negative integer, got ${String(directive.epoch_id)}`
    );
  }

  if (directive.mode === 'STRANGLER_PASS_THROUGH') {
    if (
      typeof directive.pass_through_origin_url !== 'string' ||
      directive.pass_through_origin_url.trim().length === 0
    ) {
      throwEdgeError(
        'E_PLAT_EDGE_MALFORMED_REQUEST',
        'STRANGLER_PASS_THROUGH requires non-empty pass_through_origin_url'
      );
    }
    try {
      const parsed = new URL(directive.pass_through_origin_url);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error('Unsupported scheme');
      }
    } catch {
      throwEdgeError(
        'E_PLAT_EDGE_MALFORMED_REQUEST',
        `Malformed pass_through_origin_url "${directive.pass_through_origin_url}"`
      );
    }
  }
}

/**
 * Checks whether the directive's epoch_id has been drained, superseded, deprecated,
 * or revoked locally or inside S14 ExtensionRegistry.
 */
export function assertEpochNotDrained(params: {
  epochId: number;
  drainedEpochs: ReadonlySet<number>;
  activeEpoch: number;
  extensionRegistry: ExtensionRegistry;
  extensionFamily: ExtensionFamily;
  extensionId: string;
  options?: VercelEdgeRuntimeAdapterOptions;
  ctx?: EdgeExecutionContext;
}): void {
  const {
    epochId,
    drainedEpochs,
    activeEpoch,
    extensionRegistry,
    extensionFamily,
    extensionId,
    options,
    ctx,
  } = params;

  if (drainedEpochs.has(epochId) || epochId < activeEpoch) {
    throwEdgeError(
      'E_PLAT_EDGE_EPOCH_DRAINED',
      `Edge worker epoch ${epochId} is drained (active epoch=${activeEpoch}); rebind to new epoch.`,
      true
    );
  }

  // Consult S14 ExtensionRegistry state for the bound extension
  const activeRecords = extensionRegistry.listFamilyExtensions(extensionFamily);
  const matching = activeRecords.find((rec) => rec.extension_id === extensionId);
  if (matching) {
    if (
      matching.status === 'DRAINING' ||
      matching.status === 'DEPRECATED' ||
      matching.status === 'REVOKED'
    ) {
      throwEdgeError(
        'E_PLAT_EDGE_EPOCH_DRAINED',
        `S14 extension "${extensionId}" epoch ${matching.active_epoch} is ${matching.status}.`,
        true
      );
    }
    if (epochId < matching.active_epoch) {
      throwEdgeError(
        'E_PLAT_EDGE_EPOCH_DRAINED',
        `Requested epoch ${epochId} is drained; S14 active_epoch is ${matching.active_epoch}.`,
        true
      );
    }
  }

  // If S14 read credentials are available, verify exact requested epoch status via ResolveActiveExtension
  const anchors = resolveEdgeTrustAnchors(options, ctx);
  const s14Chain = options?.s14CapTokenChain;
  if (matching && s14Chain && s14Chain.length > 0 && anchors.rootKeySet && anchors.revocationFrontier) {
    const { nowTx, nowUtcMs } = resolveEdgeEvalTimestamps({
      ctx,
      revocationFrontier: anchors.revocationFrontier,
    });
    const record = extensionRegistry.ResolveActiveExtension(
      {
        family: extensionFamily,
        extension_id: extensionId,
        requested_epoch: epochId,
        now_tx: nowTx,
        now_utc_ms: nowUtcMs,
        root_key_set: anchors.rootKeySet,
        revocation_frontier: anchors.revocationFrontier,
        cap_token_chain: s14Chain,
      },
      ctx
    );
    if (
      record.status === 'DRAINING' ||
      record.status === 'DEPRECATED' ||
      record.status === 'REVOKED'
    ) {
      throwEdgeError(
        'E_PLAT_EDGE_EPOCH_DRAINED',
        `S14 epoch ${epochId} for "${extensionId}" has status ${record.status}.`,
        true
      );
    }
  }
}

function assertValidDigest(digest: ContentDigest | null | undefined, label: string): ContentDigest {
  if (
    !digest ||
    typeof digest !== 'object' ||
    typeof digest.digest_hex !== 'string' ||
    !isValidHex64(digest.digest_hex)
  ) {
    throwEdgeError(
      'E_PLAT_EDGE_PROOF_HEADER_MISSING',
      `Required 64-hex attestation digest missing for ${label}`
    );
  }
  return digest;
}

/**
 * Verifies parity proof presence and digest binding for HUMAN_EXPERIENCE and AGENT_SURFACE
 * dispatches (INV-PLAT-003). Optionally verifies S01 ProofReceipt if anchors are configured.
 */
export function verifyDirectiveParityProof(params: {
  directive: EdgeDispatchDirective;
  options?: VercelEdgeRuntimeAdapterOptions;
  ctx?: EdgeExecutionContext;
}): {
  surfaceDigestHex: string;
  parityProofDigestHex: string;
} {
  const { directive, options, ctx } = params;

  if (directive.mode === 'STRANGLER_PASS_THROUGH') {
    return {
      surfaceDigestHex: '0'.repeat(64),
      parityProofDigestHex: '0'.repeat(64),
    };
  }

  const proof: CrossSurfaceParityProof | null = directive.parity_proof;
  if (!proof || typeof proof !== 'object') {
    throwEdgeError(
      'E_PLAT_EDGE_PROOF_HEADER_MISSING',
      `CrossSurfaceParityProof is required for mode "${directive.mode}"`
    );
  }

  const proofDigest = assertValidDigest(proof.proof_digest, 'parity_proof.proof_digest');

  if (
    proof.claim_bijection_verified !== true ||
    proof.affordance_bijection_verified !== true ||
    proof.policy_parity_verified !== true
  ) {
    throwEdgeError(
      'E_PLAT_EDGE_PROOF_HEADER_MISSING',
      'CrossSurfaceParityProof bijection or policy parity flags are not verified'
    );
  }

  let surfaceDigest: ContentDigest;
  if (directive.mode === 'HUMAN_EXPERIENCE') {
    if (!directive.human_surface) {
      throwEdgeError(
        'E_PLAT_EDGE_MALFORMED_REQUEST',
        'HUMAN_EXPERIENCE dispatch requires non-null human_surface'
      );
    }
    surfaceDigest = assertValidDigest(
      directive.human_surface.human_ir_digest,
      'human_surface.human_ir_digest'
    );
    const proofHumanDigest = assertValidDigest(
      proof.human_ir_digest,
      'parity_proof.human_ir_digest'
    );
    if (!contentDigestEquals(surfaceDigest, proofHumanDigest)) {
      throwEdgeError(
        'E_PLAT_EDGE_PROOF_HEADER_MISSING',
        'parity_proof.human_ir_digest does not match human_surface.human_ir_digest'
      );
    }
  } else {
    if (!directive.agent_surface) {
      throwEdgeError(
        'E_PLAT_EDGE_MALFORMED_REQUEST',
        'AGENT_SURFACE dispatch requires non-null agent_surface'
      );
    }
    surfaceDigest = assertValidDigest(
      directive.agent_surface.agent_ir_digest,
      'agent_surface.agent_ir_digest'
    );
    const proofAgentDigest = assertValidDigest(
      proof.agent_ir_digest,
      'parity_proof.agent_ir_digest'
    );
    if (!contentDigestEquals(surfaceDigest, proofAgentDigest)) {
      throwEdgeError(
        'E_PLAT_EDGE_PROOF_HEADER_MISSING',
        'parity_proof.agent_ir_digest does not match agent_surface.agent_ir_digest'
      );
    }
  }

  const anchors = resolveEdgeTrustAnchors(options, ctx);
  if (
    options?.verifyParityReceipt === true &&
    anchors.rootKeySet &&
    anchors.revocationFrontier &&
    anchors.trustedVerifiers
  ) {
    const { nowTx, nowUtcMs } = resolveEdgeEvalTimestamps({
      ctx,
      revocationFrontier: anchors.revocationFrontier,
    });
    const receipt = proof.parity_receipt;
    if (!receipt || typeof receipt !== 'object') {
      throwEdgeError(
        'E_PLAT_EDGE_PROOF_HEADER_MISSING',
        'parity_proof.parity_receipt is missing for cryptographic receipt verification'
      );
    }
    try {
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: receipt.artifact_digest,
          expected_proof_kind: 'PARITY_CERT',
          expected_lattice_scope: buildLatticeScopeFromCoord(proof.target_coord),
          committed_merkle_roots: [receipt.merkle_root],
          trusted_verifiers: anchors.trustedVerifiers,
          root_key_set: anchors.rootKeySet,
          revocation_frontier: anchors.revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwEdgeError('E_PLAT_EDGE_PROOF_HEADER_MISSING', msg);
    }
  }

  return {
    surfaceDigestHex: surfaceDigest.digest_hex,
    parityProofDigestHex: proofDigest.digest_hex,
  };
}
