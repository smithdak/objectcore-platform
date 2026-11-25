import {
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import type { AgentActionEnvelope } from '@objectcore/company-contracts';
import {
  ComputeCanonicalDigest,
  generateEd25519Keypair,
  signDigestEd25519,
} from '@objectcore/crypto-proofs';
import type { RankedDecisionDirective } from '@objectcore/decision-contracts';
import type { LatticeCoord, ResolvedProjection } from '@objectcore/graph-contracts';
import type {
  AutonomyTier,
  AxisScope,
  CanonicalValueAST,
  CapabilityToken,
  ContentDigest,
  HashAlg,
  LatticeScopeDescriptor,
  PrincipalId,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import { createDefaultKernelIdentity } from '@objectcore/tcb-kernel';
import { GLOBAL_LATTICE_SCOPE, type BootstrapSigningIdentity } from './types.js';

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Deep-clones JSON-compatible structures while stripping undefined properties. */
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

/** Converts any JSON-compatible value into a canonically sorted CanonicalValueAST. */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || value === undefined) {
    return null;
  }
  if (
    typeof value === 'boolean' ||
    typeof value === 'number' ||
    typeof value === 'string'
  ) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalAst(item));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, CanonicalValueAST> = {};
    for (const key of Object.keys(record).sort(compareUtf16)) {
      const v = record[key];
      if (v !== undefined) {
        out[key] = toCanonicalAst(v);
      }
    }
    return out;
  }
  throw new Error(`Unsupported value type during canonicalization: ${typeof value}`);
}

/** Builds an exact LatticeScopeDescriptor covering a single LatticeCoord. */
export function buildExactLatticeScope(coord: LatticeCoord): LatticeScopeDescriptor {
  const axisFromValue = (val: string): AxisScope =>
    val === '*'
      ? { mode: 'ALL', values: [] }
      : { mode: 'EXACT_SET', values: [val] };

  return {
    brand: axisFromValue(coord.brand),
    region: axisFromValue(coord.region),
    locale: axisFromValue(coord.locale),
    channel: axisFromValue(coord.channel),
  };
}

/** Builds a covering LatticeScopeDescriptor across a list of LatticeCoords. */
export function buildCoveringLatticeScope(
  coords: readonly LatticeCoord[]
): LatticeScopeDescriptor {
  if (coords.length === 0) {
    return deepClone(GLOBAL_LATTICE_SCOPE);
  }
  const collectAxis = (key: keyof LatticeCoord): AxisScope => {
    const values = new Set<string>();
    for (const coord of coords) {
      const val = coord[key];
      if (val === '*') {
        return { mode: 'ALL', values: [] };
      }
      values.add(val);
    }
    return {
      mode: 'EXACT_SET',
      values: [...values].sort(compareUtf16),
    };
  };

  return {
    brand: collectAxis('brand'),
    region: collectAxis('region'),
    locale: collectAxis('locale'),
    channel: collectAxis('channel'),
  };
}

/** Signs a ContentDigest using Ed25519 with the given PrincipalId metadata. */
export function signBootstrapDigest(
  digest: ContentDigest,
  signer: PrincipalId,
  privateKey: string
): SignatureEnvelope {
  return signDigestEd25519(
    digest,
    {
      id: signer.id,
      key_id: signer.key_id,
      key_epoch: signer.key_epoch,
    },
    privateKey
  );
}

/** Computes canonical ContentDigest over an AgentActionEnvelope body (excluding digest & signature). */
export function computeAgentActionEnvelopeDigest(
  envelope: Omit<AgentActionEnvelope, 'envelope_digest' | 'agent_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const body: Record<string, unknown> = {
    envelope_id: envelope.envelope_id,
    agent_role: envelope.agent_role,
    agent_principal: envelope.agent_principal,
    capability_token_chain: envelope.capability_token_chain,
    protocol_session_id: envelope.protocol_session_id,
    protocol_verb: envelope.protocol_verb,
    target_branch_id: envelope.target_branch_id,
    lattice_coord: envelope.lattice_coord,
    proof_receipt_digests: envelope.proof_receipt_digests,
    root_key_set: envelope.root_key_set,
    revocation_frontier: envelope.revocation_frontier,
    now_tx: envelope.now_tx,
    now_utc_ms: envelope.now_utc_ms,
  };
  if (
    envelope._preservedExtensions &&
    Object.keys(envelope._preservedExtensions).length > 0
  ) {
    body._preservedExtensions = envelope._preservedExtensions;
  }

  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(body),
  });
}

/** Creates a SYSTEM_KERNEL identity for the S22 bootstrap kernel anchored to trustAnchorDigest. */
export function createBootstrapKernelIdentity(
  trustAnchorDigest?: ContentDigest
): BootstrapSigningIdentity {
  const base = createDefaultKernelIdentity(trustAnchorDigest);
  return {
    principal: {
      ...base.principal,
      id: 'oc:principal:system-kernel:bootstrap-kernel-s22',
      key_id: 'oc-s22-bootstrap-kernel-k1',
    },
    privateKeyHex: base.privateKeyHex,
  };
}

/** Creates a distinct SYSTEM_KERNEL parity/boot verifier identity for separation of duties. */
export function createBootstrapVerifierIdentity(
  trustAnchorDigest?: ContentDigest
): BootstrapSigningIdentity {
  const kp = generateEd25519Keypair();
  const anchor =
    trustAnchorDigest ??
    ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { component: 's22-bootstrap-verifier-anchor' },
    });
  const measurement = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { component: 's22-bootstrap-verifier-measurement' },
  });
  return {
    principal: {
      principal_class: 'SYSTEM_KERNEL',
      id: 'oc:principal:system-kernel:bootstrap-verifier-s22',
      key_id: 'oc-s22-bootstrap-verifier-k1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: kp.publicKeyHex,
      trust_anchor_digest: deepClone(anchor),
      kernel_measurement_digest: measurement,
    },
    privateKeyHex: kp.privateKeyHex,
  };
}

/** Creates a signed SYSTEM_KERNEL CapabilityToken for internal S02/S06/S07/S14 orchestration. */
export function createInternalBridgeToken(params: {
  identity: BootstrapSigningIdentity;
  actions: readonly string[];
  tokenId: string;
  latticeScope?: LatticeScopeDescriptor;
  notAfterTx?: number;
  notAfterUtcMs?: number;
  maxDelegationDepth?: number;
}): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: params.tokenId,
    issuer: deepClone(params.identity.principal),
    subject: deepClone(params.identity.principal),
    actions: [...params.actions],
    lattice_scope: deepClone(params.latticeScope ?? GLOBAL_LATTICE_SCOPE),
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: 0,
    not_after_tx: params.notAfterTx ?? 1_000_000_000,
    not_before_utc_ms: 0,
    not_after_utc_ms: params.notAfterUtcMs ?? 9_999_999_999_999,
    max_delegation_depth: params.maxDelegationDepth ?? 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: `nonce-${params.tokenId}`,
  };
  const token_digest = computeCapabilityTokenDigest(
    body,
    'blake3-256',
    'OC-CANON-JSON-v1'
  );
  const signature = signBootstrapDigest(
    token_digest,
    params.identity.principal,
    params.identity.privateKeyHex
  );
  return {
    ...body,
    token_digest,
    signature,
  };
}

/** Synthesizes a deterministic RankedDecisionDirective pinned to projection tx_commit_hash and coord. */
export function synthesizeDogfoodDirective(params: {
  projection: ResolvedProjection;
  surfaceRoute: string | null;
  identity: BootstrapSigningIdentity;
}): RankedDecisionDirective {
  const { projection, surfaceRoute, identity } = params;
  const routeSlug = (surfaceRoute ?? '/').replace(/[^a-zA-Z0-9._-]/g, '_');
  const directiveBody = {
    directive_id: `dir:s22:${projection.tx_commit_hash.digest_hex.slice(0, 12)}:${routeSlug}`,
    tx_commit_hash: deepClone(projection.tx_commit_hash),
    target_coord: deepClone(projection.target_coord),
    selected_action_id: 'dogfood.serve',
    ranked_candidates: [],
    fallback_action_id: 'dogfood.serve',
    effective_autonomy_tier: 'A1' as AutonomyTier,
    requires_human_signoff: false,
    seed_digest: deepClone(projection.projection_digest),
    causal_trace_digest: deepClone(projection.projection_digest),
    engine_principal: deepClone(identity.principal),
  };
  const directive_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(directiveBody),
  });
  const engine_signature = signBootstrapDigest(
    directive_digest,
    identity.principal,
    identity.privateKeyHex
  );
  return {
    ...directiveBody,
    directive_digest,
    engine_signature,
  };
}
