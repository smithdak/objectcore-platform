import { computeCapabilityTokenDigest, type CapabilityTokenBody } from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
} from '@objectcore/crypto-proofs';
import type { ClaimClosurePolicy, RankedDecisionDirective } from '@objectcore/decision-contracts';
import { compareUtf16, deepClone, toCanonicalAst } from '@objectcore/dual-compiler';
import type { ResolvedProjection } from '@objectcore/graph-contracts';
import type {
  AutonomyTier,
  CapabilityToken,
  ContentDigest,
  DomainKind,
  PrincipalId,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import { GLOBAL_LATTICE_SCOPE } from './types.js';

export interface ObjectCoreWebIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
}

export interface DefaultWebTrustUniverse {
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  makeFreshFrontier: (nowTx: number, nowUtcMs: number) => RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  responder: ObjectCoreWebIdentity;
  verifier: ObjectCoreWebIdentity;
  proposerPrincipalId: string;
  internalBridgeToken: CapabilityToken;
}

export function digestWebValue(domain: DomainKind, value: unknown): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(value) as never,
  });
}

export function computeDomDigest(html: string): ContentDigest {
  return digestWebValue('node', { kind: 'dom-html', html });
}

export function computeCspDigest(csp: string): ContentDigest {
  return digestWebValue('node', { kind: 'csp-header', csp });
}

export function createDefaultWebTrustUniverse(
  nowTx = 0,
  nowUtcMs = 0
): DefaultWebTrustUniverse {
  const rootKp = generateEd25519Keypair();
  const responderKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();

  const trustAnchorDigest = digestWebValue('root-set', {
    substrate: 'objectcore.ai',
    subsystem: 'S22',
    component: 'objectcore-web',
  });

  const rootPrincipal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:objectcore-web-custodian',
    key_id: 'objectcore-web-root-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: deepClone(trustAnchorDigest),
  };

  const responderPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:objectcore-web-responder',
    key_id: 'objectcore-web-responder-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: responderKp.publicKeyHex,
    trust_anchor_digest: deepClone(trustAnchorDigest),
    kernel_measurement_digest: digestWebValue('root-set', {
      role: 'responder',
      package: '@objectcore/objectcore-web',
    }),
  };

  const verifierPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:objectcore-web-verifier',
    key_id: 'objectcore-web-verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: deepClone(trustAnchorDigest),
    kernel_measurement_digest: digestWebValue('root-set', {
      role: 'verifier',
      package: '@objectcore/objectcore-web',
    }),
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: deepClone(trustAnchorDigest),
    active_principals: [rootPrincipal, responderPrincipal, verifierPrincipal],
    epoch: 1,
  };

  const makeFreshFrontier = (tx: number, utcMs: number): RevocationFrontier => {
    const frontierBody = {
      frontier_epoch: 1,
      issued_at_tx: tx,
      issued_at_utc_ms: utcMs,
      max_staleness_ms: 86_400_000,
      revoked_token_merkle_root: computeRevocationMerkleRoot([]),
      revoked_token_digests: [] as ContentDigest[],
      revoked_principal_ids: [] as string[],
      revoked_key_ids: [] as string[],
      signer_principal: rootPrincipal,
    };
    const frontierDigest = digestWebValue('revocation', frontierBody);
    return {
      ...frontierBody,
      frontier_digest: frontierDigest,
      signature: signDigestEd25519(frontierDigest, rootPrincipal, rootKp.privateKeyHex),
    };
  };

  const revocationFrontier = makeFreshFrontier(nowTx, nowUtcMs);

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: digestWebValue('root-set', {
      verifiers: [verifierPrincipal.id, responderPrincipal.id],
    }),
    verifiers_by_kind: {
      PARITY_CERT: [verifierPrincipal, responderPrincipal],
      DESIGN_A11Y: [verifierPrincipal, responderPrincipal],
      CLAIM_EVIDENCE: [verifierPrincipal, responderPrincipal],
      EDGE_RENDER: [verifierPrincipal, responderPrincipal],
    },
  };

  const tokenBody: CapabilityTokenBody = {
    token_id: 'tok-s22-objectcore-web-internal-bridge',
    issuer: rootPrincipal,
    subject: responderPrincipal,
    actions: [
      'OC-CAP-BOOT-SERVE',
      'OC-CAP-GRAPH-READ',
      'OC-CAP-GRAPH-WRITE',
      'OC-CAP-GRAPH-SCHEMA-WRITE',
      'OC-CAP-GRAPH-LATTICE-WRITE',
      'OC-CAP-GRAPH-BRANCH-FORK',
      'OC-CAP-SURF-COMPILE',
      'OC-CAP-SURF-PROVE',
      'OC-CAP-SURF-READ',
      'OC-CAP-PROOF-COMPILE',
      'OC-CAP-PROOF-VERIFY-CLAIM',
      'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
      'OC-CAP-PROOF-READ',
      'OC-CAP-PROTO-QUERY',
    ],
    lattice_scope: deepClone(GLOBAL_LATTICE_SCOPE),
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['/'],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: 0,
    not_after_tx: 1_000_000_000,
    not_before_utc_ms: 0,
    not_after_utc_ms: 9_999_999_999_999,
    max_delegation_depth: 2,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 1,
    nonce: 's22-objectcore-web-bridge-nonce',
  };
  const token_digest = computeCapabilityTokenDigest(tokenBody, 'blake3-256', 'OC-CANON-JSON-v1');
  const internalBridgeToken: CapabilityToken = {
    ...tokenBody,
    token_digest,
    signature: signDigestEd25519(token_digest, rootPrincipal, rootKp.privateKeyHex),
  };

  return {
    rootKeySet,
    revocationFrontier,
    makeFreshFrontier,
    trustedVerifiers,
    responder: {
      principal: responderPrincipal,
      privateKeyHex: responderKp.privateKeyHex,
    },
    verifier: {
      principal: verifierPrincipal,
      privateKeyHex: verifierKp.privateKeyHex,
    },
    proposerPrincipalId: 'oc:principal:autonomous:objectcore-web-proposer',
    internalBridgeToken,
  };
}

export function buildDefaultClaimPolicy(): ClaimClosurePolicy {
  return {
    min_confidence_bps: 7000,
    max_derivation_depth: 4,
    allow_descriptive_uncited: false,
    strict_contradiction_fail: true,
  };
}

export function buildPinnedDirective(params: {
  routePath: string;
  projection: ResolvedProjection;
  engineIdentity: ObjectCoreWebIdentity;
  autonomyTier?: AutonomyTier;
  requiresHumanSignoff?: boolean;
}): RankedDecisionDirective {
  const {
    routePath,
    projection,
    engineIdentity,
    autonomyTier = 'A2',
    requiresHumanSignoff = false,
  } = params;

  const actionIds = new Set<string>();
  const sortedNodes = [...projection.resolved_nodes].sort((a, b) =>
    compareUtf16(a.node_id, b.node_id)
  );
  for (const node of sortedNodes) {
    if (node.node_kind === 'Affordance' && typeof node.payload.action_id === 'string') {
      actionIds.add(node.payload.action_id);
    }
    const meta = node.payload.affordance_metadata;
    if (meta && typeof meta === 'object' && !Array.isArray(meta)) {
      for (const actId of Object.keys(meta)) {
        actionIds.add(actId);
      }
    }
  }
  if (actionIds.size === 0) {
    actionIds.add('explore_surface');
  }

  const sortedActionIds = [...actionIds].sort(compareUtf16);
  const selectedActionId = sortedActionIds[0]!;
  const fallbackActionId = sortedActionIds[sortedActionIds.length - 1]!;

  const ranked_candidates = sortedActionIds.map((action_id, idx) => ({
    action_id,
    expected_uplift_bps: Math.max(0, 200 - idx * 25),
    ci_low_bps: Math.max(0, 100 - idx * 25),
    ci_high_bps: 300 - idx * 20,
    propensity_milli: 1000,
    lexicographic_feasible: true,
    estimated_blast_radius: 'LOW' as const,
  }));

  const seed_digest = digestWebValue('ir-bundle', {
    route_path: routePath,
    projection_digest: projection.projection_digest,
  });
  const causal_trace_digest = digestWebValue('ir-bundle', {
    tx_commit_hash: projection.tx_commit_hash,
    target_coord: projection.target_coord,
    route_path: routePath,
  });

  const body = {
    directive_id: `dir:web:${seed_digest.digest_hex.slice(0, 16)}`,
    tx_commit_hash: deepClone(projection.tx_commit_hash),
    target_coord: deepClone(projection.target_coord),
    selected_action_id: selectedActionId,
    ranked_candidates,
    fallback_action_id: fallbackActionId,
    effective_autonomy_tier: autonomyTier,
    requires_human_signoff: requiresHumanSignoff,
    seed_digest,
    causal_trace_digest,
  };

  const directive_digest = digestWebValue('ir-bundle', body);
  const engine_signature: SignatureEnvelope = signDigestEd25519(
    directive_digest,
    engineIdentity.principal,
    engineIdentity.privateKeyHex
  );

  return {
    ...body,
    directive_digest,
    engine_principal: deepClone(engineIdentity.principal),
    engine_signature,
  };
}
