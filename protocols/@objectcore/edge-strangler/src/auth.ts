import {
  computeCapabilityTokenDigest,
  VerifyCapability,
  VerifyQuorumAttestation,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  contentDigestEquals,
  formatContentDigestUrn,
  generateEd25519Keypair,
  signDigestEd25519,
  VerifyProofReceipt,
} from '@objectcore/crypto-proofs';
import type { ContractExecutionContext } from '@objectcore/graph-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofKind,
  ProofReceipt,
  QuorumAttestation,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import { deepClone } from './canonical.js';
import {
  throwCutoverError,
  type CutoverOrchestratorOptions,
  type TelemetryVerifierConfig,
} from './types.js';

export const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const DEFAULT_S20_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S20'] },
  node_prefixes: ['/subsystems/s20'],
  max_blast_radius_tier: 'LOW',
};

export interface InternalBridgeAuthority {
  rootPrincipal: PrincipalId;
  rootPrivateKeyPem: string;
  telemetryVerifier: TelemetryVerifierConfig;
}

export function createInternalBridgeAuthority(): InternalBridgeAuthority {
  const rootKp = generateEd25519Keypair();
  const telemetryKp = generateEd25519Keypair();
  const zeroDigest: ContentDigest = {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  };

  const kernelMeasurement = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { kernel: 'edge-strangler-s20' },
  });

  const rootPrincipal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:edge-strangler-s20-bridge',
    key_id: 's20-bridge-root-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: zeroDigest,
    kernel_measurement_digest: null,
  };

  const telemetryPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:edge-strangler-s20-telemetry',
    key_id: 's20-telemetry-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: telemetryKp.publicKeyHex,
    trust_anchor_digest: zeroDigest,
    kernel_measurement_digest: kernelMeasurement,
  };

  return {
    rootPrincipal,
    rootPrivateKeyPem: rootKp.privateKeyPem,
    telemetryVerifier: {
      principal: telemetryPrincipal,
      privateKeyPem: telemetryKp.privateKeyPem,
      proposerPrincipalId: 'oc:principal:system-kernel:edge-strangler-s20-proposer',
    },
  };
}

export function mintSignedCapabilityToken(params: {
  tokenId: string;
  issuer: PrincipalId;
  issuerPrivateKeyPem: string;
  subject: PrincipalId;
  actions: string[];
  subsystemIds: string[];
  nodePrefixes: string[];
  latticeScope?: LatticeScopeDescriptor;
  notBeforeTx: number;
  notAfterTx: number;
  notBeforeUtcMs: number;
  notAfterUtcMs: number;
  revocationEpoch: number;
  nonce: string;
}): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: params.tokenId,
    issuer: deepClone(params.issuer),
    subject: deepClone(params.subject),
    actions: [...params.actions],
    lattice_scope: deepClone(params.latticeScope ?? ALL_LATTICE_SCOPE),
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'EXACT_SET', values: [...params.subsystemIds] },
      node_prefixes: [...params.nodePrefixes],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: params.notBeforeTx,
    not_after_tx: params.notAfterTx,
    not_before_utc_ms: params.notBeforeUtcMs,
    not_after_utc_ms: params.notAfterUtcMs,
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: params.revocationEpoch,
    nonce: params.nonce,
  };
  const tokenDigest = computeCapabilityTokenDigest(body);
  return {
    ...body,
    token_digest: tokenDigest,
    signature: signDigestEd25519(tokenDigest, params.issuer, params.issuerPrivateKeyPem),
  };
}

export function createInternalUnverifiedBridgeToken(
  tokenId: string,
  actions: string[],
  subsystemId: string
): CapabilityToken {
  const principal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: `oc:principal:system-kernel:edge-strangler-s20-${subsystemId.toLowerCase()}`,
    key_id: `s20-${subsystemId.toLowerCase()}-k1`,
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: '0'.repeat(64),
    trust_anchor_digest: {
      alg: 'blake3-256',
      domain: 'root-set',
      digest_hex: '0'.repeat(64),
    },
    kernel_measurement_digest: {
      alg: 'blake3-256',
      domain: 'root-set',
      digest_hex: '0'.repeat(64),
    },
  };
  const body: CapabilityTokenBody = {
    token_id: tokenId,
    issuer: principal,
    subject: principal,
    actions: [...actions],
    lattice_scope: deepClone(ALL_LATTICE_SCOPE),
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'EXACT_SET', values: [subsystemId] },
      node_prefixes: [`/subsystems/${subsystemId.toLowerCase()}`],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: 0,
    not_after_tx: Number.MAX_SAFE_INTEGER,
    not_before_utc_ms: Number.MIN_SAFE_INTEGER,
    not_after_utc_ms: Number.MAX_SAFE_INTEGER,
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: `${tokenId}-nonce`,
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: principal.key_id,
      key_epoch: principal.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

export function authorizeCutoverCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  requiredLatticeScope?: LatticeScopeDescriptor;
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  options?: CutoverOrchestratorOptions;
  ctx?: ContractExecutionContext;
}): PrincipalId {
  const {
    capToken,
    requiredAction,
    requiredLatticeScope = ALL_LATTICE_SCOPE,
    rootKeySet: sessionRootKeySet,
    revocationFrontier: sessionFrontier,
    nowTx,
    nowUtcMs,
    options,
    ctx,
  } = params;

  if (!capToken || typeof capToken !== 'object' || !capToken.token_digest || !capToken.subject) {
    throwCutoverError(
      'E_CUTOVER_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for "${requiredAction}"`
    );
  }

  const rootKeySet = sessionRootKeySet ?? options?.rootKeySet;
  const revocationFrontier = sessionFrontier ?? options?.revocationFrontier;

  if (!rootKeySet || !revocationFrontier) {
    throwCutoverError(
      'E_CUTOVER_UNAUTHORIZED_CAPABILITY',
      `RootKeySet and RevocationFrontier are required to verify "${requiredAction}"`
    );
  }

  const tokenChain = options?.resolveTokenChain
    ? options.resolveTokenChain(capToken)
    : [capToken];
  const requiredResourceScope = options?.requiredResourceScope ?? DEFAULT_S20_RESOURCE_SCOPE;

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
    throwCutoverError(
      'E_CUTOVER_UNAUTHORIZED_CAPABILITY',
      `Capability verification failed for "${requiredAction}": ${msg}`
    );
  }
}

export function verifyCutoverProofReceipt(params: {
  receipt: ProofReceipt;
  expectedArtifactDigest: ContentDigest;
  expectedProofKind: ProofKind;
  expectedPredicateId?: string;
  expectedLatticeScope: LatticeScopeDescriptor;
  committedMerkleRoots: readonly ContentDigest[];
  trustedVerifiers: TrustedVerifierRegistry;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  emittedTelemetryReceipts?: ReadonlyMap<string, ProofReceipt>;
  internalTelemetryPrincipal?: PrincipalId;
  ctx?: ContractExecutionContext;
}): void {
  const {
    receipt,
    expectedArtifactDigest,
    expectedProofKind,
    expectedPredicateId,
    expectedLatticeScope,
    committedMerkleRoots,
    trustedVerifiers,
    rootKeySet,
    revocationFrontier,
    nowTx,
    nowUtcMs,
    emittedTelemetryReceipts,
    internalTelemetryPrincipal,
    ctx,
  } = params;

  if (!receipt || typeof receipt !== 'object' || !receipt.receipt_digest) {
    throwCutoverError(
      'E_CUTOVER_FSM_GUARD_REJECTED',
      `Missing ProofReceipt for expected kind "${expectedProofKind}"`
    );
  }

  if (expectedPredicateId && receipt.predicate_id !== expectedPredicateId) {
    throwCutoverError(
      'E_CUTOVER_FSM_GUARD_REJECTED',
      `ProofReceipt predicate_id "${receipt.predicate_id}" does not match expected "${expectedPredicateId}"`
    );
  }

  let effectiveRoots = committedMerkleRoots;
  let effectiveVerifiers = trustedVerifiers;

  if (
    expectedProofKind === 'CANARY_TELEMETRY' &&
    emittedTelemetryReceipts &&
    internalTelemetryPrincipal
  ) {
    const urn = formatContentDigestUrn(receipt.receipt_digest);
    const minted = emittedTelemetryReceipts.get(urn);
    if (minted && contentDigestEquals(minted.merkle_root, receipt.merkle_root)) {
      effectiveRoots = [...committedMerkleRoots, minted.merkle_root];
      const existingList = trustedVerifiers.verifiers_by_kind?.CANARY_TELEMETRY ?? [];
      const anchoredTelemetryPrincipal: PrincipalId = {
        ...deepClone(internalTelemetryPrincipal),
        trust_anchor_digest: deepClone(rootKeySet.root_set_digest),
      };
      effectiveVerifiers = {
        ...trustedVerifiers,
        verifiers_by_kind: {
          ...trustedVerifiers.verifiers_by_kind,
          CANARY_TELEMETRY: [...existingList, anchoredTelemetryPrincipal],
        },
      };
    }
  }

  VerifyProofReceipt(
    {
      receipt,
      expected_artifact_digest: expectedArtifactDigest,
      expected_proof_kind: expectedProofKind,
      expected_lattice_scope: expectedLatticeScope,
      committed_merkle_roots: [...effectiveRoots],
      trusted_verifiers: effectiveVerifiers,
      root_key_set: rootKeySet,
      revocation_frontier: revocationFrontier,
      now_tx: nowTx,
      now_utc_ms: nowUtcMs,
    },
    ctx
  );
}

export function verifyCutoverQuorumAttestation(params: {
  attestation: QuorumAttestation;
  expectedTargetDigest: ContentDigest;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  consumedNonces: readonly ContentDigest[];
  nowTx: number;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
}): void {
  const {
    attestation,
    expectedTargetDigest,
    rootKeySet,
    revocationFrontier,
    consumedNonces,
    nowTx,
    nowUtcMs,
    ctx,
  } = params;

  if (!attestation || typeof attestation !== 'object') {
    throwCutoverError('E_CUTOVER_FSM_GUARD_REJECTED', 'Missing QuorumAttestation');
  }

  VerifyQuorumAttestation(
    {
      attestation,
      expected_ceremony_kind: attestation.ceremony_kind,
      expected_target_digest: expectedTargetDigest,
      root_key_set: rootKeySet,
      revocation_frontier: revocationFrontier,
      consumed_nonces: [...consumedNonces],
      now_tx: nowTx,
      now_utc_ms: nowUtcMs,
    },
    ctx
  );
}

export function buildSignedTelemetryProofReceipt(params: {
  receiptId: string;
  artifactDigest: ContentDigest;
  latticeScope: LatticeScopeDescriptor;
  verifierPrincipal: PrincipalId;
  verifierPrivateKeyPem: string;
  proposerPrincipalId: string;
  rootSetDigest: ContentDigest;
  issuedAtTx: number;
  validUntilTx: number;
  issuedAtUtcMs: number;
  validUntilUtcMs: number;
}): ProofReceipt {
  const anchoredVerifier: PrincipalId = {
    ...deepClone(params.verifierPrincipal),
    trust_anchor_digest: deepClone(params.rootSetDigest),
  };

  const body = {
    receipt_id: params.receiptId,
    proof_kind: 'CANARY_TELEMETRY' as const,
    artifact_digest: deepClone(params.artifactDigest),
    predicate_id: 'OC-PROOF-CANARY-TELEMETRY',
    lattice_scope: deepClone(params.latticeScope),
    verifier_principal: anchoredVerifier,
    proposer_principal_id: params.proposerPrincipalId,
    issued_at_tx: params.issuedAtTx,
    valid_until_tx: params.validUntilTx,
    issued_at_utc_ms: params.issuedAtUtcMs,
    valid_until_utc_ms: params.validUntilUtcMs,
    counterexample_digest: null,
  };

  const receiptDigest = computeProofReceiptDigest(body, 'blake3-256', 'OC-CANON-JSON-v1');
  const merkleRoot = computeMerkleRoot([receiptDigest], 'blake3-256');
  const signature = signDigestEd25519(
    receiptDigest,
    anchoredVerifier,
    params.verifierPrivateKeyPem
  );

  return {
    ...body,
    merkle_root: merkleRoot,
    merkle_leaf_index: 0,
    merkle_inclusion_path: [],
    receipt_digest: receiptDigest,
    signature,
  };
}
