import {
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
  VerifyQuorumAttestation,
} from '@objectcore/capability-tokens';
import {
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
} from '@objectcore/crypto-proofs';
import {
  ContractError,
  type ContractExecutionContext,
  type LatticeCoord,
  type ProofCarryingGuard,
} from '@objectcore/graph-contracts';
import type {
  AxisScope,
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
import {
  computeProofReceiptDigest,
  computeQuorumChallengeDigest,
  computeQuorumNonceDigest,
  formatContentDigestUrn,
} from '@objectcore/tcb-kernel';
import { throwFsmError, type FsmEngineOptions } from './types.js';

const DEFAULT_REQUIRED_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S03'] },
  node_prefixes: ['/subsystems/s03'],
  max_blast_radius_tier: 'LOW',
};

const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

const AXIS_PAIRS: ReadonlyArray<{
  coordKey: keyof LatticeCoord;
  axisKind: 'B' | 'R' | 'L' | 'C';
}> = [
  { coordKey: 'brand', axisKind: 'B' },
  { coordKey: 'region', axisKind: 'R' },
  { coordKey: 'locale', axisKind: 'L' },
  { coordKey: 'channel', axisKind: 'C' },
];

export interface ResolvedTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

export function resolveTrustAnchors(
  options?: FsmEngineOptions,
  inputFrontier?: RevocationFrontier
): ResolvedTrustAnchors {
  return {
    rootKeySet: options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet,
    revocationFrontier:
      inputFrontier ??
      (options?.getRevocationFrontier
        ? options.getRevocationFrontier()
        : options?.revocationFrontier),
    committedMerkleRoots: options?.getCommittedMerkleRoots
      ? options.getCommittedMerkleRoots()
      : options?.committedMerkleRoots,
    trustedVerifiers: options?.getTrustedVerifiers
      ? options.getTrustedVerifiers()
      : options?.trustedVerifiers,
  };
}

export function resolveEvalTimestamps(params: {
  evalTimeNs?: number;
  evalTx?: number;
  ctx?: ContractExecutionContext;
  revocationFrontier?: RevocationFrontier;
}): { nowTx: number; nowUtcMs: number } {
  const nowTx =
    params.ctx?.txTime !== undefined && Number.isFinite(Number(params.ctx.txTime))
      ? Number(params.ctx.txTime)
      : (params.evalTx ?? 0);

  const nowUtcMs =
    params.ctx?.utcNowMs !== undefined
      ? params.ctx.utcNowMs
      : params.evalTimeNs !== undefined && Number.isFinite(params.evalTimeNs)
        ? Math.floor(params.evalTimeNs / 1_000_000)
        : (params.revocationFrontier?.issued_at_utc_ms ?? 0);

  return { nowTx, nowUtcMs };
}

function buildRequiredAxisScope(
  axisKind: 'B' | 'R' | 'L' | 'C',
  value: string,
  tokenAxisScope: AxisScope | undefined,
  options?: FsmEngineOptions
): AxisScope {
  if (options?.latticeRegistry) {
    const expanded = options.latticeRegistry.expandRequiredLatticeScope(
      { brand: value, region: value, locale: value, channel: value },
      {
        brand: tokenAxisScope ?? { mode: 'ALL', values: [] },
        region: tokenAxisScope ?? { mode: 'ALL', values: [] },
        locale: tokenAxisScope ?? { mode: 'ALL', values: [] },
        channel: tokenAxisScope ?? { mode: 'ALL', values: [] },
      }
    );
    return expanded[axisKind === 'B' ? 'brand' : axisKind === 'R' ? 'region' : axisKind === 'L' ? 'locale' : 'channel'];
  }

  const ancestors = options?.getAxisAncestors
    ? [...options.getAxisAncestors(axisKind, value)]
    : value === '*'
      ? ['*']
      : [value, '*'];

  if (tokenAxisScope && tokenAxisScope.mode === 'EXACT_SET') {
    for (const ancestor of ancestors) {
      if (tokenAxisScope.values.includes(ancestor)) {
        return { mode: 'EXACT_SET', values: [ancestor] };
      }
    }
  }
  return { mode: 'EXACT_SET', values: [value] };
}

export function expandLatticeCoordToScope(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null,
  options?: FsmEngineOptions
): LatticeScopeDescriptor {
  if (options?.latticeRegistry && capToken?.lattice_scope) {
    return options.latticeRegistry.expandRequiredLatticeScope(coord, capToken.lattice_scope);
  }
  const out: Partial<LatticeScopeDescriptor> = {};
  for (const { coordKey, axisKind } of AXIS_PAIRS) {
    out[coordKey] = buildRequiredAxisScope(
      axisKind,
      coord[coordKey],
      capToken?.lattice_scope?.[coordKey],
      options
    );
  }
  return out as LatticeScopeDescriptor;
}

export function buildExactLatticeScope(coord: LatticeCoord): LatticeScopeDescriptor {
  return {
    brand: coord.brand === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.brand] },
    region: coord.region === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.region] },
    locale: coord.locale === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.locale] },
    channel: coord.channel === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.channel] },
  };
}

export function authorizeFsmCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  targetCoord?: LatticeCoord;
  evalTimeNs?: number;
  evalTx?: number;
  inputFrontier?: RevocationFrontier;
  ctx?: ContractExecutionContext;
  options?: FsmEngineOptions;
}): PrincipalId {
  const {
    capToken,
    requiredAction,
    targetCoord = ALL_LATTICE_COORD,
    evalTimeNs,
    evalTx,
    inputFrontier,
    ctx,
    options,
  } = params;

  if (!capToken || typeof capToken !== 'object' || !capToken.subject || !capToken.token_digest) {
    throwFsmError(
      'E_FSM_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  const anchors = resolveTrustAnchors(options, inputFrontier);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    evalTx,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  const requiredLatticeScope = expandLatticeCoordToScope(targetCoord, capToken, options);
  const requiredResourceScope = options?.requiredResourceScope ?? DEFAULT_REQUIRED_RESOURCE_SCOPE;

  const mustVerifyTcb =
    options?.requireTcbVerification === true ||
    anchors.rootKeySet !== undefined;

  if (mustVerifyTcb) {
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwFsmError(
        'E_FSM_UNAUTHORIZED_CAPABILITY',
        'Both RootKeySet and RevocationFrontier are required for TCB capability verification'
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
          root_key_set: anchors.rootKeySet,
          revocation_frontier: anchors.revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      return result.leaf_subject;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwFsmError('E_FSM_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Fallback structural verification when instantiated without RootKeySet
  try {
    if (!capToken.token_id || typeof capToken.token_id !== 'string') {
      throwFsmError('E_FSM_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing token_id');
    }
    if (!capToken.signature || !capToken.signature.signature_hex) {
      throwFsmError('E_FSM_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing signature');
    }
    const actions = validateActionList(capToken.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwFsmError(
        'E_FSM_UNAUTHORIZED_CAPABILITY',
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
      throwFsmError(
        'E_FSM_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${capToken.token_id}" is outside dual-clock validity window`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
      throwFsmError(
        'E_FSM_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken lattice_scope does not cover target LatticeCoord'
      );
    }
    if (
      !capToken.resource_scope ||
      !isResourceScopeRefinedBy(requiredResourceScope, capToken.resource_scope, 'E_TCB_CAPABILITY_DENIED')
    ) {
      throwFsmError(
        'E_FSM_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken resource_scope does not cover S03'
      );
    }
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_FSM_UNAUTHORIZED_CAPABILITY') {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwFsmError('E_FSM_UNAUTHORIZED_CAPABILITY', msg);
  }

  return capToken.subject;
}

export interface ProofGateOutcome {
  ok: boolean;
  errorCode: 'E_FSM_GUARD_PROOF_MISSING' | 'E_FSM_GUARD_PROOF_INVALID' | null;
  errorMessage: string | null;
  missingProofKinds: ProofKind[];
  verifiedProofs: ProofReceipt[];
  verifiedHashes: ContentDigest[];
}

export function verifyGuardProofs(params: {
  guard: ProofCarryingGuard;
  proofReceipts: readonly ProofReceipt[];
  subjectDigest: ContentDigest;
  latticeCoord: LatticeCoord;
  revocationFrontier: RevocationFrontier;
  evalTimeNs: number;
  evalTx: number;
  ctx?: ContractExecutionContext;
  options?: FsmEngineOptions;
}): ProofGateOutcome {
  const {
    guard,
    proofReceipts,
    subjectDigest,
    latticeCoord,
    revocationFrontier,
    evalTimeNs,
    evalTx,
    ctx,
    options,
  } = params;

  const anchors = resolveTrustAnchors(options, revocationFrontier);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    evalTx,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });
  const expectedLatticeScope = buildExactLatticeScope(latticeCoord);

  if (guard.required_proofs.length === 0) {
    return {
      ok: true,
      errorCode: null,
      errorMessage: null,
      missingProofKinds: [],
      verifiedProofs: [],
      verifiedHashes: [],
    };
  }

  const missingProofKinds: ProofKind[] = [];
  const verifiedProofs: ProofReceipt[] = [];
  const verifiedHashes: ContentDigest[] = [];
  let firstInvalidError: string | null = null;

  const mustVerifyTcb =
    options?.requireTcbVerification === true ||
    anchors.rootKeySet !== undefined;

  for (const slot of guard.required_proofs) {
    const candidates = proofReceipts.filter((r) =>
      slot.acceptable_proofs.some(
        (pair) => pair.proof_kind === r.proof_kind && pair.predicate_id === r.predicate_id
      )
    );

    if (candidates.length === 0) {
      if (slot.acceptable_proofs.length > 0) {
        missingProofKinds.push(slot.acceptable_proofs[0].proof_kind);
      }
      continue;
    }

    let slotVerified: ProofReceipt | null = null;
    let slotLastError: string | null = null;

    for (const candidate of candidates) {
      try {
        if (mustVerifyTcb) {
          if (!anchors.rootKeySet || !anchors.trustedVerifiers || !anchors.committedMerkleRoots) {
            throwFsmError(
              'E_FSM_GUARD_PROOF_INVALID',
              'Missing RootKeySet, TrustedVerifierRegistry, or committedMerkleRoots for S01 VerifyProofReceipt'
            );
          }
          VerifyProofReceipt(
            {
              receipt: candidate,
              expected_artifact_digest: subjectDigest,
              expected_proof_kind: candidate.proof_kind,
              expected_lattice_scope: expectedLatticeScope,
              committed_merkle_roots: anchors.committedMerkleRoots,
              trusted_verifiers: anchors.trustedVerifiers,
              root_key_set: anchors.rootKeySet,
              revocation_frontier: revocationFrontier,
              now_tx: evalTx,
              now_utc_ms: nowUtcMs,
            },
            ctx
          );
        } else {
          // Structural fallback verification
          if (!contentDigestEquals(candidate.artifact_digest, subjectDigest)) {
            throw new Error('ProofReceipt artifact_digest does not match instance.subject_digest');
          }
          if (!isLatticeScopeRefinedBy(expectedLatticeScope, candidate.lattice_scope)) {
            throw new Error('ProofReceipt lattice_scope does not cover instance.lattice_coord');
          }
          if (candidate.verifier_principal.id === candidate.proposer_principal_id) {
            throw new Error('ProofReceipt verifier_principal cannot equal proposer_principal_id');
          }
          const expectedDigest = computeProofReceiptDigest(
            candidate,
            candidate.receipt_digest.alg,
            'OC-CANON-JSON-v1'
          );
          if (!contentDigestEquals(expectedDigest, candidate.receipt_digest)) {
            throw new Error('ProofReceipt receipt_digest mismatch');
          }
          if (
            candidate.issued_at_tx > nowTx ||
            nowTx > candidate.valid_until_tx ||
            candidate.issued_at_utc_ms > nowUtcMs ||
            nowUtcMs > candidate.valid_until_utc_ms
          ) {
            throw new Error('ProofReceipt outside dual-clock validity window');
          }
        }

        if (guard.max_proof_age_secs !== null && guard.max_proof_age_secs >= 0) {
          const ageMs = nowUtcMs - candidate.issued_at_utc_ms;
          if (ageMs < 0 || ageMs > guard.max_proof_age_secs * 1000) {
            throw new Error(
              `ProofReceipt age ${ageMs}ms exceeds max_proof_age_secs (${guard.max_proof_age_secs}s)`
            );
          }
        }

        slotVerified = candidate;
        break;
      } catch (err) {
        slotLastError = err instanceof Error ? err.message : String(err);
      }
    }

    if (slotVerified) {
      verifiedProofs.push(slotVerified);
      verifiedHashes.push(slotVerified.receipt_digest);
    } else if (firstInvalidError === null) {
      firstInvalidError = slotLastError ?? 'ProofReceipt failed S01 verification';
    }
  }

  if (missingProofKinds.length > 0) {
    return {
      ok: false,
      errorCode: 'E_FSM_GUARD_PROOF_MISSING',
      errorMessage: `Guard "${guard.guard_id}" missing required proof kinds: ${missingProofKinds.join(', ')}`,
      missingProofKinds,
      verifiedProofs,
      verifiedHashes,
    };
  }

  if (firstInvalidError !== null) {
    return {
      ok: false,
      errorCode: 'E_FSM_GUARD_PROOF_INVALID',
      errorMessage: firstInvalidError,
      missingProofKinds: [],
      verifiedProofs,
      verifiedHashes,
    };
  }

  return {
    ok: true,
    errorCode: null,
    errorMessage: null,
    missingProofKinds: [],
    verifiedProofs,
    verifiedHashes,
  };
}

export interface QuorumGateOutcome {
  ok: boolean;
  errorMessage: string | null;
  distinctStepSigners: string[];
  attestationHashes: ContentDigest[];
  consumedNonceDigests: ContentDigest[];
}

export function verifyGuardQuorum(params: {
  guard: ProofCarryingGuard;
  quorumAttestations: readonly QuorumAttestation[];
  subjectDigest: ContentDigest;
  revocationFrontier: RevocationFrontier;
  consumedQuorumNonces: readonly ContentDigest[];
  evalTimeNs: number;
  evalTx: number;
  ctx?: ContractExecutionContext;
  options?: FsmEngineOptions;
}): QuorumGateOutcome {
  const {
    guard,
    quorumAttestations,
    subjectDigest,
    revocationFrontier,
    consumedQuorumNonces,
    evalTimeNs,
    evalTx,
    ctx,
    options,
  } = params;

  if (guard.min_quorum <= 0) {
    return {
      ok: true,
      errorMessage: null,
      distinctStepSigners: [],
      attestationHashes: [],
      consumedNonceDigests: [],
    };
  }

  const anchors = resolveTrustAnchors(options, revocationFrontier);
  const { nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    evalTx,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  const mustVerifyTcb =
    options?.requireTcbVerification === true ||
    anchors.rootKeySet !== undefined;

  const stepSignerIds = new Set<string>();
  const attestationHashes: ContentDigest[] = [];
  const consumedNonceDigests: ContentDigest[] = [];
  const seenNonceUrns = new Set(consumedQuorumNonces.map((d) => formatContentDigestUrn(d)));

  let lastError: string | null = null;

  for (const attestation of quorumAttestations) {
    try {
      if (mustVerifyTcb) {
        if (!anchors.rootKeySet) {
          throw new Error('RootKeySet is required for S01 VerifyQuorumAttestation');
        }
        const res = VerifyQuorumAttestation(
          {
            attestation,
            expected_ceremony_kind: attestation.ceremony_kind,
            expected_target_digest: subjectDigest,
            root_key_set: anchors.rootKeySet,
            revocation_frontier: revocationFrontier,
            consumed_nonces: [...consumedQuorumNonces],
            now_tx: evalTx,
            now_utc_ms: nowUtcMs,
          },
          ctx
        );
        const nonceDigest = computeQuorumNonceDigest(
          attestation.ceremony_kind,
          attestation.target_digest,
          attestation.nonce
        );
        const nonceUrn = formatContentDigestUrn(nonceDigest);
        if (seenNonceUrns.has(nonceUrn)) {
          throw new Error(`Duplicate quorum nonce "${attestation.nonce}" within single step`);
        }
        seenNonceUrns.add(nonceUrn);
        consumedNonceDigests.push(nonceDigest);
        attestationHashes.push(res.attestation_digest);
        for (const signerId of res.signer_ids) {
          stepSignerIds.add(signerId);
        }
      } else {
        if (!contentDigestEquals(attestation.target_digest, subjectDigest)) {
          throw new Error('QuorumAttestation target_digest does not match instance.subject_digest');
        }
        if (
          evalTx < attestation.issued_at_tx ||
          evalTx > attestation.expires_at_tx ||
          nowUtcMs < attestation.issued_at_utc_ms ||
          nowUtcMs > attestation.expires_at_utc_ms
        ) {
          throw new Error('QuorumAttestation outside dual-clock validity window');
        }
        const nonceDigest = computeQuorumNonceDigest(
          attestation.ceremony_kind,
          attestation.target_digest,
          attestation.nonce
        );
        const nonceUrn = formatContentDigestUrn(nonceDigest);
        if (seenNonceUrns.has(nonceUrn)) {
          throw new Error(`QuorumAttestation nonce "${attestation.nonce}" already consumed`);
        }
        const localSeen = new Set<string>();
        for (const sigEntry of attestation.signatures) {
          if (sigEntry.principal_id.principal_class !== 'HUMAN_ROOT') {
            throw new Error(`Non-HUMAN_ROOT quorum signer "${sigEntry.principal_id.id}"`);
          }
          if (localSeen.has(sigEntry.principal_id.id)) {
            throw new Error(`Duplicate quorum signer "${sigEntry.principal_id.id}"`);
          }
          localSeen.add(sigEntry.principal_id.id);
        }
        if (localSeen.size < attestation.threshold_m) {
          throw new Error(`Quorum signatures ${localSeen.size} < threshold ${attestation.threshold_m}`);
        }
        seenNonceUrns.add(nonceUrn);
        consumedNonceDigests.push(nonceDigest);
        attestationHashes.push(computeQuorumChallengeDigest(attestation));
        for (const signerId of localSeen) {
          stepSignerIds.add(signerId);
        }
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
  }

  if (stepSignerIds.size < guard.min_quorum) {
    return {
      ok: false,
      errorMessage:
        lastError ??
        `Guard "${guard.guard_id}" requires min_quorum=${guard.min_quorum}, verified ${stepSignerIds.size} distinct HUMAN_ROOT signers`,
      distinctStepSigners: [...stepSignerIds],
      attestationHashes,
      consumedNonceDigests,
    };
  }

  return {
    ok: true,
    errorMessage: null,
    distinctStepSigners: [...stepSignerIds],
    attestationHashes,
    consumedNonceDigests,
  };
}
