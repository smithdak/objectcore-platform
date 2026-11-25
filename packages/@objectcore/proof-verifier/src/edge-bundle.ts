import type {
  AssembleProofBundleInput,
  CounterexampleWitness,
  ProofBundle,
  ProofBundleVerificationResult,
  VerifyEdgeRenderInput,
  VerifyProofBundleInput,
  EdgeVerificationResult,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext } from '@objectcore/graph-contracts';
import {
  computeMerkleRoot,
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
  VerifySignature,
} from '@objectcore/tcb-kernel';
import { authorizeProofCapability, buildExactLatticeScope } from './auth.js';
import {
  buildCounterexampleWitness,
  buildSignedProofReceipt,
  compareUtf16,
  computeEdgeAttestationProbeDigest,
  computeEdgeRenderEnvelopeDigest,
  computeProofBundleDigest,
  deepClone,
  signProofDigest,
  sortCounterexampleWitnesses,
  sortProofReceiptsCanonical,
} from './canonical.js';
import {
  throwProofError,
  type ProofVerifierEvent,
  type ProofVerifierOptions,
} from './types.js';

/**
 * OC-CTR-PROOF-003 VerifyEdgeRenderProbe:
 * Verifies signed EdgeRenderEnvelope & EdgeAttestationProbe from an edge PoP
 * against DOM, CSP headers, claim disclosure digests, and contrast/probe invariants.
 */
export function verifyEdgeRenderProbeImpl(
  input: VerifyEdgeRenderInput,
  emitEvent: (event: ProofVerifierEvent) => void,
  ctx?: ContractExecutionContext,
  options?: ProofVerifierOptions
): EdgeVerificationResult {
  authorizeProofCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-PROOF-EDGE-VERIFY',
    targetCoord: input.envelope.target_coord,
    evalTx: input.now_tx,
    nowUtcMs: input.now_utc_ms,
    inputRootKeySet: input.root_key_set,
    inputFrontier: input.revocation_frontier,
    ctx,
    options,
  });

  if (input.probe.probe_principal.id === input.proposer_principal_id) {
    throwProofError(
      'E_PROOF_SELF_ATTESTATION_FORBIDDEN',
      `Probe principal "${input.probe.probe_principal.id}" cannot self-attest own proposal`
    );
  }

  if (
    typeof input.probe.probe_nonce !== 'string' ||
    input.probe.probe_nonce.trim().length === 0
  ) {
    throwProofError(
      'E_PROOF_EDGE_ATTESTATION_INVALID',
      'EdgeAttestationProbe.probe_nonce must be non-empty'
    );
  }

  if (input.probe.pop_region_id !== input.envelope.pop_region_id) {
    throwProofError(
      'E_PROOF_EDGE_ATTESTATION_INVALID',
      `Probe pop_region_id "${input.probe.pop_region_id}" does not match envelope "${input.envelope.pop_region_id}"`
    );
  }

  const envelopeAlg = input.probe.expected_envelope_digest.alg;
  const envelopeDomain = input.probe.expected_envelope_digest.domain;
  const envelopeDigest = computeEdgeRenderEnvelopeDigest(
    input.envelope,
    envelopeAlg,
    envelopeDomain
  );

  if (!contentDigestEquals(input.probe.expected_envelope_digest, envelopeDigest)) {
    throwProofError(
      'E_PROOF_EDGE_ATTESTATION_INVALID',
      'EdgeAttestationProbe.expected_envelope_digest does not match canonical EdgeRenderEnvelope digest'
    );
  }

  // Verify edge_runtime_principal signature over envelopeDigest
  try {
    const edgeSigRes = VerifySignature(
      {
        digest: envelopeDigest,
        signature: input.envelope.edge_signature,
        signer: input.envelope.edge_runtime_principal,
        root_key_set: input.root_key_set,
        revocation_frontier: input.revocation_frontier,
        now_utc_ms: input.now_utc_ms,
      },
      ctx
    );
    if (!edgeSigRes.valid) {
      throw new Error('Invalid edge_signature');
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwProofError(
      'E_PROOF_EDGE_ATTESTATION_INVALID',
      `EdgeRenderEnvelope signature verification failed: ${msg}`
    );
  }

  // Verify probe_principal signature over canonical probe digest
  const probeDigest = computeEdgeAttestationProbeDigest(input.probe, envelopeAlg, 'proof-leaf');
  try {
    const probeSigRes = VerifySignature(
      {
        digest: probeDigest,
        signature: input.probe.probe_signature,
        signer: input.probe.probe_principal,
        root_key_set: input.root_key_set,
        revocation_frontier: input.revocation_frontier,
        now_utc_ms: input.now_utc_ms,
      },
      ctx
    );
    if (!probeSigRes.valid) {
      throw new Error('Invalid probe_signature');
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwProofError(
      'E_PROOF_EDGE_ATTESTATION_INVALID',
      `EdgeAttestationProbe signature verification failed: ${msg}`
    );
  }

  // Zero-drift invariant checks
  const driftFields = new Set<string>();

  if (
    !contentDigestEquals(
      input.envelope.rendered_dom_digest,
      input.envelope.expected_dom_digest
    )
  ) {
    driftFields.add('rendered_dom_digest');
  }

  if (
    !contentDigestEquals(
      input.envelope.rendered_headers_digest,
      input.envelope.expected_csp_digest
    )
  ) {
    driftFields.add('rendered_headers_digest');
  }

  const expectedDisclosures = input.envelope.expected_claim_disclosure_digests;
  const renderedDisclosures = input.envelope.rendered_claim_disclosure_digests;
  const disclosuresMatch =
    expectedDisclosures.length === renderedDisclosures.length &&
    expectedDisclosures.every((exp, idx) => contentDigestEquals(exp, renderedDisclosures[idx]));
  if (!disclosuresMatch) {
    driftFields.add('rendered_claim_disclosure_digests');
  }

  if (input.envelope.observed_contrast_violations !== 0) {
    driftFields.add('observed_contrast_violations');
  }

  if (!input.probe.probe_passed) {
    if (input.probe.drift_fields.length > 0) {
      for (const f of input.probe.drift_fields) {
        driftFields.add(f);
      }
    } else {
      driftFields.add('probe_passed');
    }
  }

  const sortedDriftFields = [...driftFields].sort(compareUtf16);
  const latticeScope = buildExactLatticeScope(input.envelope.target_coord);
  const verifierPrincipal = options?.verifierPrincipal ?? input.probe.probe_principal;
  const validUntilTx = Math.max(input.now_tx, input.cap_token.not_after_tx);
  const validUntilUtcMs = Math.max(input.now_utc_ms, input.cap_token.not_after_utc_ms);

  if (sortedDriftFields.length === 0) {
    const proof_receipt = buildSignedProofReceipt({
      proof_kind: 'EDGE_RENDER',
      artifact_digest: input.envelope.artifact_digest,
      predicate_id: 'OC-PROOF-EDGE-RENDER',
      lattice_scope: latticeScope,
      verifier_principal: verifierPrincipal,
      proposer_principal_id: input.proposer_principal_id,
      issued_at_tx: input.now_tx,
      valid_until_tx: validUntilTx,
      issued_at_utc_ms: input.now_utc_ms,
      valid_until_utc_ms: validUntilUtcMs,
      counterexample_digest: null,
      fallbackSignature: input.probe.probe_signature,
      options,
    });

    const result: EdgeVerificationResult = {
      passed: true,
      pop_region_id: input.envelope.pop_region_id,
      proof_receipt,
      anomaly_receipt: null,
      counterexample: null,
    };

    emitEvent({
      event_id: 'OC-EVT-PROOF-EDGE-ATTESTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: result,
    });

    return result;
  }

  const counterexample: CounterexampleWitness = buildCounterexampleWitness({
    rule_id: 'E_PROOF_EDGE_DRIFT_DETECTED',
    invariant_id: 'INV-PROOF-006',
    target_node_id: input.envelope.envelope_id,
    property_path: sortedDriftFields.join(','),
    observed_value: `drift_fields=[${sortedDriftFields.join(',')}]`,
    expected_constraint: 'zero DOM, CSP header, claim-disclosure, or contrast drift',
  });

  const proof_receipt = buildSignedProofReceipt({
    proof_kind: 'COUNTEREXAMPLE_WITNESS',
    artifact_digest: input.envelope.artifact_digest,
    predicate_id: 'OC-PROOF-EDGE-COUNTEREXAMPLE',
    lattice_scope: latticeScope,
    verifier_principal: verifierPrincipal,
    proposer_principal_id: input.proposer_principal_id,
    issued_at_tx: input.now_tx,
    valid_until_tx: validUntilTx,
    issued_at_utc_ms: input.now_utc_ms,
    valid_until_utc_ms: validUntilUtcMs,
    counterexample_digest: counterexample.witness_digest,
    fallbackSignature: input.probe.probe_signature,
    options,
  });

  const anomaly_receipt = buildSignedProofReceipt({
    proof_kind: 'EDGE_RENDER',
    artifact_digest: input.envelope.artifact_digest,
    predicate_id: 'OC-PROOF-EDGE-ANOMALY',
    lattice_scope: latticeScope,
    verifier_principal: verifierPrincipal,
    proposer_principal_id: input.proposer_principal_id,
    issued_at_tx: input.now_tx,
    valid_until_tx: validUntilTx,
    issued_at_utc_ms: input.now_utc_ms,
    valid_until_utc_ms: validUntilUtcMs,
    counterexample_digest: null,
    fallbackSignature: input.probe.probe_signature,
    options,
  });

  const result: EdgeVerificationResult = {
    passed: false,
    pop_region_id: input.envelope.pop_region_id,
    proof_receipt,
    anomaly_receipt,
    counterexample,
  };

  emitEvent({
    event_id: 'OC-EVT-PROOF-EDGE-ANOMALY',
    emission_guarantee: 'exactly-once-ledger',
    payload: result,
  });

  return result;
}

/**
 * OC-CTR-PROOF-003 AssembleProofBundle:
 * Verifies S01::ProofReceipt[], ParityWitnesses, and CounterexampleWitnesses and commits
 * them into a domain-separated Merkle ProofBundle.
 */
export function assembleProofBundleImpl(
  input: AssembleProofBundleInput,
  emitEvent: (event: ProofVerifierEvent) => void,
  ctx?: ContractExecutionContext,
  options?: ProofVerifierOptions
): ProofBundle {
  authorizeProofCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
    targetCoord: input.target_coord,
    evalTx: input.now_tx,
    nowUtcMs: input.now_utc_ms,
    inputRootKeySet: input.root_key_set,
    inputFrontier: input.revocation_frontier,
    ctx,
    options,
  });

  const expectedLatticeScope = buildExactLatticeScope(input.target_coord);
  const sortedReceipts = sortProofReceiptsCanonical(input.receipts);
  const configuredRoots = options?.getCommittedMerkleRoots
    ? options.getCommittedMerkleRoots()
    : options?.committedMerkleRoots;

  for (const receipt of sortedReceipts) {
    if (receipt.verifier_principal.id === receipt.proposer_principal_id) {
      throwProofError(
        'E_PROOF_SELF_ATTESTATION_FORBIDDEN',
        `ProofReceipt "${receipt.receipt_id}" violates separation of duties`
      );
    }

    try {
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: input.target_artifact_digest,
          expected_proof_kind: receipt.proof_kind,
          expected_lattice_scope: expectedLatticeScope,
          committed_merkle_roots: configuredRoots ?? [receipt.merkle_root],
          trusted_verifiers: input.trusted_verifiers,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const msg = err instanceof Error ? err.message : String(err);
      if (code === 'E_TCB_SELF_ATTESTATION_FORBIDDEN') {
        throwProofError('E_PROOF_SELF_ATTESTATION_FORBIDDEN', msg);
      }
      if (code === 'E_TCB_MERKLE_INCLUSION_FAILED' || code === 'E_TCB_DIGEST_MISMATCH') {
        throwProofError('E_PROOF_MERKLE_COMMIT_FAILED', msg);
      }
      throwProofError('E_PROOF_BUNDLE_INCOMPLETE', msg);
    }
  }

  const presentKinds = new Set(sortedReceipts.map((r) => r.proof_kind));
  for (const reqKind of input.required_proof_kinds) {
    if (!presentKinds.has(reqKind)) {
      throwProofError(
        'E_PROOF_BUNDLE_INCOMPLETE',
        `ProofBundle missing required ProofKind "${reqKind}"`
      );
    }
  }

  const sortedParity = [...input.parity_witnesses].sort((a, b) =>
    compareUtf16(a.witness_id, b.witness_id)
  );
  const sortedCounterexamples = sortCounterexampleWitnesses(input.counterexamples);

  const hasFailure =
    sortedReceipts.some((r) => r.proof_kind === 'COUNTEREXAMPLE_WITNESS') ||
    sortedCounterexamples.length > 0 ||
    sortedParity.some((pw) => !pw.semantic_equivalence_passed);
  const bundle_passed = !hasFailure;

  const leafDigests = sortedReceipts.map((r) => r.receipt_digest);
  const merkle_root = computeMerkleRoot(leafDigests, 'blake3-256');

  const bundleBody: Omit<ProofBundle, 'bundle_digest' | 'compiler_signature'> = {
    bundle_id: input.bundle_id,
    target_artifact_digest: deepClone(input.target_artifact_digest),
    target_coord: deepClone(input.target_coord),
    tx_commit_hash: deepClone(input.tx_commit_hash),
    merkle_root,
    receipts: deepClone(sortedReceipts),
    parity_witnesses: deepClone(sortedParity),
    counterexamples: deepClone(sortedCounterexamples),
    bundle_passed,
    compiled_at_tx: input.now_tx,
    compiler_principal: deepClone(input.compiler_principal),
  };

  const bundle_digest = computeProofBundleDigest(bundleBody, 'blake3-256');
  const compiler_signature = signProofDigest(
    bundle_digest,
    input.compiler_principal,
    options,
    input.compiler_signature
  );

  const bundle: ProofBundle = {
    ...bundleBody,
    bundle_digest,
    compiler_signature,
  };

  emitEvent({
    event_id: 'OC-EVT-PROOF-BUNDLE-COMPILED',
    emission_guarantee: 'exactly-once-ledger',
    payload: bundle,
  });

  return bundle;
}

/**
 * OC-CTR-PROOF-003 VerifyProofBundle:
 * Independently verifies a ProofBundle's canonical digest, domain-separated Merkle root,
 * required ProofKind coverage, and every embedded S01::ProofReceipt.
 */
export function verifyProofBundleImpl(
  input: VerifyProofBundleInput,
  ctx?: ContractExecutionContext,
  options?: ProofVerifierOptions
): ProofBundleVerificationResult {
  authorizeProofCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-PROOF-READ',
    requiredLatticeScope: input.expected_lattice_scope,
    evalTx: input.now_tx,
    nowUtcMs: input.now_utc_ms,
    inputRootKeySet: input.root_key_set,
    inputFrontier: input.revocation_frontier,
    ctx,
    options,
  });

  const { bundle } = input;
  if (!bundle || typeof bundle !== 'object') {
    throwProofError('E_PROOF_MERKLE_COMMIT_FAILED', 'Missing ProofBundle');
  }

  if (!contentDigestEquals(bundle.target_artifact_digest, input.expected_artifact_digest)) {
    throwProofError(
      'E_PROOF_MERKLE_COMMIT_FAILED',
      'ProofBundle.target_artifact_digest does not match expected_artifact_digest'
    );
  }

  const bundleCoordScope = buildExactLatticeScope(bundle.target_coord);
  if (!isLatticeScopeRefinedBy(input.expected_lattice_scope, bundleCoordScope) &&
      !isLatticeScopeRefinedBy(bundleCoordScope, input.expected_lattice_scope)) {
    throwProofError(
      'E_PROOF_BUNDLE_INCOMPLETE',
      'ProofBundle.target_coord is incompatible with expected_lattice_scope'
    );
  }

  // Recompute canonical bundle_digest
  const expectedBundleDigest = computeProofBundleDigest(
    bundle,
    bundle.bundle_digest.alg
  );
  if (!contentDigestEquals(expectedBundleDigest, bundle.bundle_digest)) {
    throwProofError(
      'E_PROOF_MERKLE_COMMIT_FAILED',
      'ProofBundle.bundle_digest does not match canonical bundle body'
    );
  }

  if (options?.verifyCompilerSignature) {
    try {
      const sigRes = VerifySignature(
        {
          digest: bundle.bundle_digest,
          signature: bundle.compiler_signature,
          signer: bundle.compiler_principal,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
      if (!sigRes.valid) {
        throw new Error('Invalid compiler_signature');
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwProofError('E_PROOF_MERKLE_COMMIT_FAILED', msg);
    }
  }

  // Recompute domain-separated Merkle root over sorted receipts
  const sortedReceipts = sortProofReceiptsCanonical(bundle.receipts);
  const expectedMerkleRoot = computeMerkleRoot(
    sortedReceipts.map((r) => r.receipt_digest),
    bundle.merkle_root.alg
  );
  if (!contentDigestEquals(expectedMerkleRoot, bundle.merkle_root)) {
    throwProofError(
      'E_PROOF_MERKLE_COMMIT_FAILED',
      'ProofBundle.merkle_root does not match recomputed domain-separated Merkle root'
    );
  }

  if (
    !bundle.bundle_passed ||
    bundle.counterexamples.length > 0 ||
    sortedReceipts.some((r) => r.proof_kind === 'COUNTEREXAMPLE_WITNESS') ||
    bundle.parity_witnesses.some((pw) => !pw.semantic_equivalence_passed)
  ) {
    throwProofError(
      'E_PROOF_BUNDLE_INCOMPLETE',
      'ProofBundle contains failure counterexamples or bundle_passed == false'
    );
  }

  const presentKinds = new Set(sortedReceipts.map((r) => r.proof_kind));
  for (const reqKind of input.required_proof_kinds) {
    if (!presentKinds.has(reqKind)) {
      throwProofError(
        'E_PROOF_BUNDLE_INCOMPLETE',
        `ProofBundle missing required ProofKind "${reqKind}"`
      );
    }
  }

  const configuredRoots = options?.getCommittedMerkleRoots
    ? options.getCommittedMerkleRoots()
    : options?.committedMerkleRoots;

  for (const receipt of sortedReceipts) {
    try {
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: input.expected_artifact_digest,
          expected_proof_kind: receipt.proof_kind,
          expected_lattice_scope: input.expected_lattice_scope,
          committed_merkle_roots: configuredRoots ?? [bundle.merkle_root, receipt.merkle_root],
          trusted_verifiers: input.trusted_verifiers,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const msg = err instanceof Error ? err.message : String(err);
      if (code === 'E_TCB_MERKLE_INCLUSION_FAILED' || code === 'E_TCB_DIGEST_MISMATCH') {
        throwProofError('E_PROOF_MERKLE_COMMIT_FAILED', msg);
      }
      throwProofError('E_PROOF_BUNDLE_INCOMPLETE', msg);
    }
  }

  return {
    valid: true,
    bundle_digest: deepClone(bundle.bundle_digest),
    merkle_root: deepClone(bundle.merkle_root),
    verified_receipt_count: sortedReceipts.length,
  };
}
