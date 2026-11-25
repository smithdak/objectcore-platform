import {
  ComputeBehavioralTraceHash,
  ComputeIRBundleHash,
  irDigestEquals,
} from '@objectcore/canonical-ir';
import {
  contentDigestEquals,
  isSamePrincipalIdentity,
  VerifyProofReceipt,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import type {
  CertificateVerificationVerdict,
  CounterexampleWitness,
  GenerateCertificateInput,
  MigrationParityCertificate,
  ParityDiscrepancy,
  ParityRulePluginInput,
  ParityRulePluginOutput,
  ParityWaiver,
  RoutingParityProof,
  VerifyCertificateInput,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext } from '@objectcore/graph-contracts';
import { irBundleHashToContentDigest } from '@objectcore/migration-lifter';
import {
  buildCounterexampleWitness,
  buildSignedProofReceipt,
  computeCounterexampleBundleDigest,
  sortCounterexampleWitnesses,
  type ProofVerifierOptions,
} from '@objectcore/proof-verifier';
import type { ContentDigest } from '@objectcore/tcb-contracts';
import {
  ALL_LATTICE_SCOPE,
  authorizeParityCapability,
  verifyParityWaiver,
} from './auth.js';
import {
  compareUtf16,
  computeBehavioralProofDigest,
  computeCertificateBodyDigest,
  computePolicyDigest,
  computeRoutingProofDigest,
  computeSemanticProofDigest,
  deepClone,
  deepFreeze,
  deriveCertificateId,
  isSeverityWaivable,
  resolveParitySigningKey,
  signParityDigest,
  sortDiscrepancies,
} from './canonical.js';
import { evaluateBehavioralPlane } from './plane-behavior.js';
import { evaluateRoutingPlane } from './plane-routing.js';
import { evaluateSemanticPlane } from './plane-semantic.js';
import {
  throwParityError,
  type ParityProver,
  type ParityProverEvent,
  type ParityProverOptions,
} from './types.js';

/**
 * Instantiates the S13 OC-PARITY-PROVER implementing OC-CTR-PARITY-001
 * (`generateCertificate`, `verifyCertificateSignature`, `evaluateParityRulePlugin`).
 */
export function createParityProver(options?: ParityProverOptions): ParityProver {
  const events: ParityProverEvent[] = [];

  function emitEvent(event: ParityProverEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    options?.onEvent?.(frozen);
  }

  function generateCertificate(
    input: GenerateCertificateInput,
    ctx?: ContractExecutionContext
  ): MigrationParityCertificate {
    // 1. S01 Capability Check (OC-CAP-PARITY-CERTIFY)
    authorizeParityCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-PARITY-CERTIFY',
      requiredLatticeScope: input.lattice_scope,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
      requireFullTcb: true,
    });

    // 2. TCB Separation of Duties (AXIOM-TCB-07, INV-PARITY-005)
    if (input.verifier_principal.id === input.proposer_principal_id) {
      throwParityError(
        'E_PARITY_SELF_ATTESTATION_FORBIDDEN',
        `Verifier "${input.verifier_principal.id}" cannot self-attest own proposal`
      );
    }

    // 3. Validate Triple Hash Binding (IRBundle, IRBehavioralTraceBundle, LiftTraceMap, Branch)
    if (!input.ir_bundle || !input.ir_bundle.bundle_hash) {
      throwParityError('E_PARITY_HASH_BINDING_MISMATCH', 'Missing IRBundle or bundle_hash');
    }
    if (!input.baseline_bundle || !input.baseline_bundle.bundle_hash) {
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        'Missing IRBehavioralTraceBundle or bundle_hash'
      );
    }

    let computedIrHash;
    try {
      computedIrHash = ComputeIRBundleHash(
        { alg: input.ir_bundle.bundle_hash.alg, bundle: input.ir_bundle },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        `Failed to compute IRBundle hash: ${msg}`
      );
    }
    if (!irDigestEquals(computedIrHash, input.ir_bundle.bundle_hash)) {
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        'IRBundle.bundle_hash does not match recomputed S10 canonical digest'
      );
    }

    let computedBaselineHash;
    try {
      computedBaselineHash = ComputeBehavioralTraceHash(input.baseline_bundle, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        `Failed to compute IRBehavioralTraceBundle hash: ${msg}`
      );
    }
    if (!irDigestEquals(computedBaselineHash, input.baseline_bundle.bundle_hash)) {
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        'IRBehavioralTraceBundle.bundle_hash does not match recomputed S10 canonical digest'
      );
    }

    const irBundleHash = irBundleHashToContentDigest(input.ir_bundle);
    if (!contentDigestEquals(input.trace_map.ir_bundle_hash, irBundleHash)) {
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        'LiftTraceMap.ir_bundle_hash does not match IRBundle.bundle_hash'
      );
    }
    if (input.trace_map.branch_id !== input.r1_branch_id) {
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        `LiftTraceMap.branch_id "${input.trace_map.branch_id}" does not match r1_branch_id "${input.r1_branch_id}"`
      );
    }
    if (!contentDigestEquals(input.trace_map.branch_commit_hash, input.r1_branch_commit_hash)) {
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        'LiftTraceMap.branch_commit_hash does not match r1_branch_commit_hash'
      );
    }

    // 4. Evaluate All 3 Parity Planes
    const routingEval = evaluateRoutingPlane(input);
    const semanticEval = evaluateSemanticPlane(input, options, ctx);
    const behaviorEval = evaluateBehavioralPlane(input, options, ctx);

    let certRouting: RoutingParityProof = routingEval.proof;
    const certSemantic = semanticEval.proof;
    const certBehavior = behaviorEval.proof;

    const allDiscrepancies: ParityDiscrepancy[] = sortDiscrepancies([
      ...certRouting.discrepancies,
      ...certSemantic.discrepancies,
      ...certBehavior.discrepancies,
    ]);

    // 5. Verify Candidate ParityWaivers & Enforce Policy Bounds (INV-PARITY-003)
    const validWaiversByDigest = new Map<string, ParityWaiver>();
    for (const waiver of input.candidate_waivers) {
      const check = verifyParityWaiver({
        waiver,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
      });
      if (!check.valid) {
        throwParityError(
          'E_PARITY_WAIVER_INVALID_OR_EXPIRED',
          check.reason ?? 'Invalid or expired ParityWaiver'
        );
      }
      const key = `${waiver.discrepancy_digest.alg}:${waiver.discrepancy_digest.digest_hex}`;
      if (!validWaiversByDigest.has(key)) {
        validWaiversByDigest.set(key, deepClone(waiver));
      }
    }

    const signedWaivers: ParityWaiver[] = [];
    const waivedDigestKeys = new Set<string>();
    const unwaivedDiscrepancies: ParityDiscrepancy[] = [];

    for (const disc of allDiscrepancies) {
      const key = `${disc.discrepancy_digest.alg}:${disc.discrepancy_digest.digest_hex}`;
      const matchedWaiver = validWaiversByDigest.get(key);
      if (matchedWaiver) {
        if (disc.severity === 'CRITICAL' && input.policy.forbid_critical_waivers) {
          throwParityError(
            'E_PARITY_CRITICAL_WAIVER_FORBIDDEN',
            `Policy forbids waiving CRITICAL discrepancy "${disc.route_or_entity_ref}" (${disc.discrepancy_digest.digest_hex})`
          );
        }
        if (!isSeverityWaivable(disc.severity, input.policy)) {
          throwParityError(
            'E_PARITY_WAIVER_INVALID_OR_EXPIRED',
            `Discrepancy severity "${disc.severity}" exceeds policy max_waivable_severity "${input.policy.max_waivable_severity}"`
          );
        }
        if (!waivedDigestKeys.has(key)) {
          waivedDigestKeys.add(key);
          signedWaivers.push(matchedWaiver);
        }
      } else {
        unwaivedDiscrepancies.push(disc);
      }
    }

    signedWaivers.sort((a, b) => compareUtf16(a.waiver_id, b.waiver_id));

    for (const waiver of signedWaivers) {
      emitEvent({
        event_id: 'OC-EVT-PARITY-WAIVER-APPLIED',
        emission_guarantee: 'exactly-once-ledger',
        payload: waiver,
      });
    }

    // Update unwaived_404_5xx_count on RoutingParityProof if any 404/5xx discrepancies were waived
    if (routingEval.unexpected404Or5xxRefs.size > 0) {
      let unwaived4045xx = 0;
      for (const hex of routingEval.unexpected404Or5xxRefs) {
        const key = `${irBundleHash.alg}:${hex}`;
        if (!waivedDigestKeys.has(key)) {
          unwaived4045xx++;
        }
      }
      if (unwaived4045xx !== certRouting.unwaived_404_5xx_count) {
        const updatedBody: Omit<RoutingParityProof, 'proof_digest'> = {
          total_routes_checked: certRouting.total_routes_checked,
          ir_route_coverage_pct: certRouting.ir_route_coverage_pct,
          corpus_coverage_pct: certRouting.corpus_coverage_pct,
          status_equivalence_passed: certRouting.status_equivalence_passed,
          canonical_hreflang_symmetric: certRouting.canonical_hreflang_symmetric,
          redirect_cycles_detected: certRouting.redirect_cycles_detected,
          unwaived_404_5xx_count: unwaived4045xx,
          discrepancies: certRouting.discrepancies,
        };
        certRouting = {
          ...updatedBody,
          proof_digest: computeRoutingProofDigest(updatedBody, irBundleHash.alg),
        };
      }
    }

    // 6. Determine Verdict & CounterexampleWitness Digests
    const verdict =
      allDiscrepancies.length === 0 && input.quarantined_effects.length === 0
        ? 'PASS'
        : unwaivedDiscrepancies.length === 0
          ? 'PASS_WITH_WAIVERS'
          : 'FAIL';

    const witnesses: CounterexampleWitness[] =
      verdict === 'FAIL'
        ? sortCounterexampleWitnesses(
            unwaivedDiscrepancies.map((disc) =>
              buildCounterexampleWitness(
                {
                  rule_id: `PARITY_${disc.plane}_CHECK`,
                  invariant_id: 'INV-PARITY-002',
                  target_node_id: disc.route_or_entity_ref,
                  property_path: `${disc.plane.toLowerCase()}.${disc.route_or_entity_ref}`,
                  observed_value: disc.actual_summary,
                  expected_constraint: disc.expected_summary,
                },
                irBundleHash.alg
              )
            )
          )
        : [];

    const counterexampleWitnessDigests: ContentDigest[] = witnesses.map(
      (w) => w.witness_digest
    );

    const issuedAtTx = input.now_tx;
    const validUntilTx = Math.max(input.now_tx, input.cap_token.not_after_tx);
    const issuedAtUtcMs = input.now_utc_ms;
    const expiresAtUtcMs =
      input.now_utc_ms + Math.max(0, input.policy.max_certificate_ttl_ms);

    const certId = deriveCertificateId({
      ir_bundle_hash: irBundleHash,
      baseline_hash: input.baseline_bundle.bundle_hash,
      r1_branch_id: input.r1_branch_id,
      r1_branch_commit_hash: input.r1_branch_commit_hash,
      issued_at_tx: issuedAtTx,
      issued_at_utc_ms: issuedAtUtcMs,
    });
    const policyDigest = computePolicyDigest(input.policy, irBundleHash.alg);

    const certBody: Omit<
      MigrationParityCertificate,
      'cert_digest' | 'parity_proof_receipt' | 'signature'
    > = {
      cert_id: certId,
      ir_bundle_hash: deepClone(irBundleHash),
      baseline_hash: deepClone(input.baseline_bundle.bundle_hash),
      r1_branch_id: input.r1_branch_id,
      r1_branch_commit_hash: deepClone(input.r1_branch_commit_hash),
      lattice_scope: deepClone(input.lattice_scope),
      policy_digest: policyDigest,
      cert_routing: certRouting,
      cert_semantic: certSemantic,
      cert_behavior: certBehavior,
      signed_waivers: signedWaivers,
      verdict,
      counterexample_witness_digests: counterexampleWitnessDigests,
      issued_at_tx: issuedAtTx,
      valid_until_tx: validUntilTx,
      issued_at_utc_ms: issuedAtUtcMs,
      expires_at_utc_ms: expiresAtUtcMs,
      verifier_principal: deepClone(input.verifier_principal),
    };

    const certDigest = computeCertificateBodyDigest(certBody, irBundleHash.alg);

    // 7. Attach S01::ProofReceipt & Sign Certificate
    const verifierPrivKey = resolveParitySigningKey(input.verifier_principal, options);
    const proofOpts: ProofVerifierOptions = {
      verifierPrivateKey: verifierPrivKey,
      verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
      verifierPrincipal: input.verifier_principal,
    };

    const counterexampleBundleDigest =
      verdict === 'FAIL'
        ? computeCounterexampleBundleDigest(
            {
              artifact_digest: certDigest,
              target_coord: {
                brand: '*',
                region: '*',
                locale: '*',
                channel: '*',
              },
              witnesses,
            },
            irBundleHash.alg
          )
        : null;

    const parityProofReceipt = buildSignedProofReceipt({
      proof_kind: verdict === 'FAIL' ? 'COUNTEREXAMPLE_WITNESS' : 'PARITY_CERT',
      artifact_digest: certDigest,
      predicate_id: 'OC-PROOF-MIGRATION-PARITY',
      lattice_scope: input.lattice_scope,
      verifier_principal: input.verifier_principal,
      proposer_principal_id: input.proposer_principal_id,
      issued_at_tx: issuedAtTx,
      valid_until_tx: validUntilTx,
      issued_at_utc_ms: issuedAtUtcMs,
      valid_until_utc_ms: expiresAtUtcMs,
      counterexample_digest: counterexampleBundleDigest,
      options: proofOpts,
      alg: irBundleHash.alg,
    });

    const signature = signParityDigest(certDigest, input.verifier_principal, options);

    const certificate: MigrationParityCertificate = {
      ...certBody,
      parity_proof_receipt: parityProofReceipt,
      cert_digest: certDigest,
      signature,
    };

    if (verdict === 'FAIL') {
      emitEvent({
        event_id: 'OC-EVT-PARITY-CERT-FAILED',
        emission_guarantee: 'exactly-once-ledger',
        payload: certificate,
      });
    } else {
      emitEvent({
        event_id: 'OC-EVT-PARITY-CERT-ISSUED',
        emission_guarantee: 'exactly-once-ledger',
        payload: certificate,
      });
    }

    return certificate;
  }

  function verifyCertificateSignature(
    input: VerifyCertificateInput,
    ctx?: ContractExecutionContext
  ): CertificateVerificationVerdict {
    const cert = input.certificate;

    // 1. S01 Capability Check (OC-CAP-PARITY-VERIFY)
    authorizeParityCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-PARITY-VERIFY',
      requiredLatticeScope: cert?.lattice_scope ?? ALL_LATTICE_SCOPE,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
      requireFullTcb: true,
    });

    const rejectionCodes = new Set<string>();
    let validSignature = true;
    let validProofReceipt = true;
    let bindingMatched = true;
    let waiversValid = true;
    let expired = false;

    if (!cert || typeof cert !== 'object' || !cert.cert_digest || !cert.parity_proof_receipt) {
      return {
        valid_signature: false,
        valid_proof_receipt: false,
        binding_matched: false,
        waivers_valid: false,
        expired: false,
        verdict: 'FAIL',
        valid_for_cutover: false,
        rejection_codes: ['E_PARITY_DIGEST_MISMATCH'],
      };
    }

    // 2. Triple Hash Binding Verification (never echo certificate fields)
    if (!contentDigestEquals(cert.ir_bundle_hash, input.expected_ir_bundle_hash)) {
      bindingMatched = false;
      rejectionCodes.add('E_PARITY_HASH_BINDING_MISMATCH');
    }
    if (!irDigestEquals(cert.baseline_hash, input.expected_baseline_hash)) {
      bindingMatched = false;
      rejectionCodes.add('E_PARITY_HASH_BINDING_MISMATCH');
    }
    if (!contentDigestEquals(cert.r1_branch_commit_hash, input.expected_r1_branch_commit_hash)) {
      bindingMatched = false;
      rejectionCodes.add('E_PARITY_BRANCH_COMMIT_MISMATCH');
    }

    // 3. Recompute Sub-Proof Digests & Canonical cert_digest
    if (cert.cert_digest.domain !== 'parity-cert') {
      rejectionCodes.add('E_PARITY_DIGEST_MISMATCH');
    } else {
      const alg = cert.cert_digest.alg;
      const expectedRoutingDigest = computeRoutingProofDigest(cert.cert_routing, alg);
      const expectedSemanticDigest = computeSemanticProofDigest(cert.cert_semantic, alg);
      const expectedBehaviorDigest = computeBehavioralProofDigest(cert.cert_behavior, alg);
      const expectedCertDigest = computeCertificateBodyDigest(cert, alg);

      if (
        !contentDigestEquals(expectedRoutingDigest, cert.cert_routing.proof_digest) ||
        !contentDigestEquals(expectedSemanticDigest, cert.cert_semantic.proof_digest) ||
        !contentDigestEquals(expectedBehaviorDigest, cert.cert_behavior.proof_digest) ||
        !contentDigestEquals(expectedCertDigest, cert.cert_digest)
      ) {
        rejectionCodes.add('E_PARITY_DIGEST_MISMATCH');
      }
    }

    // 4. Separation of Duties & Certificate Signature Verification
    if (
      cert.verifier_principal.id === cert.parity_proof_receipt.proposer_principal_id ||
      !isSamePrincipalIdentity(cert.verifier_principal, cert.parity_proof_receipt.verifier_principal)
    ) {
      validSignature = false;
      rejectionCodes.add(
        cert.verifier_principal.id === cert.parity_proof_receipt.proposer_principal_id
          ? 'E_PARITY_SELF_ATTESTATION_FORBIDDEN'
          : 'E_PARITY_SIGNATURE_INVALID'
      );
    }

    try {
      const sigRes = VerifySignature(
        {
          digest: cert.cert_digest,
          signature: cert.signature,
          signer: cert.verifier_principal,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
      if (!sigRes.valid) {
        validSignature = false;
        rejectionCodes.add('E_PARITY_SIGNATURE_INVALID');
      }
    } catch {
      validSignature = false;
      rejectionCodes.add('E_PARITY_SIGNATURE_INVALID');
    }

    // 5. Merkle ProofReceipt Verification (S01::VerifyProofReceipt)
    const expectedProofKind =
      cert.verdict === 'FAIL' ? 'COUNTEREXAMPLE_WITNESS' : 'PARITY_CERT';
    try {
      const receiptRes = VerifyProofReceipt(
        {
          receipt: cert.parity_proof_receipt,
          expected_artifact_digest: cert.cert_digest,
          expected_proof_kind: expectedProofKind,
          expected_lattice_scope: cert.lattice_scope,
          committed_merkle_roots: input.committed_merkle_roots,
          trusted_verifiers: input.trusted_verifiers,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
      if (!receiptRes.verified) {
        validProofReceipt = false;
        rejectionCodes.add('E_PARITY_PROOF_RECEIPT_INVALID');
      }
    } catch (err) {
      const code = (err as { code?: string })?.code;
      validProofReceipt = false;
      if (code === 'E_TCB_PROOF_EXPIRED') {
        expired = true;
        rejectionCodes.add('E_PARITY_CERTIFICATE_EXPIRED');
      }
      rejectionCodes.add('E_PARITY_PROOF_RECEIPT_INVALID');
    }

    // 6. Dual-Clock Certificate Freshness
    if (
      !Number.isFinite(input.now_tx) ||
      !Number.isFinite(input.now_utc_ms) ||
      input.now_tx < cert.issued_at_tx ||
      input.now_tx > cert.valid_until_tx ||
      input.now_utc_ms < cert.issued_at_utc_ms ||
      input.now_utc_ms > cert.expires_at_utc_ms
    ) {
      expired = true;
      rejectionCodes.add('E_PARITY_CERTIFICATE_EXPIRED');
    }

    // 7. Re-Verify Signed Waivers & Discrepancy Coverage
    const allDiscrepancies = [
      ...cert.cert_routing.discrepancies,
      ...cert.cert_semantic.discrepancies,
      ...cert.cert_behavior.discrepancies,
    ];
    const verifiedWaiverKeys = new Set<string>();
    for (const waiver of cert.signed_waivers) {
      const wCheck = verifyParityWaiver({
        waiver,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
      });
      if (!wCheck.valid) {
        waiversValid = false;
        rejectionCodes.add('E_PARITY_WAIVER_INVALID_OR_EXPIRED');
      } else {
        verifiedWaiverKeys.add(
          `${waiver.discrepancy_digest.alg}:${waiver.discrepancy_digest.digest_hex}`
        );
      }
    }

    if (cert.verdict === 'PASS' && allDiscrepancies.length > 0) {
      waiversValid = false;
      rejectionCodes.add('E_PARITY_WAIVER_INVALID_OR_EXPIRED');
    }
    if (cert.verdict === 'PASS_WITH_WAIVERS') {
      for (const disc of allDiscrepancies) {
        const key = `${disc.discrepancy_digest.alg}:${disc.discrepancy_digest.digest_hex}`;
        if (!verifiedWaiverKeys.has(key)) {
          waiversValid = false;
          rejectionCodes.add('E_PARITY_WAIVER_INVALID_OR_EXPIRED');
        }
      }
    }

    const verdictAllowed = cert.verdict === 'PASS' || cert.verdict === 'PASS_WITH_WAIVERS';
    const validForCutover =
      validSignature &&
      validProofReceipt &&
      bindingMatched &&
      waiversValid &&
      !expired &&
      verdictAllowed &&
      rejectionCodes.size === 0;

    return {
      valid_signature: validSignature,
      valid_proof_receipt: validProofReceipt,
      binding_matched: bindingMatched,
      waivers_valid: waiversValid,
      expired,
      verdict: cert.verdict,
      valid_for_cutover: validForCutover,
      rejection_codes: [...rejectionCodes].sort(compareUtf16),
    };
  }

  function evaluateParityRulePlugin(
    input: ParityRulePluginInput,
    ctx?: ContractExecutionContext
  ): ParityRulePluginOutput {
    const cert = input.certificate;

    authorizeParityCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-PARITY-CERTIFY',
      requiredLatticeScope: cert?.lattice_scope ?? ALL_LATTICE_SCOPE,
      options,
      ctx,
      requireFullTcb: false,
    });

    if (!cert || typeof cert !== 'object' || !cert.cert_digest) {
      throwParityError('E_PARITY_HASH_BINDING_MISMATCH', 'Missing MigrationParityCertificate');
    }

    if (!contentDigestEquals(cert.r1_branch_commit_hash, input.expected_branch_commit_hash)) {
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        'Certificate r1_branch_commit_hash does not match expected_branch_commit_hash'
      );
    }

    const expectedCertDigest = computeCertificateBodyDigest(cert, cert.cert_digest.alg);
    if (!contentDigestEquals(expectedCertDigest, cert.cert_digest)) {
      throwParityError(
        'E_PARITY_HASH_BINDING_MISMATCH',
        'Certificate cert_digest does not match canonical certificate body'
      );
    }

    const passed =
      (cert.verdict === 'PASS' || cert.verdict === 'PASS_WITH_WAIVERS') &&
      cert.counterexample_witness_digests.length === 0;

    return {
      predicate_id: 'OC-PROOF-MIGRATION-PARITY',
      passed,
      verdict: cert.verdict,
      counterexample_witness_digests: deepClone(cert.counterexample_witness_digests),
    };
  }

  return {
    generateCertificate,
    verifyCertificateSignature,
    evaluateParityRulePlugin,
    getEvents: () => [...events],
  };
}
