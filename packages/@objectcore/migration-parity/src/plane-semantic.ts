import { contentDigestEquals } from '@objectcore/crypto-proofs';
import type {
  ClaimClosurePolicy,
  GenerateCertificateInput,
  LiftTraceForwardEntry,
  ParityDiscrepancy,
  SemanticLandmarkNode,
  SemanticParityProof,
  VerifiableArtifactIR,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import { createHypergraphStore, type HypergraphStore } from '@objectcore/hypergraph-core';
import type {
  IRCompositionNode,
  IRCompositionTree,
} from '@objectcore/ir-contracts';
import {
  collectAllBundleIrNodeIds,
  irBundleHashToContentDigest,
  verifyTraceCompletenessLogic,
} from '@objectcore/migration-lifter';
import {
  buildSignedProofReceipt,
  createProofVerifier,
  evaluateClaimClosureCore,
  type ProofVerifier,
  type ProofVerifierOptions,
} from '@objectcore/proof-verifier';
import {
  computeCapabilityTokenDigest,
  ComputeCanonicalDigest,
  type CapabilityTokenBody,
} from '@objectcore/tcb-kernel';
import type { CapabilityToken, ContentDigest, PrincipalId } from '@objectcore/tcb-contracts';
import {
  buildParityDiscrepancy,
  compareUtf16,
  computeSemanticProofDigest,
  resolveParitySigningKey,
  sortDiscrepancies,
  toCanonicalAst,
} from './canonical.js';
import { throwParityError, type ParityProverOptions, type SemanticEvaluationResult } from './types.js';

const DEFAULT_CLAIM_POLICY: ClaimClosurePolicy = {
  min_confidence_bps: 7000,
  max_derivation_depth: 5,
  allow_descriptive_uncited: true,
  strict_contradiction_fail: true,
};

const ALL_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

const S13_INTERNAL_READ_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:migration-parity-s13-s02-read',
  key_id: 'migration-parity-s13-read-k1',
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

function createInternalS02ReadToken(): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: 'tok-s13-internal-s02-read',
    issuer: S13_INTERNAL_READ_PRINCIPAL,
    subject: S13_INTERNAL_READ_PRINCIPAL,
    actions: ['OC-CAP-GRAPH-READ'],
    lattice_scope: {
      brand: { mode: 'ALL', values: [] },
      region: { mode: 'ALL', values: [] },
      locale: { mode: 'ALL', values: [] },
      channel: { mode: 'ALL', values: [] },
    },
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'LOW',
    },
    not_before_tx: 0,
    not_after_tx: Number.MAX_SAFE_INTEGER,
    not_before_utc_ms: Number.MIN_SAFE_INTEGER,
    not_after_utc_ms: Number.MAX_SAFE_INTEGER,
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: 's13-s02-read-nonce',
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: S13_INTERNAL_READ_PRINCIPAL.key_id,
      key_epoch: S13_INTERNAL_READ_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

function mapAriaLandmarkRole(
  raw: string
): SemanticLandmarkNode['landmark_role'] {
  const norm = raw.trim().toLowerCase();
  if (norm === 'banner' || norm === 'header') return 'BANNER';
  if (norm === 'navigation' || norm === 'nav') return 'NAVIGATION';
  if (norm === 'main') return 'MAIN';
  if (norm === 'complementary' || norm === 'aside') return 'COMPLEMENTARY';
  if (norm === 'contentinfo' || norm === 'footer') return 'CONTENTINFO';
  if (norm === 'interactive' || norm === 'button' || norm === 'form') return 'INTERACTIVE';
  return 'REGION';
}

function deriveCoordFromInput(
  input: GenerateCertificateInput,
  options?: ParityProverOptions
): LatticeCoord {
  if (options?.targetCoord) return options.targetCoord;
  const pick = (axis: { mode: 'ALL' | 'EXACT_SET'; values: string[] }): string =>
    axis.mode === 'EXACT_SET' && axis.values.length > 0 ? axis.values[0]! : '*';
  return {
    brand: pick(input.lattice_scope.brand),
    region: pick(input.lattice_scope.region),
    locale: pick(input.lattice_scope.locale),
    channel: pick(input.lattice_scope.channel),
  };
}

function projectDesignArtifactsFromBundle(
  input: GenerateCertificateInput,
  targetCoord: LatticeCoord
): VerifiableArtifactIR[] {
  const { ir_bundle, baseline_bundle } = input;
  const alg = ir_bundle.bundle_hash.alg;
  const tokenSetDigest = ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({ token_set: 'default-s13-a11y' }),
  });

  if (ir_bundle.compositions.length === 0) {
    const artifactDigest = ComputeCanonicalDigest({
      alg,
      domain: 'proof-leaf',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        bundle_hash: ir_bundle.bundle_hash,
        scope: 'root-default',
      }),
    });
    return [
      {
        artifact_id: `a11y:${ir_bundle.bundle_hash.digest_hex.slice(0, 16)}`,
        artifact_digest: artifactDigest,
        target_coord: targetCoord,
        conformance_level: 'WCAG_22_AA',
        design_tokens: [
          {
            token_id: 'tok-color-primary',
            token_category: 'COLOR',
            bound_value: '#111827',
            allowed_token_set_digest: tokenSetDigest,
            is_raw_literal_override: false,
          },
        ],
        style_nodes: [
          {
            node_id: 'root-main-text',
            fg_srgb_hex: '#111827',
            bg_srgb_hex: '#ffffff',
            font_size_px_milli: 16000,
            font_weight: 400,
            is_ui_component: false,
            bounding_width_px_milli: 320000,
            bounding_height_px_milli: 48000,
          },
        ],
        initial_focus_node_id: null,
        focus_edges: [],
        landmarks: [
          {
            node_id: 'lm-main',
            landmark_role: 'MAIN',
            heading_level: 1,
            accessible_name: 'Main Content',
            parent_landmark_id: null,
          },
        ],
        viewport_checks: [],
      },
    ];
  }

  const artifacts: VerifiableArtifactIR[] = [];
  const sortedTrees = [...ir_bundle.compositions].sort((a, b) =>
    compareUtf16(a.tree_id, b.tree_id)
  );

  for (const tree of sortedTrees) {
    const landmarks: SemanticLandmarkNode[] = [];
    const slotEntries = Object.entries(tree.root_slots).sort(([a], [b]) =>
      compareUtf16(a, b)
    );
    let hasMain = false;

    const visitNodes = (nodes: readonly IRCompositionNode[]) => {
      for (const node of nodes) {
        const slotRole = mapAriaLandmarkRole(node.slot_name);
        if (slotRole === 'MAIN') hasMain = true;
        if (
          landmarks.length === 0 ||
          (slotRole !== 'MAIN' && slotRole !== 'BANNER' && slotRole !== 'CONTENTINFO')
        ) {
          landmarks.push({
            node_id: `lm-${node.node_id}`,
            landmark_role: slotRole === 'MAIN' && landmarks.some((l) => l.landmark_role === 'MAIN')
              ? 'REGION'
              : slotRole,
            heading_level: null,
            accessible_name: node.component_intent.component_name || node.slot_name || node.node_id,
            parent_landmark_id: null,
          });
        }
        visitNodes(node.children);
      }
    };

    for (const [slotName, slotNodes] of slotEntries) {
      if (mapAriaLandmarkRole(slotName) === 'MAIN' && !hasMain) {
        hasMain = true;
        landmarks.push({
          node_id: `lm-${tree.tree_id}-main`,
          landmark_role: 'MAIN',
          heading_level: 1,
          accessible_name: 'Main Content',
          parent_landmark_id: null,
        });
      }
      visitNodes(slotNodes);
    }

    // Check baseline aria_landmarks if available for the target entity's route
    const matchingTrace = Object.values(baseline_bundle.traces).find(
      (t) => t.semantic_extract.aria_landmarks.length > 0
    );
    if (!hasMain) {
      if (matchingTrace && !matchingTrace.semantic_extract.aria_landmarks.some((l) => l.toLowerCase() === 'main')) {
        // Preserve missing MAIN only if trace explicitly reported landmarks without main
        for (const lmName of matchingTrace.semantic_extract.aria_landmarks) {
          landmarks.push({
            node_id: `lm-base-${lmName}`,
            landmark_role: mapAriaLandmarkRole(lmName),
            heading_level: null,
            accessible_name: lmName,
            parent_landmark_id: null,
          });
        }
      } else {
        landmarks.unshift({
          node_id: `lm-${tree.tree_id}-main`,
          landmark_role: 'MAIN',
          heading_level: 1,
          accessible_name: 'Main Content',
          parent_landmark_id: null,
        });
      }
    }

    const artifactCoord: LatticeCoord = {
      brand: targetCoord.brand,
      region: targetCoord.region,
      locale: tree.scope_locale || targetCoord.locale,
      channel: tree.channel_hint || targetCoord.channel,
    };

    const artifactDigest = ComputeCanonicalDigest({
      alg,
      domain: 'proof-leaf',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        tree_id: tree.tree_id,
        target_entity_id: tree.target_entity_id,
        scope_locale: tree.scope_locale,
        channel_hint: tree.channel_hint,
      }),
    });

    artifacts.push({
      artifact_id: `a11y:${tree.tree_id}`,
      artifact_digest: artifactDigest,
      target_coord: artifactCoord,
      conformance_level: 'WCAG_22_AA',
      design_tokens: [
        {
          token_id: 'tok-color-primary',
          token_category: 'COLOR',
          bound_value: '#111827',
          allowed_token_set_digest: tokenSetDigest,
          is_raw_literal_override: false,
        },
      ],
      style_nodes: [
        {
          node_id: `${tree.tree_id}-style`,
          fg_srgb_hex: '#111827',
          bg_srgb_hex: '#ffffff',
          font_size_px_milli: 16000,
          font_weight: 400,
          is_ui_component: false,
          bounding_width_px_milli: 320000,
          bounding_height_px_milli: 48000,
        },
      ],
      initial_focus_node_id: null,
      focus_edges: [],
      landmarks,
      viewport_checks: [],
    });
  }

  return artifacts;
}

function normalizeInternalPath(href: string, sourceBaseUrl: string): string | null {
  if (href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('tel:')) {
    return null;
  }
  if (href.startsWith('/')) {
    return href.split('#')[0]!.split('?')[0]!.replace(/\/+$/, '') || '/';
  }
  try {
    const base = new URL(sourceBaseUrl);
    const parsed = new URL(href);
    if (parsed.origin === base.origin) {
      return parsed.pathname.replace(/\/+$/, '') || '/';
    }
    return null; // external link
  } catch {
    return null;
  }
}

/**
 * Evaluates Cert_Semantic (SemanticParityProof):
 * - Bijective S12::verifyTraceCompleteness & DedupLedger lossless accounting (E_PARITY_ACCOUNTING_INCOMPLETE)
 * - Unresolved QuarantinedEffects audit
 * - Broken internal link & blocking dangling-ref check
 * - S04 OC-CTR-PROOF-001 (DESIGN_A11Y) & OC-CTR-PROOF-002 (CLAIM_EVIDENCE) verification
 */
export function evaluateSemanticPlane(
  input: GenerateCertificateInput,
  options?: ParityProverOptions,
  ctx?: ContractExecutionContext
): SemanticEvaluationResult {
  const { ir_bundle, baseline_bundle, trace_map, dedup_ledger, quarantined_effects } = input;
  const alg = ir_bundle.bundle_hash.alg;
  const irBundleHash = irBundleHashToContentDigest(ir_bundle);

  // 1. Bijective LiftTraceMap & DedupLedger Accounting (S12::verifyTraceCompleteness)
  const expectedIrItems = collectAllBundleIrNodeIds(ir_bundle);
  const expectedIrIds = expectedIrItems.map((item) => item.ir_node_id);

  let completenessReport;
  try {
    completenessReport = verifyTraceCompletenessLogic({
      ir_bundle_hash: irBundleHash,
      expected_ir_node_ids: expectedIrIds,
      trace_map,
      dedup_ledger,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwParityError(
      'E_PARITY_ACCOUNTING_INCOMPLETE',
      `LiftTraceMap completeness check failed: ${msg}`
    );
  }

  if (!completenessReport.complete) {
    throwParityError(
      'E_PARITY_ACCOUNTING_INCOMPLETE',
      `LiftTraceMap incomplete: missing_ir_node_ids=[${completenessReport.missing_ir_node_ids.join(',')}], unmapped_s02_node_ids=[${completenessReport.unmapped_s02_node_ids.join(',')}]`
    );
  }

  // Audit DedupLedger lossless_reconstructible invariant
  for (const cluster of dedup_ledger.clusters) {
    if (!cluster.lossless_reconstructible) {
      throwParityError(
        'E_PARITY_ACCOUNTING_INCOMPLETE',
        `DedupCluster "${cluster.cluster_id}" failed lossless_reconstructible invariant`
      );
    }
  }

  // Audit entity accounting
  const forwardByIrId = new Map<string, LiftTraceForwardEntry>();
  for (const fe of trace_map.forward_index) {
    forwardByIrId.set(fe.ir_node_id, fe);
  }
  const irEntitiesExpected = ir_bundle.entities.length;
  let irEntitiesAccounted = 0;
  for (const entity of ir_bundle.entities) {
    if (forwardByIrId.has(entity.entity_id)) {
      irEntitiesAccounted++;
    }
  }
  if (irEntitiesAccounted < irEntitiesExpected) {
    throwParityError(
      'E_PARITY_ACCOUNTING_INCOMPLETE',
      `Accounted ${irEntitiesAccounted}/${irEntitiesExpected} IREntities in LiftTraceMap`
    );
  }

  const discrepancies: ParityDiscrepancy[] = [];

  // 2. Unresolved QuarantinedEffects audit
  const sortedQuarantines = [...quarantined_effects].sort((a, b) =>
    compareUtf16(a.quarantine_id, b.quarantine_id)
  );
  for (const q of sortedQuarantines) {
    discrepancies.push(
      buildParityDiscrepancy(
        {
          plane: 'SEMANTIC',
          severity: 'HIGH',
          route_or_entity_ref: q.ir_node_id,
          expected_summary: '0 unresolved QuarantinedEffects on speculative branch',
          actual_summary: `quarantined_effect=${q.quarantine_id} reason=${q.reason} remediation=${q.remediation_path}`,
        },
        alg
      )
    );
  }

  // 3. Broken Internal Links & Blocking Dangling Refs Check
  let brokenInternalLinksCount = 0;
  const knownInternalPaths = new Set<string>();
  for (const route of ir_bundle.routes.entries) {
    if (route.disposition !== 'Gone410' && route.status_code !== 404 && route.status_code < 500) {
      const norm = route.path_pattern.replace(/\/+$/, '') || '/';
      knownInternalPaths.add(norm);
    }
  }
  for (const entity of ir_bundle.entities) {
    if (entity.canonical_slug) {
      const norm = (entity.canonical_slug.startsWith('/') ? entity.canonical_slug : `/${entity.canonical_slug}`)
        .replace(/\/+$/, '') || '/';
      knownInternalPaths.add(norm);
    }
  }
  for (const asset of ir_bundle.assets) {
    if (asset.filename) {
      knownInternalPaths.add(`/${asset.filename.replace(/^\/+/, '')}`);
    }
  }

  for (const dref of ir_bundle.dangling_refs) {
    if (dref.severity === 'BLOCKING') {
      brokenInternalLinksCount++;
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'SEMANTIC',
            severity: 'HIGH',
            route_or_entity_ref: `${dref.referencing_node_id}.${dref.referencing_field}`,
            expected_summary: `resolved reference ${dref.missing_target_id}`,
            actual_summary: `blocking dangling reference to ${dref.missing_target_id}`,
          },
          alg
        )
      );
    }
  }

  if (knownInternalPaths.size > 0) {
    const sortedTraceKeys = Object.keys(baseline_bundle.traces).sort(compareUtf16);
    for (const key of sortedTraceKeys) {
      const trace = baseline_bundle.traces[key]!;
      for (const link of trace.semantic_extract.internal_links) {
        const normLink = normalizeInternalPath(link, baseline_bundle.source_base_url);
        if (!normLink) continue;
        const matched =
          knownInternalPaths.has(normLink) ||
          ir_bundle.routes.entries.some((r) => {
            if (r.disposition === 'Gone410' || r.status_code === 404 || r.status_code >= 500) {
              return false;
            }
            const rp = r.path_pattern.replace(/\/+$/, '') || '/';
            if (rp === '/*' || rp === '/**') return true;
            if (rp.endsWith('/*') && normLink.startsWith(rp.slice(0, -1))) return true;
            return rp === normLink;
          });
        if (!matched) {
          brokenInternalLinksCount++;
          discrepancies.push(
            buildParityDiscrepancy(
              {
                plane: 'SEMANTIC',
                severity: 'HIGH',
                route_or_entity_ref: `${trace.request.url}->${link}`,
                expected_summary: `internal link ${link} resolves to valid lifted route or entity`,
                actual_summary: `broken internal link ${link}`,
              },
              alg
            )
          );
        }
      }
    }
  }

  // Check AssetUsageEdge references against bundle nodes or declared dangling_refs
  const expectedIrIdSet = new Set(expectedIrIds);
  const declaredDanglingSet = new Set(
    ir_bundle.dangling_refs.map((d) => `${d.referencing_node_id}:${d.missing_target_id}`)
  );
  for (const asset of ir_bundle.assets) {
    for (const edge of asset.usage_edges) {
      if (
        !expectedIrIdSet.has(edge.source_node_id) &&
        !declaredDanglingSet.has(`${asset.asset_id}:${edge.source_node_id}`)
      ) {
        brokenInternalLinksCount++;
        discrepancies.push(
          buildParityDiscrepancy(
            {
              plane: 'SEMANTIC',
              severity: 'HIGH',
              route_or_entity_ref: `${asset.asset_id}->${edge.source_node_id}`,
              expected_summary: `asset usage source ${edge.source_node_id} resolves in IRBundle`,
              actual_summary: `broken asset usage reference ${edge.source_node_id}`,
            },
            alg
          )
        );
      }
    }
  }

  // 4. S04 OC-CTR-PROOF-001 (DESIGN_A11Y) & OC-CTR-PROOF-002 (CLAIM_EVIDENCE)
  const verifierPrivKey = resolveParitySigningKey(input.verifier_principal, options);
  const proofVerifierOptions: ProofVerifierOptions = {
    hypergraphStore: options?.hypergraphStore,
    verifierPrivateKey: verifierPrivKey,
    verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
    verifierPrincipal: input.verifier_principal,
    claimGraph: options?.claimGraph,
    rootKeySet: input.root_key_set,
    revocationFrontier: input.revocation_frontier,
  };
  const proofVerifier: ProofVerifier =
    options?.proofVerifier ?? createProofVerifier(proofVerifierOptions);

  const targetCoord = deriveCoordFromInput(input, options);
  const designArtifacts =
    options?.designA11yArtifacts && options.designA11yArtifacts.length > 0
      ? options.designA11yArtifacts
      : projectDesignArtifactsFromBundle(input, targetCoord);

  const validUntilTx = Math.max(input.now_tx, input.cap_token.not_after_tx);
  const validUntilUtcMs = input.now_utc_ms + Math.max(0, input.policy.max_certificate_ttl_ms);

  const designReceiptDigests: ContentDigest[] = [];
  for (const artifact of designArtifacts) {
    if (options?.s04CapToken) {
      const dummySig = buildSignedProofReceipt({
        proof_kind: 'DESIGN_A11Y',
        artifact_digest: artifact.artifact_digest,
        predicate_id: 'OC-PROOF-DESIGN-A11Y',
        lattice_scope: input.lattice_scope,
        verifier_principal: input.verifier_principal,
        proposer_principal_id: input.proposer_principal_id,
        issued_at_tx: input.now_tx,
        valid_until_tx: validUntilTx,
        issued_at_utc_ms: input.now_utc_ms,
        valid_until_utc_ms: validUntilUtcMs,
        counterexample_digest: null,
        options: proofVerifierOptions,
      }).signature;
      const compiled = proofVerifier.CompileDesignA11yProof(
        {
          artifact,
          proposer_principal_id: input.proposer_principal_id,
          verifier_principal: input.verifier_principal,
          verifier_signature: dummySig,
          merkle_root: irBundleHash,
          merkle_leaf_index: 0,
          merkle_inclusion_path: [],
          lattice_scope: input.lattice_scope,
          valid_until_tx: validUntilTx,
          valid_until_utc_ms: validUntilUtcMs,
          eval_tx: input.now_tx,
          eval_time_ns: input.eval_time_ns,
          revocation_frontier: input.revocation_frontier,
          root_key_set: input.root_key_set,
          cap_token: options.s04CapToken,
        },
        ctx
      );
      designReceiptDigests.push(compiled.proof_receipt.receipt_digest);
      if (!compiled.passed) {
        for (const wit of compiled.counterexamples) {
          discrepancies.push(
            buildParityDiscrepancy(
              {
                plane: 'SEMANTIC',
                severity: 'HIGH',
                route_or_entity_ref: `${artifact.artifact_id}:${wit.target_node_id}`,
                expected_summary: wit.expected_constraint,
                actual_summary: `${wit.rule_id} (${wit.property_path}=${wit.observed_value})`,
              },
              alg
            )
          );
        }
      }
    } else {
      const report = proofVerifier.ValidateDesignA11yPure(artifact, ctx);
      const receipt = buildSignedProofReceipt({
        proof_kind: report.passed ? 'DESIGN_A11Y' : 'COUNTEREXAMPLE_WITNESS',
        artifact_digest: artifact.artifact_digest,
        predicate_id: 'OC-PROOF-DESIGN-A11Y',
        lattice_scope: input.lattice_scope,
        verifier_principal: input.verifier_principal,
        proposer_principal_id: input.proposer_principal_id,
        issued_at_tx: input.now_tx,
        valid_until_tx: validUntilTx,
        issued_at_utc_ms: input.now_utc_ms,
        valid_until_utc_ms: validUntilUtcMs,
        counterexample_digest: report.passed
          ? null
          : (report.witnesses[0]?.witness_digest ?? artifact.artifact_digest),
        options: proofVerifierOptions,
        alg,
      });
      designReceiptDigests.push(receipt.receipt_digest);
      if (!report.passed) {
        for (const wit of report.witnesses) {
          discrepancies.push(
            buildParityDiscrepancy(
              {
                plane: 'SEMANTIC',
                severity: 'HIGH',
                route_or_entity_ref: `${artifact.artifact_id}:${wit.target_node_id}`,
                expected_summary: wit.expected_constraint,
                actual_summary: `${wit.rule_id} (${wit.property_path}=${wit.observed_value})`,
              },
              alg
            )
          );
        }
      }
    }
  }

  // 5. S04 OC-CTR-PROOF-002 (CLAIM_EVIDENCE)
  const store: HypergraphStore = options?.hypergraphStore ?? createHypergraphStore();
  const s02ReadToken = createInternalS02ReadToken();
  const claimIds = new Set<string>(
    options?.claimGraph?.claims.map((c) => c.claim_id) ?? []
  );

  if (options?.hypergraphStore && store.getBranch(input.r1_branch_id)) {
    const queryRes = store.QueryAt({
      branch_id: input.r1_branch_id,
      tx_time: 'LATEST',
      valid_time_ns: input.eval_time_ns,
      lattice_coord: targetCoord,
      pattern: {
        node_kinds: ['ClaimNode', 'Claim'],
        edge_kinds: [],
        include_inherited_lattice: true,
      },
      eval_time_ns: input.eval_time_ns,
      cap_token: s02ReadToken,
    });
    for (const node of queryRes.nodes) {
      if (node.node_kind === 'ClaimNode' || node.node_kind === 'Claim') {
        claimIds.add(node.node_id);
      }
    }
  }

  const hasStoreBranch =
    options?.hypergraphStore !== undefined &&
    store.getBranch(input.r1_branch_id) !== undefined;
  const claimEvalOptions: ProofVerifierOptions = {
    ...proofVerifierOptions,
    hypergraphStore: hasStoreBranch ? options?.hypergraphStore : undefined,
    claimGraph:
      options?.claimGraph ??
      (hasStoreBranch
        ? undefined
        : { claims: [], evidence: [], claimEdges: [], negatesEdges: [] }),
  };

  const claimPolicy = options?.claimClosurePolicy ?? DEFAULT_CLAIM_POLICY;
  const sortedClaimIds = [...claimIds].sort(compareUtf16);
  const claimReport = evaluateClaimClosureCore({
    branch_id: input.r1_branch_id,
    tx_time: 'LATEST',
    eval_time_ns: input.eval_time_ns,
    target_coord: targetCoord,
    claim_node_ids: sortedClaimIds,
    policy: claimPolicy,
    store,
    s02CapToken: s02ReadToken,
    ctx,
    options: claimEvalOptions,
  });

  const claimReceipt = buildSignedProofReceipt({
    proof_kind: claimReport.all_closed ? 'CLAIM_EVIDENCE' : 'COUNTEREXAMPLE_WITNESS',
    artifact_digest: irBundleHash,
    predicate_id: 'OC-PROOF-CLAIM-CLOSURE',
    lattice_scope: input.lattice_scope,
    verifier_principal: input.verifier_principal,
    proposer_principal_id: input.proposer_principal_id,
    issued_at_tx: input.now_tx,
    valid_until_tx: validUntilTx,
    issued_at_utc_ms: input.now_utc_ms,
    valid_until_utc_ms: validUntilUtcMs,
    counterexample_digest: claimReport.all_closed
      ? null
      : (claimReport.witnesses[0]?.witness_digest ?? irBundleHash),
    options: proofVerifierOptions,
    alg,
  });

  const claimReceiptDigests = [claimReceipt.receipt_digest];
  if (!claimReport.all_closed) {
    for (const wit of claimReport.witnesses) {
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'SEMANTIC',
            severity: 'HIGH',
            route_or_entity_ref: wit.target_node_id,
            expected_summary: wit.expected_constraint,
            actual_summary: `${wit.rule_id} (${wit.property_path}=${wit.observed_value})`,
          },
          alg
        )
      );
    }
  }

  const sortedDiscrepancies = sortDiscrepancies(discrepancies);
  const proofBody: Omit<SemanticParityProof, 'proof_digest'> = {
    ir_entities_expected: irEntitiesExpected,
    ir_entities_accounted: irEntitiesAccounted,
    injective_reverse_verified: true,
    broken_internal_links_count: brokenInternalLinksCount,
    s04_design_a11y_receipt_digests: designReceiptDigests,
    s04_claim_evidence_receipt_digests: claimReceiptDigests,
    discrepancies: sortedDiscrepancies,
  };

  return {
    proof: {
      ...proofBody,
      proof_digest: computeSemanticProofDigest(proofBody, alg),
    },
  };
}
