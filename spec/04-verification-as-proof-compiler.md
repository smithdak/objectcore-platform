# Spec 04 — Verification-as-Proof Compiler (`S04`: `OC-PROOF-COMPILER`)

> **Status:** Normative Specification (`M2`)  
> **Subsystem:** [`S04`](../registry/subsystems/S04-proof-compiler.json) (`OC-PROOF-COMPILER`, Layer `L2`, `dependencies: ["S01", "S02"]`)  
> **Contracts:** [`C04`](../registry/contracts/C04-proof-contracts.json) (`OC-CTR-PROOF-001`, `OC-CTR-PROOF-002`, `OC-CTR-PROOF-003`; Extension Port: `OC-REG-PROOF-RULE`)  
> **Owned Packages:** `packages/@objectcore/proof-verifier`  
> **Imported Symbols:**
> - From [`S01`](01-tcb-kernel-and-trust-model.md) (`OC-CTR-TCB-001`): `[[S01::HashAlg]]`, `[[S01::DomainKind]]`, `[[S01::CanonicalProfile]]`, `[[S01::CanonicalValueAST]]`, `[[S01::SignatureAlg]]`, `[[S01::PrincipalClass]]`, `[[S01::ProofKind]]`, `[[S01::BlastRadiusTier]]`, `[[S01::AxisScope]]`, `[[S01::MerkleStep]]`, `[[S01::ContentDigest]]`, `[[S01::SignatureEnvelope]]`, `[[S01::PrincipalId]]`, `[[S01::LatticeScopeDescriptor]]`, `[[S01::ResourceScopeDescriptor]]`, `[[S01::CapabilityToken]]`, `[[S01::RevocationFrontier]]`, `[[S01::ProofReceipt]]`, `[[S01::RootKeySet]]`, `[[S01::TrustedVerifierRegistry]]`, `[[S01::ProofVerificationResult]]`, `[[S01::ComputeCanonicalDigest]]`, `[[S01::VerifySignature]]`, `[[S01::VerifyCapability]]`, `[[S01::VerifyProofReceipt]]`
> - From [`S02`](02-bitemporal-hypergraph-lattice.md) (`OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`, `OC-CTR-GRAPH-003`): `[[S02::NodeId]]`, `[[S02::EdgeId]]`, `[[S02::RoleName]]`, `[[S02::CanonicalMap]]`, `[[S02::TxCommitHash]]`, `[[S02::TxWindow]]`, `[[S02::ValidWindow]]`, `[[S02::NodeRef]]`, `[[S02::HyperNode]]`, `[[S02::HyperEdge]]`, `[[S02::QueryResult]]`, `[[S02::QueryAt]]`, `[[S02::AppendAssertion]]`, `[[S02::AxisKind]]`, `[[S02::LatticeCoord]]`, `[[S02::FieldProvenance]]`, `[[S02::ProvenanceTrace]]`, `[[S02::ResolvedProjection]]`, `[[S02::ResolveEffectiveGraph]]`, `[[S02::BranchId]]`

---

## 1. Verification-as-Compiler-Proof Architecture (`AXIOM-03`, `INV-SYS-005`)

`S04` (`OC-PROOF-COMPILER`) elevates design compliance, accessibility, factual grounding, and edge rendering from post-hoc advisory linting into **deterministic compiler proofs** verified by [`S01`](01-tcb-kernel-and-trust-model.md) and consumed as mandatory transition guards by [`S03`](03-executable-state-machines.md).

### 1.1 Compiler-Proof Principles (`INV-PROOF-001`, `INV-PROOF-008`, `INV-PROOF-010`)

1. **Zero Advisory Warnings (`ProofRuleSeverity = "HARD_VETO"`):** Every invariant compiled by `S04` produces a binary proof outcome:
   $$\text{Compile}(A) \in \bigl\{\text{PASS}(\text{ProofReceipt}),\; \text{FAIL}(\text{CounterexampleWitness[]},\; \text{ProofReceipt}_{\text{COUNTEREXAMPLE\_WITNESS}})\bigr\}$$
   There is no soft-warning bypass. Any failure produces one or more structured `CounterexampleWitness` records bound to a signed `COUNTEREXAMPLE_WITNESS` receipt (`OC-PROOF-COUNTEREXAMPLE` or `OC-PROOF-EDGE-COUNTEREXAMPLE`) required by `LifecycleFSM` (`LC-T03`) and `PublishingFSM` (`PB-T05`).
2. **Strict Separation of Duties (`INV-PROOF-008`):** Every compiling operation (`CompileDesignA11yProof`, `VerifyClaimClosure`, `VerifyEdgeRenderProbe`, `AssembleProofBundle`) enforces `verifier_principal.id != proposer_principal_id` (`E_PROOF_SELF_ATTESTATION_FORBIDDEN`), aligning with `AXIOM-TCB-07`.
3. **Bit-Deterministic Execution (`INV-PROOF-001`):** `S04` performs zero network I/O, zero wall-clock lookups, and zero unordered map traversal. All numeric checks (WCAG luminance, pixel dimensions, confidence basis points) use exact fixed-point integer arithmetic.
4. **Pure Core / Boundary Split:** `packages/@objectcore/proof-verifier` contains purely functional verification passes over `VerifiableArtifactIR`, pinned [`S02`](02-bitemporal-hypergraph-lattice.md) graph snapshots, and signed PoP telemetry envelopes, independent of any UI or edge framework.

---

## 2. Design & Accessibility Invariant Compiler (`OC-CTR-PROOF-001`)

### 2.1 `VerifiableArtifactIR` (`OC-SCHEMA-PROOF-VerifiableArtifactIR@v1.0`)

Experience artifacts are lowered into framework-agnostic `VerifiableArtifactIR` containing:
- `design_tokens: DesignTokenBinding[]` (`COLOR | SPACING | TYPOGRAPHY | ELEVATION | MOTION`)
- `style_nodes: ComputedStyleNode[]` (sRGB hex pairs, `font_size_px_milli`, `font_weight`, `is_ui_component`, bounding box dimensions)
- `initial_focus_node_id: string | null` and `focus_edges: FocusGraphEdge[]`
- `landmarks: SemanticLandmarkNode[]` (`BANNER | NAVIGATION | MAIN | COMPLEMENTARY | CONTENTINFO | REGION | INTERACTIVE`, `heading_level`, `accessible_name`)
- `viewport_checks: ViewportConstraint[]` (responsive breakpoint layout telemetry)

**Pre-Render (`S06`) vs. Post-Render (`S04` Edge Probe) Metric Boundary (`INV-PROOF-003`, `INV-PROOF-006`):**
Because `S06::CompileHumanSurface` is a pure, framework-agnostic, zero-DOM compiler, `VerifiableArtifactIR` layout metrics follow a strict two-tier boundary:

| Metric / Field | Pre-Render Compile Time (`S06::CompileHumanSurface`) | Post-Render Edge Telemetry (`S04::VerifyEdgeRenderProbe` + `S19`) |
|---|---|---|
| `ComputedStyleNode` (`fg_srgb_hex`, `bg_srgb_hex`, `font_size_px_milli`, `font_weight`, `is_ui_component`) | Deterministically resolved from `DesignTokenBinding` color/typography tokens (zero raw literals) | Verified against live edge DOM & computed CSS (`observed_contrast_violations == 0`) |
| `ComputedStyleNode` (`bounding_width_px_milli`, `bounding_height_px_milli`) | Deterministically computed as intrinsic minimum target box bounds from `DesignTokenBinding` spacing/sizing box-model tokens | Attested against live rendered bounding boxes via `EdgeRenderEnvelope` + `EdgeAttestationProbe` |
| `ViewportConstraint` (`viewport_width_px`, `viewport_height_px`, `scroll_width_px`, `clipped_node_ids`, `overlapping_pairs`) | Deterministically computed by `S06`'s abstract flow/box-model breakpoint solver (zero DOM/browser engine access) | Verified against live PoP rendered DOM reflow & `EdgeRenderEnvelope` telemetry |

### 2.2 Formal Verification Passes (`INV-PROOF-002`, `INV-PROOF-003`)

Both `ValidateDesignA11yPure` and `CompileDesignA11yProof` execute five exhaustive passes in canonical node-ID order:

1. **Design Token Literal-Override Prohibition (`INV-PROOF-002`):**
   - Rejects any `DesignTokenBinding` with `is_raw_literal_override == true` or whose `(token_id, bound_value)` is absent from the `S02`-pinned token set identified by `allowed_token_set_digest` (`E_PROOF_DESIGN_TOKEN_VIOLATION`).
2. **Exact WCAG 2.2 AA / AAA Contrast & Target-Size Equations (`INV-PROOF-003`):**
   - For every `ComputedStyleNode`, convert 8-bit sRGB channels $(R_8, G_8, B_8)$ to linearized luminance $L \in [0, 1]$ using the WCAG 2.2 piecewise transfer function:
     $$C_s = \frac{C_8}{255}, \qquad C_{\text{lin}} = \begin{cases} C_s / 12.92 & C_s \le 0.04045 \\ ((C_s + 0.055)/1.055)^{2.4} & C_s > 0.04045 \end{cases}$$
     $$L = 0.2126 R_{\text{lin}} + 0.7152 G_{\text{lin}} + 0.0722 B_{\text{lin}}, \qquad R_{\text{contrast}} = \frac{\max(L_{\text{fg}}, L_{\text{bg}}) + 0.05}{\min(L_{\text{fg}}, L_{\text{bg}}) + 0.05}$$
     evaluated via deterministic IEEE-754 double-to-fixed milli-ratio comparison (rejecting `NaN`/`Infinity`).
   - Required thresholds by `ConformanceLevel`:
     - **`WCAG_22_AA`**: Normal text $\ge 4.500$, large text ($\ge 24\text{px}$ or bold $\ge 18.66\text{px}$ with `font_weight >= 700`) $\ge 3.000$, non-text UI components $\ge 3.000$, interactive target size $\ge 24 \times 24\text{px}$ (`24000` milli-px).
     - **`WCAG_22_AAA`**: Normal text $\ge 7.000$, large text $\ge 4.500$, UI components $\ge 3.000$, interactive target size $\ge 44 \times 44\text{px}$ (`44000` milli-px).
   - Any failing node emits `E_PROOF_WCAG_CONTRAST_FAILED` and a `CounterexampleWitness` recording `observed_value` and `expected_constraint`.
3. **Focus Graph Reachability & Trap-Freedom (BFS + Tarjan SCC):**
   - Let $V_{\text{int}}$ be the set of interactive nodes (`landmarks` with `landmark_role == "INTERACTIVE"` or referenced in `focus_edges`).
   - Run BFS from `initial_focus_node_id`: assert $V_{\text{int}} \subseteq \text{Reachable}(G_{\text{focus}})$.
   - Run Tarjan's Strongly Connected Components (SCC) over $G_{\text{focus}}$: every non-trivial SCC ($|C| > 1$ or self-loop) MUST contain at least one outgoing edge with `is_keyboard_trap_exit == true` (`E_PROOF_FOCUS_GRAPH_CYCLE_OR_UNREACHABLE`).
4. **Semantic Landmark & Heading Monotonicity:**
   - Assert exactly one top-level `MAIN` landmark, zero `INTERACTIVE` nodes with empty `accessible_name`, and heading progression `h_child <= h_prev + 1` with no skipped heading levels (`E_PROOF_LANDMARK_VIOLATION`).
5. **Multi-Breakpoint Viewport Reflow:**
   - Assert every `ViewportConstraint` satisfies `scroll_width_px <= viewport_width_px`, `clipped_node_ids == []`, and `overlapping_pairs == []` (`E_PROOF_VIEWPORT_REFLOW_FAILED`).

On zero witnesses, `CompileDesignA11yProof` issues a signed `S01::ProofReceipt` with `proof_kind = "DESIGN_A11Y"` and `predicate_id = "OC-PROOF-DESIGN-A11Y"` and emits `OC-EVT-PROOF-DESIGN-A11Y-COMPILED`; on any violation, it emits `OC-EVT-PROOF-DESIGN-A11Y-FAILED` carrying `CounterexampleWitnessBundle`.

### 2.3 Domain Proof-Rule Plugin Port (`OC-REG-PROOF-RULE`, `INV-PROOF-009`)

`OC-CTR-PROOF-001` exposes extension port `OC-REG-PROOF-RULE` (governed centrally by `S14` `OC-CTR-EXT-001` / `OC-CTR-EXT-002`):
- `RegisterProofRulePlugin` validates that `rule_ast` belongs to the pure bounded dialect (`TOKEN_SET_CHECK | CONTRAST_RATIO_CHECK | GRAPH_REACHABLE | GRAPH_ACYCLIC | NUMERIC_BOUND | SCHEMA_PREDICATE`), enforces `1 <= max_eval_steps <= 4096` and `severity == "HARD_VETO"`, persists the immutable rule descriptor in `S02`, and emits `OC-EVT-PROOF-RULE-REGISTERED` (`E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED`).
- `EvaluateProofRulePlugin` evaluates the registered `ProofRuleAst` purely over `canonical_payload` bounded by `max_eval_steps`, enabling external domain packs (such as migration parity rule packs in `S13`) to emit deterministic `RuleVerdict`s and `CounterexampleWitness`es without extending `S04` core code.

---

## 3. Evidence-Bound Claim Closure (`OC-CTR-PROOF-002`)

### 3.1 Bi-Temporal Lattice-Scoped Closure Semantics (`INV-PROOF-004`, `INV-PROOF-005`)

Every factual or normative assertion published on `objectcore.ai` must satisfy `AXIOM-TCB-06` via `VerifyClaimClosure` (emitting `OC-EVT-PROOF-CLAIM-VERIFIED` on full closure or `OC-EVT-PROOF-CLAIM-REJECTED` on failure):

1. **Snapshot Pinning:** Resolve all `claim_node_ids`, `EvidenceHyperEdge`s (`edge_kind = "ClaimEvidence"`), `EvidenceRecord`s, and contradiction edges (`edge_kind = "NegatesEdge"`) at `(branch_id, tx_time, eval_time_ns)` via `[[S02::QueryAt]]`.
2. **Citation Requirement (`INV-PROOF-004`):** Any `ClaimNode` with `polarity == "NORMATIVE"` or `requires_citation == true` (or any claim when `policy.allow_descriptive_uncited == false`) MUST have at least one supporting `EvidenceHyperEdge` whose derivation depth satisfies `derivation_depth <= policy.max_derivation_depth` and whose linked `EvidenceRecord`s satisfy `confidence_bps >= policy.min_confidence_bps` (`E_PROOF_CLAIM_UNCITED`).
3. **Bi-Temporal Validity Horizon (`INV-PROOF-005`):** Every supporting `EvidenceRecord` and `EvidenceHyperEdge` MUST satisfy `revoked == false` and `valid_window.valid_from_ns <= eval_time_ns < valid_window.valid_to_ns` (`E_PROOF_EVIDENCE_EXPIRED`). Let:
   $$T_{\text{horizon}} = \min_{e \in E_{\text{bound}}} e.\text{valid\_window}.\text{valid\_to\_ns}$$
   The emitted `CLAIM_EVIDENCE` `ProofReceipt` MUST clamp `valid_until_utc_ms <= floor(T_horizon / 1_000_000)`, ensuring `LifecycleFSM` `LC-T05` (`Proven`) and `LC-T05a` / `LC-T05b` (`Active.ServingReady` / `Active.ServingDegraded`) automatically invalidate any claim proof the instant its weakest supporting evidence expires.
4. **4D BRLC Lattice Containment (`INV-PROOF-005`):** For every bound `EvidenceHyperEdge` and `EvidenceRecord`, assert `target_coord ⊑ evidence.lattice_coord` in the `S02` 4D product poset (`E_PROOF_CLAIM_LATTICE_MISMATCH`). Evidence scoped to `us` cannot substantiate a claim published for `eu`.
5. **Fail-Closed Contradiction Veto:** If any active `NegatesEdge` targets `claim_id` at an overlapping `valid_window` and compatible `lattice_coord`, closure fails unconditionally with `E_PROOF_CLAIM_CONTRADICTED` (`policy.strict_contradiction_fail`).
6. **Read-Only DAG Inspection (`AuditClaimDependencyDAG`):** Callers holding `OC-CAP-PROOF-READ` may invoke `AuditClaimDependencyDAG(AuditClaimDAGInput) -> ClaimClosureReport` to execute pure read-only claim-evidence DAG closure inspection over `(branch_id, tx_time, eval_time_ns, target_coord)` without minting a `ProofReceipt`.

---

## 4. Rendered Edge Verification & Merkle `ProofBundle` Assembly (`OC-CTR-PROOF-003`)

### 4.1 PoP `EdgeRenderEnvelope` & `EdgeAttestationProbe` (`INV-PROOF-006`)

To eliminate compile-time-only blind spots where CDN caching, edge rewrites, or runtime injection alter live output, `VerifyEdgeRenderProbe` verifies edge-rendered reality against compiled expectations:
1. Verify `edge_runtime_principal` and `probe_principal` signatures via `[[S01::VerifySignature]]` against `RootKeySet` and fresh `RevocationFrontier`, enforcing `probe_principal.id != proposer_principal_id` (`E_PROOF_EDGE_ATTESTATION_INVALID`, `E_PROOF_SELF_ATTESTATION_FORBIDDEN`).
2. Assert `probe.expected_envelope_digest == ComputeCanonicalDigest(envelope)` and `probe.pop_region_id == envelope.pop_region_id`.
3. Assert zero drift across four invariants:
   - `envelope.rendered_dom_digest == envelope.expected_dom_digest`
   - `envelope.rendered_headers_digest == envelope.expected_csp_digest`
   - `envelope.rendered_claim_disclosure_digests == envelope.expected_claim_disclosure_digests`
   - `envelope.observed_contrast_violations == 0` and `probe.probe_passed == true`
4. On pass (`passed == true`), `EdgeVerificationResult.proof_receipt` carries `S01::ProofReceipt` (`proof_kind = "EDGE_RENDER"`, `predicate_id = "OC-PROOF-EDGE-RENDER"`), `anomaly_receipt` is `null`, and `S04` emits `OC-EVT-PROOF-EDGE-ATTESTED`. On drift (`passed == false`), `EdgeVerificationResult.proof_receipt` carries `COUNTEREXAMPLE_WITNESS` (`OC-PROOF-EDGE-COUNTEREXAMPLE`), `anomaly_receipt` carries `EDGE_RENDER` (`OC-PROOF-EDGE-ANOMALY`), and `counterexample` names exact `drift_fields` (`E_PROOF_EDGE_DRIFT_DETECTED`), emitting `OC-EVT-PROOF-EDGE-ANOMALY` and feeding `PublishingFSM` `PB-T05` / `PB-T08`.

### 4.2 Domain-Separated Merkle `ProofBundle` (`INV-PROOF-007`)

`AssembleProofBundle` binds heterogeneous proofs into one self-verifying artifact (`OC-SCHEMA-PROOF-ProofBundle@v1.0`):
1. Verify every `ProofReceipt` via `[[S01::VerifyProofReceipt]]` against `target_artifact_digest`, `trusted_verifiers`, `root_key_set`, and `revocation_frontier`.
2. Assert 100% coverage of `required_proof_kinds` with zero `COUNTEREXAMPLE_WITNESS` receipts when `bundle_passed == true` (`E_PROOF_BUNDLE_INCOMPLETE`).
3. Sort receipts deterministically by `(proof_kind ASC, receipt_id ASC)` and compute the binary Merkle tree using `S01` domain separation (`proof-leaf` for leaves, `proof-node` for internal pairs), verifying `merkle_root` (`E_PROOF_MERKLE_COMMIT_FAILED`).
4. Sign `bundle_digest` with `compiler_principal` (`S01::SignatureEnvelope`) and emit `OC-EVT-PROOF-BUNDLE-COMPILED`. `ProofBundle` is directly consumed by `S06` (`DualSurfaceCompilationBundle`), `S09` (`ApprovalDossier`), and `S14` (`RegisterExtension`, `BeginEpochHotSwap`).
5. **Independent Bundle Verification (`VerifyProofBundle`):** Downstream subsystems holding `OC-CAP-PROOF-READ` invoke `VerifyProofBundle(VerifyProofBundleInput) -> ProofBundleVerificationResult` to independently recompute `bundle_digest` and the domain-separated `merkle_root`, confirm `required_proof_kinds` coverage, and verify every embedded `S01::ProofReceipt` against `trusted_verifiers`, `root_key_set`, and `revocation_frontier`.

---

## 5. Capabilities, Error Codes & Named Invariants (`S04`)

### 5.1 Capability Vocabulary (`OC-CAP-PROOF-*`)
`OC-CAP-PROOF-COMPILE`, `OC-CAP-PROOF-READ`, `OC-CAP-PROOF-VERIFY-CLAIM`, `OC-CAP-PROOF-EDGE-VERIFY`, `OC-CAP-PROOF-BUNDLE-ASSEMBLE`, `OC-CAP-PROOF-RULE-REGISTER`.

### 5.2 Normative Error Codes (`E_PROOF_*`)
`E_PROOF_UNAUTHORIZED_CAPABILITY`, `E_PROOF_INVALID_ARTIFACT_IR`, `E_PROOF_DESIGN_TOKEN_VIOLATION`, `E_PROOF_WCAG_CONTRAST_FAILED`, `E_PROOF_FOCUS_GRAPH_CYCLE_OR_UNREACHABLE`, `E_PROOF_LANDMARK_VIOLATION`, `E_PROOF_VIEWPORT_REFLOW_FAILED`, `E_PROOF_CLAIM_UNCITED`, `E_PROOF_EVIDENCE_EXPIRED`, `E_PROOF_CLAIM_LATTICE_MISMATCH`, `E_PROOF_CLAIM_CONTRADICTED`, `E_PROOF_EDGE_DRIFT_DETECTED`, `E_PROOF_EDGE_ATTESTATION_INVALID`, `E_PROOF_MERKLE_COMMIT_FAILED`, `E_PROOF_SELF_ATTESTATION_FORBIDDEN`, `E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED`, `E_PROOF_RULE_NOT_FOUND`, `E_PROOF_BUNDLE_INCOMPLETE`.

### 5.3 Named Invariants (`INV-PROOF-001`–`INV-PROOF-010`)
- **`INV-PROOF-001` (Deterministic Zero-Advisory Proof Compilation):** Identical `(VerifiableArtifactIR, tx_snapshot, eval_time_ns)` produces bit-identical verdicts, `CounterexampleWitness`es, and `ProofReceipt`s with zero advisory-only warnings.
- **`INV-PROOF-002` (Design Token Literal Prohibition):** Every styled component binds strictly to approved semantic tokens in `allowed_token_set_digest` with zero raw literal overrides.
- **`INV-PROOF-003` (WCAG Structural, Focus & Contrast Completeness):** Contrast ratios, interactive target sizes, keyboard focus reachability/trap-freedom, landmark order, and viewport reflow verify deterministically against `ConformanceLevel`.
- **`INV-PROOF-004` (Mandatory Normative Claim Citation):** Every normative or citation-required `ClaimNode` closes through valid `EvidenceHyperEdge`s meeting depth and confidence minimums.
- **`INV-PROOF-005` (Bi-Temporal & Lattice Evidence Containment):** Bound evidence is unrevoked, valid at `eval_time_ns` (clamping `valid_until` to $T_{\text{horizon}}$), generalizes `target_coord`, and has zero active `NegatesEdge` contradictions.
- **`INV-PROOF-006` (Rendered Edge Equivalence):** PoP `EdgeRenderEnvelope` and `EdgeAttestationProbe` verify zero drift between compiled expectations and live edge DOM, headers, and claim disclosures.
- **`INV-PROOF-007` (Merkle-Committed `ProofBundle` Integrity):** `ProofBundle.merkle_root` and `bundle_digest` commit deterministically over all verified receipts and `ParityWitness`es using `S01` domain separation.
- **`INV-PROOF-008` (Non-Self-Attestation):** Proof compilation unconditionally rejects `verifier_principal.id == proposer_principal_id`.
- **`INV-PROOF-009` (Bounded Pure Proof-Rule Plugins):** Every `OC-REG-PROOF-RULE` plugin executes purely within `max_eval_steps <= 4096` with `HARD_VETO` severity.
- **`INV-PROOF-010` (Capability-Gated Verification & Read Access):** Every non-pure operation authorizes caller authority via `[[S01::VerifyCapability]]`.

### 5.4 Emitted Events (`OC-EVT-PROOF-*`)

| Event ID | Contract | Event Name | Payload Type | Emission Guarantee | Trigger |
|---|---|---|---|---|---|
| `OC-EVT-PROOF-DESIGN-A11Y-COMPILED` | `OC-CTR-PROOF-001` | `DesignA11yProofCompiled` | `DesignA11yProofResult` | `exactly-once-ledger` | `CompileDesignA11yProof` passes all design-token and WCAG 2.2 invariants (`DESIGN_A11Y`) |
| `OC-EVT-PROOF-DESIGN-A11Y-FAILED` | `OC-CTR-PROOF-001` | `DesignA11yProofFailed` | `CounterexampleWitnessBundle` | `exactly-once-ledger` | `CompileDesignA11yProof` fails design/accessibility invariants and emits `CounterexampleWitness`es |
| `OC-EVT-PROOF-RULE-REGISTERED` | `OC-CTR-PROOF-001` | `ProofRulePluginRegistered` | `ProofRuleRegistrationReceipt` | `exactly-once-ledger` | `RegisterProofRulePlugin` registers a bounded pure plugin under `OC-REG-PROOF-RULE` |
| `OC-EVT-PROOF-CLAIM-VERIFIED` | `OC-CTR-PROOF-002` | `ClaimClosureVerified` | `ClaimClosureProofResult` | `exactly-once-ledger` | `VerifyClaimClosure` proves valid citation, lattice, and validity-window closure (`CLAIM_EVIDENCE`) |
| `OC-EVT-PROOF-CLAIM-REJECTED` | `OC-CTR-PROOF-002` | `ClaimClosureRejected` | `ClaimClosureProofResult` | `exactly-once-ledger` | `VerifyClaimClosure` fails citation, expiry, lattice, or contradiction checks |
| `OC-EVT-PROOF-EDGE-ATTESTED` | `OC-CTR-PROOF-003` | `EdgeRenderAttested` | `EdgeVerificationResult` | `exactly-once-ledger` | `VerifyEdgeRenderProbe` confirms zero DOM, header, claim-disclosure, or contrast drift |
| `OC-EVT-PROOF-EDGE-ANOMALY` | `OC-CTR-PROOF-003` | `EdgeRenderAnomalyDetected` | `EdgeVerificationResult` | `exactly-once-ledger` | `VerifyEdgeRenderProbe` detects drift (`COUNTEREXAMPLE_WITNESS` + `OC-PROOF-EDGE-ANOMALY`) |
| `OC-EVT-PROOF-BUNDLE-COMPILED` | `OC-CTR-PROOF-003` | `ProofBundleCompiled` | `ProofBundle` | `exactly-once-ledger` | `AssembleProofBundle` Merkle-commits and signs a complete `ProofBundle` |
