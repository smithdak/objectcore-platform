# Spec 06 — Single-Source Dual-Surface Compiler (`S06`: `OC-DUAL-SURFACE`)

> **Status:** Normative Specification (`M2`)  
> **Subsystem:** [`S06`](../registry/subsystems/S06-dual-surface.json) (`OC-DUAL-SURFACE`, Layer `L3`, `dependencies: ["S01", "S02", "S04", "S05", "S14"]`)  
> **Contracts:** [`C06`](../registry/contracts/C06-surface-contracts.json) (`OC-CTR-SURF-001`, `OC-CTR-SURF-002`, `OC-CTR-SURF-003`; Port: `OC-REG-SURFACE-COMPILER`)  
> **Owned Packages:** `packages/@objectcore/dual-compiler`  
> **Imported Symbols:**
> - From [`S01`](01-tcb-kernel-and-trust-model.md) (`OC-CTR-TCB-001`, `OC-CTR-TCB-002`): `[[S01::HashAlg]]`, `[[S01::DomainKind]]`, `[[S01::CanonicalProfile]]`, `[[S01::CanonicalValueAST]]`, `[[S01::SignatureAlg]]`, `[[S01::PrincipalClass]]`, `[[S01::ProofKind]]`, `[[S01::BlastRadiusTier]]`, `[[S01::AxisScope]]`, `[[S01::MerkleStep]]`, `[[S01::ContentDigest]]`, `[[S01::SignatureEnvelope]]`, `[[S01::PrincipalId]]`, `[[S01::LatticeScopeDescriptor]]`, `[[S01::ResourceScopeDescriptor]]`, `[[S01::CapabilityToken]]`, `[[S01::RevocationFrontier]]`, `[[S01::ProofReceipt]]`, `[[S01::RootKeySet]]`, `[[S01::TrustedVerifierRegistry]]`, `[[S01::ComputeCanonicalDigest]]`, `[[S01::VerifySignature]]`, `[[S01::VerifyCapability]]`, `[[S01::VerifyProofReceipt]]`, `[[S01::AutonomyTier]]`
> - From [`S02`](02-bitemporal-hypergraph-lattice.md) (`OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`, `OC-CTR-GRAPH-003`): `[[S02::NodeId]]`, `[[S02::EdgeId]]`, `[[S02::RoleName]]`, `[[S02::CanonicalMap]]`, `[[S02::TxCommitHash]]`, `[[S02::TxWindow]]`, `[[S02::ValidWindow]]`, `[[S02::NodeRef]]`, `[[S02::HyperNode]]`, `[[S02::HyperEdge]]`, `[[S02::QueryAt]]`, `[[S02::AxisKind]]`, `[[S02::LatticeCoord]]`, `[[S02::FieldProvenance]]`, `[[S02::ProvenanceTrace]]`, `[[S02::ResolvedProjection]]`, `[[S02::ResolveEffectiveGraph]]`, `[[S02::BranchId]]`
> - From [`S04`](04-verification-as-proof-compiler.md) (`OC-CTR-PROOF-001`, `OC-CTR-PROOF-002`, `OC-CTR-PROOF-003`): `[[S04::ConformanceLevel]]`, `[[S04::DesignTokenBinding]]`, `[[S04::ComputedStyleNode]]`, `[[S04::FocusGraphEdge]]`, `[[S04::SemanticLandmarkNode]]`, `[[S04::ViewportConstraint]]`, `[[S04::VerifiableArtifactIR]]`, `[[S04::CounterexampleWitness]]`, `[[S04::DesignA11yCheckReport]]`, `[[S04::CompileDesignA11yInput]]`, `[[S04::DesignA11yProofResult]]`, `[[S04::CompileDesignA11yProof]]`, `[[S04::ClaimClosurePolicy]]`, `[[S04::VerifyClaimClosureInput]]`, `[[S04::ClaimClosureReport]]`, `[[S04::ClaimClosureProofResult]]`, `[[S04::VerifyClaimClosure]]`, `[[S04::ParityWitness]]`, `[[S04::ProofBundle]]`, `[[S04::AssembleProofBundleInput]]`, `[[S04::AssembleProofBundle]]`
> - From [`S05`](05-neuro-symbolic-decision-autonomy.md) (`OC-CTR-DECIDE-002`, `OC-CTR-EXT-001` via [`S14`](../registry/subsystems/S14-extension-registry.json)): `[[S05::RankedActionScore]]`, `[[S05::RankedDecisionDirective]]`, `[[S14::ExtensionFamily]]`, `[[S14::TcbRingTag]]`, `[[S14::ExtensionStatus]]`, `[[S14::CodecDescriptor]]`, `[[S14::ExtensionManifest]]`, `[[S14::ResolveExtensionInput]]`, `[[S14::ExtensionBindingRecord]]`, `[[S14::ResolveActiveExtension]]`

---

## 1. Single-Source Dual-Surface Compilation Model (`AXIOM-05`, `INV-SYS-007`)

Conventional platforms maintain separate content feeds or hand-coded APIs for human UIs versus AI agents, causing inevitable semantic, policy, and factual drift. `S06` (`OC-DUAL-SURFACE`) enforces **Single-Source Dual-Surface Compilation**:

$$\bigl(\text{S02::ResolvedProjection},\; \text{S05::RankedDecisionDirective}\bigr) \xrightarrow{\;C_{\text{dual}}\;} \bigl(\text{HumanExperienceIR},\; \text{AgentSurfaceIR},\; \text{CrossSurfaceParityProof}\bigr)$$

1. **Snapshot & Coordinate Lock (`INV-SURF-001`):** Both surfaces MUST compile from the exact same `tx_commit_hash` and `target_coord` (`E_SURF_DIRECTIVE_COORD_MISMATCH`).
2. **Pure Core / Micro-Adapter Split:** `packages/@objectcore/dual-compiler` contains zero React, DOM, HTTP, or edge-vendor code. Framework-specific rendering bindings (`S19`) consume `HumanExperienceIR`, while protocol transports ([`S07`](07-native-agent-protocols.md)) serve `AgentSurfaceIR`.

---

## 2. Human Surface Compiler (`OC-CTR-SURF-001`)

`CompileHumanSurface` lowers `(ResolvedProjection, RankedDecisionDirective)` into `HumanExperienceIR` (`OC-SCHEMA-SURF-HumanExperienceIR@v1.0`) and emits `OC-EVT-SURF-HUMAN-COMPILED`:

1. **Component Layout Tree (`ExperienceComponentNode[]`):** Projects hypergraph nodes into framework-agnostic component trees bound strictly to semantic `[[S04::DesignTokenBinding]]` entries (zero raw style literals).
2. **Interactive Affordances (`HumanAffordanceSpec[]`):** Maps each admissible action into `{ affordance_id, action_id, aria_role, accessible_label, required_cap_action, human_root_only, focus_tab_index }`.
3. **Claim Disclosures (`ClaimDisclosureNode[]`):** Anchors every rendered claim directly to its `claim_id`, `claim_digest`, `evidence_digests`, and `valid_window`.
4. **Embedded `[[S04::VerifiableArtifactIR]]` (`INV-SURF-002`):** Projects computed styles, focus edges, semantic landmarks, and viewport constraints directly into `human_ir.verifiable_ir` so [`S04`](04-verification-as-proof-compiler.md) verifies WCAG 2.2 AA/AAA invariants prior to any UI framework rendering.
   - **Pre-Render Pure Token/Box-Model Solver vs. Post-Render Edge Verification Boundary:** With zero DOM or browser layout-engine access, `CompileHumanSurface` deterministically populates `ComputedStyleNode` (`fg_srgb_hex`, `bg_srgb_hex`, `font_size_px_milli`, `font_weight`, `is_ui_component`, and intrinsic minimum target bounds `bounding_width_px_milli`, `bounding_height_px_milli`) strictly from `DesignTokenBinding` box-model/typography/color tokens, and derives abstract breakpoint flow bounds (`ViewportConstraint`: `viewport_width_px`, `viewport_height_px`, `scroll_width_px`, `clipped_node_ids`, `overlapping_pairs`) from deterministic abstract layout constraints. Runtime-rendered DOM geometry, live CSS reflow, and PoP header/DOM digests are subsequently verified and attested post-render by `S04::VerifyEdgeRenderProbe` (`OC-CTR-PROOF-003`) using `EdgeRenderEnvelope` + `S19` telemetry (`Spec 04 §2.1`).
5. **`OC-REG-SURFACE-COMPILER` Plugin Port (`INV-SURF-007`):** Specialized emitter plugins register via `RegisterSurfaceCompilerPlugin` and resolve dynamically through `[[S14::ResolveActiveExtension]]` (`family = "OC-REG-SURFACE-COMPILER"`).

---

## 3. Deterministic Agent Surface Compiler (`OC-CTR-SURF-002`)

`CompileAgentSurface` lowers the identical `(ResolvedProjection, RankedDecisionDirective)` into `AgentSurfaceIR` (`OC-SCHEMA-SURF-AgentSurfaceIR@v1.0`) tailored for machine reasoning and [`S07`](07-native-agent-protocols.md) protocols and emits `OC-EVT-SURF-AGENT-COMPILED`:

1. **Bit-Deterministic Canonical Ordering (`INV-SURF-003`):**
   - `canonical_entities: CanonicalAgentEntity[]` sorted strictly by `node_id ASC`.
   - `typed_capabilities: AgentAffordanceContract[]` sorted strictly by `(affordance_id ASC, action_id ASC)`, exposing `input_schema_digest`, `output_schema_digest`, `supports_dry_run`, `blast_radius_tier`, and `human_root_only`.
   - `claim_evidence_graph: AgentClaimBinding[]` sorted strictly by `claim_id ASC`.
   - `policy_constraints: AgentPolicyGuard[]` sorted strictly by `guard_id ASC`.
2. **TCB Canonical Digest (`agent_ir_digest`):** Serialized under `canonical_profile` (`OC-CANON-JSON-v1` or `OC-CANON-CBOR-v1`) and hashed via `[[S01::ComputeCanonicalDigest]]`. Any non-deterministic ordering or non-finite value fails with `E_SURF_AGENT_NONDETERMINISTIC`.

---

## 4. Cross-Surface Parity Emitter & `S04` Proof Invocation (`OC-CTR-SURF-003`)

`CompileAndProveDualSurface` and `VerifyCrossSurfaceParity` enforce mathematical equivalence between `HumanExperienceIR` and `AgentSurfaceIR` (with `VerifyCrossSurfaceParity` independently enforcing `verifier_principal.id != proposer_principal_id`, `tx_commit_hash` / `target_coord` lock, and `human_ir.directive_digest == agent_ir.directive_digest` to cryptographically bind both surfaces to the identical `RankedDecisionDirective`, emitting `OC-EVT-SURF-PARITY-PROVEN` on pass or `OC-EVT-SURF-PARITY-DRIFT` on divergence):

### 4.1 Three-Way Bijection Verification (`INV-SURF-004`, `INV-SURF-005`)

1. **Claim Bijection (`claim_bijection_verified`):**
   $$\{\,(c.\text{claim\_id},\; c.\text{claim\_digest},\; c.\text{evidence\_digests},\; c.\text{valid\_window}) \mid c \in H.\text{claim\_disclosures}\,\} \;=\; \{\,(a.\text{claim\_id},\; a.\text{claim\_digest},\; a.\text{evidence\_digests},\; a.\text{valid\_window}) \mid a \in A.\text{claim\_evidence\_graph}\,\}$$
   Mismatch fails with `E_SURF_CLAIM_PARITY_DRIFT`.
2. **Affordance Bijection (`affordance_bijection_verified`):** Every non-internal `(action_id, required_cap_action, human_root_only)` tuple in `HumanAffordanceSpec[]` MUST map bijectively to `AgentAffordanceContract[]` (`E_SURF_AFFORDANCE_DRIFT`).
3. **Policy Parity (`policy_parity_verified`):** All autonomy tier constraints, `requires_human_signoff`, and `human_root_only` restrictions MUST agree identically (`E_SURF_POLICY_PARITY_DRIFT`).

### 4.2 End-to-End `S04` Proof Compilation & `PARITY_CERT` Emission (`INV-SURF-006`)

Inside `CompileAndProveDualSurface`, `S06` executes the mandatory verification pipeline:
1. Compile `HumanExperienceIR` (`CompileHumanSurface`) and `AgentSurfaceIR` (`CompileAgentSurface`).
2. Verify 3-way bijection and construct `[[S04::ParityWitness]]` (`surface_a_digest = human_ir_digest`, `surface_b_digest = agent_ir_digest`) + signed `S01::ProofReceipt` (`proof_kind = "PARITY_CERT"`, `predicate_id = "OC-PROOF-SURFACE-PARITY"`).
3. Invoke `[[S04::CompileDesignA11yProof]]` on `human_ir.verifiable_ir` (`DESIGN_A11Y`).
4. Invoke `[[S04::VerifyClaimClosure]]` on all bound claim IDs (`CLAIM_EVIDENCE`).
5. Assemble all receipts and witnesses via `[[S04::AssembleProofBundle]]` into `S04::ProofBundle`, returning `DualSurfaceCompilationBundle` ready for [`S03`](03-executable-state-machines.md) `PublishingFSM` (`PB-T02`, `PB-T04`).

---

## 5. Capabilities, Error Codes & Named Invariants (`S06`)

### 5.1 Capability Vocabulary (`OC-CAP-SURF-*`)
`OC-CAP-SURF-COMPILE`, `OC-CAP-SURF-PROVE`, `OC-CAP-SURF-READ`, `OC-CAP-SURF-COMPILER-REGISTER`.

### 5.2 Normative Error Codes (`E_SURF_*`)
`E_SURF_UNAUTHORIZED_CAPABILITY`, `E_SURF_INVALID_PROJECTION_INPUT`, `E_SURF_DIRECTIVE_COORD_MISMATCH`, `E_SURF_AGENT_NONDETERMINISTIC`, `E_SURF_CLAIM_PARITY_DRIFT`, `E_SURF_AFFORDANCE_DRIFT`, `E_SURF_POLICY_PARITY_DRIFT`, `E_SURF_PROOF_GATE_FAILED`, `E_SURF_COMPILER_PLUGIN_NOT_FOUND`, `E_SURF_COMPILER_PLUGIN_INCOMPATIBLE`.

### 5.3 Named Invariants (`INV-SURF-001`–`INV-SURF-008`)
- **`INV-SURF-001` (Single-Source Snapshot Equivalence):** Both `HumanExperienceIR` and `AgentSurfaceIR` compile from the exact same `(tx_commit_hash, target_coord, directive_digest)`.
- **`INV-SURF-002` (Human IR Verification Embedding):** Every `HumanExperienceIR` embeds a complete `S04::VerifiableArtifactIR` for pre-render proof compilation.
- **`INV-SURF-003` (Bit-Deterministic Agent Surface Canonicalization):** Identical inputs under fixed `canonical_profile` produce byte-identical `AgentSurfaceIR` and `agent_ir_digest`.
- **`INV-SURF-004` (Claim & Evidence Bijection):** Every claim and evidence binding matches 1:1 across human disclosures and agent graphs.
- **`INV-SURF-005` (Affordance & Policy Parity):** Interactive affordances, capability requirements, and `human_root_only` guards match identically across both surfaces.
- **`INV-SURF-006` (Mandatory `PARITY_CERT` & `S04::ProofBundle` Gate):** `CompileAndProveDualSurface` emits a valid `CrossSurfaceParityProof` (`OC-PROOF-SURFACE-PARITY`) and `S04::ProofBundle` or fails closed.
- **`INV-SURF-007` (Decoupled Surface Emitter Plugins):** `OC-REG-SURFACE-COMPILER` plugins execute purely over `(ResolvedProjection, RankedDecisionDirective)` resolved via `S14`.
- **`INV-SURF-008` (Capability-Gated Surface Compilation):** Every compilation and parity verification operation verifies `[[S01::VerifyCapability]]`.

### 5.4 Emitted Events (`OC-EVT-SURF-*`)

| Event ID | Contract | Event Name | Payload Type | Emission Guarantee | Trigger |
|---|---|---|---|---|---|
| `OC-EVT-SURF-HUMAN-COMPILED` | `OC-CTR-SURF-001` | `HumanSurfaceCompiled` | `HumanExperienceIR` | `best-effort-telemetry` | `CompileHumanSurface` emits canonical `HumanExperienceIR` |
| `OC-EVT-SURF-AGENT-COMPILED` | `OC-CTR-SURF-002` | `AgentSurfaceCompiled` | `AgentSurfaceIR` | `best-effort-telemetry` | `CompileAgentSurface` emits deterministic `AgentSurfaceIR` |
| `OC-EVT-SURF-PARITY-PROVEN` | `OC-CTR-SURF-003` | `CrossSurfaceParityProven` | `CrossSurfaceParityProof` | `exactly-once-ledger` | `CompileAndProveDualSurface` / `VerifyCrossSurfaceParity` proves 3-way bijection |
| `OC-EVT-SURF-PARITY-DRIFT` | `OC-CTR-SURF-003` | `CrossSurfaceParityDriftDetected` | `S04::ParityWitness` | `exactly-once-ledger` | Parity verification detects claim, affordance, or policy divergence |
