# Spec 05 — Neuro-Symbolic Decision, Autonomy Governor & Decoupled Extension Registry (`S05`: `OC-NEURO-SYMBOLIC`, `S14`: `OC-EXTENSION-REGISTRY`)

> **Status:** Normative Specification (`M2`)  
> **Subsystems:** [`S05`](../registry/subsystems/S05-neuro-symbolic.json) (`OC-NEURO-SYMBOLIC`, Layer `L2`, `dependencies: ["S01", "S02"]`) & [`S14`](../registry/subsystems/S14-extension-registry.json) (`OC-EXTENSION-REGISTRY`, Layer `L2`, `dependencies: ["S01", "S04"]`)  
> **Contracts:** [`C05`](../registry/contracts/C05-decision-contracts.json) (`OC-CTR-DECIDE-001`, `OC-CTR-DECIDE-002`, `OC-CTR-DECIDE-003`; Port: `OC-REG-CAUSAL-EVAL`) & [`C14`](../registry/contracts/C14-extension-contracts.json) (`OC-CTR-EXT-001`, `OC-CTR-EXT-002`)  
> **Owned Packages:** `packages/@objectcore/neuro-symbolic-engine` (`S05`), `packages/@objectcore/extension-registry` (`S14`)  
> **Imported Symbols:**
> - `S05` from [`S01`](01-tcb-kernel-and-trust-model.md) (`OC-CTR-TCB-001`, `OC-CTR-TCB-002`): `[[S01::HashAlg]]`, `[[S01::DomainKind]]`, `[[S01::CanonicalProfile]]`, `[[S01::CanonicalValueAST]]`, `[[S01::SignatureAlg]]`, `[[S01::PrincipalClass]]`, `[[S01::ProofKind]]`, `[[S01::BlastRadiusTier]]`, `[[S01::AxisScope]]`, `[[S01::MerkleStep]]`, `[[S01::ContentDigest]]`, `[[S01::SignatureEnvelope]]`, `[[S01::PrincipalId]]`, `[[S01::LatticeScopeDescriptor]]`, `[[S01::ResourceScopeDescriptor]]`, `[[S01::CapabilityToken]]`, `[[S01::RevocationFrontier]]`, `[[S01::ProofReceipt]]`, `[[S01::RootKeySet]]`, `[[S01::VerifySignature]]`, `[[S01::VerifyCapability]]`, `[[S01::ComputeCanonicalDigest]]`, `[[S01::CeremonyKind]]`, `[[S01::AutonomyTier]]`, `[[S01::QuorumSignatureEntry]]`, `[[S01::QuorumAttestation]]`, `[[S01::VerifyQuorumAttestation]]`
> - `S05` from [`S02`](02-bitemporal-hypergraph-lattice.md) (`OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`): `[[S02::NodeId]]`, `[[S02::EdgeId]]`, `[[S02::RoleName]]`, `[[S02::CanonicalMap]]`, `[[S02::TxCommitHash]]`, `[[S02::TxWindow]]`, `[[S02::ValidWindow]]`, `[[S02::NodeRef]]`, `[[S02::HyperNode]]`, `[[S02::HyperEdge]]`, `[[S02::QueryAt]]`, `[[S02::AppendAssertion]]`, `[[S02::AxisKind]]`, `[[S02::LatticeCoord]]`, `[[S02::FieldProvenance]]`, `[[S02::ProvenanceTrace]]`, `[[S02::ResolvedProjection]]`, `[[S02::ResolveEffectiveGraph]]`
> - `S14` from [`S01`](01-tcb-kernel-and-trust-model.md) & [`S04`](04-verification-as-proof-compiler.md): `[[S01::PreservedExtensionBag]]`, `[[S01::TrustedVerifierRegistry]]`, `[[S01::ProofVerificationResult]]`, `[[S01::VerifyProofReceipt]]`, `[[S01::QuorumVerificationResult]]`, `[[S01::AxiomId]]`, `[[S01::AxiomVerdict]]`, `[[S01::AxiomEvalContext]]`, `[[S01::AxiomEvaluationBundle]]`, `[[S01::SelfImprovementProposal]]`, `[[S01::AdmissionContext]]`, `[[S01::AdmissionReceipt]]`, `[[S01::AdmissionRejection]]`, `[[S01::AdmissionDecision]]`, `[[S01::AdmitSelfImprovement]]`, `[[S04::CounterexampleWitness]]`, `[[S04::ParityWitness]]`, `[[S04::ProofBundle]]`, `[[S04::VerifyProofBundleInput]]`, `[[S04::ProofBundleVerificationResult]]`, `[[S04::VerifyProofBundle]]`

---

## 1. Neuro-Symbolic Decisioning & Formal Lexicographic Preference Theorem (`S05` — `OC-CTR-DECIDE-001`)

`S05` (`OC-NEURO-SYMBOLIC`) guarantees that statistical or contextual optimization **never** compromises constitutional safety, compliance, privacy, or claim-grounding constraints (`INV-SYS-006`).

### 1.1 Stratified Symbolic Invariant Dialects

Every `SymbolicVetoInvariant` belongs to one of three bounded-execution decidable dialects (`SymbolicLogicDialect`):
1. **`STRATIFIED_DATALOG`**: Stratified negation over finite [`S02`](02-bitemporal-hypergraph-lattice.md) relations (`ResolvedProjection`) with zero unstratified recursion (`E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED`).
2. **`QF_LIA_SMT`**: Quantifier-free linear integer arithmetic over fixed-point milli/bps bounds, lattice depths, and valid-window intervals.
3. **`CONJUNCTIVE_PREDICATE`**: Bounded predicate conjunction over capability scopes, blast-radius tiers, and claim citations.

All solvers execute within `max_solver_steps <= 4096` with zero wall-clock or external I/O access (`INV-DECIDE-002`). New invariants are persisted immutably in `S02` via `RegisterSymbolicInvariant` (`OC-CAP-DECIDE-POLICY-WRITE`), which verifies dialect stratification and step bounds (`E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED`) before calling `[[S02::AppendAssertion]]`.

### 1.2 Theorem: Strict Lexicographic Symbolic Dominance (`INV-DECIDE-001`)

Let $\mathcal{A}$ be the finite set of `CandidateAction`s, $\mathcal{I}(c)$ be the active `SymbolicVetoInvariant` set for `target_coord`, and $U_{\text{causal}}(a) \in \mathbb{Z}$ be any finite counterfactual uplift score (`expected_uplift_bps`). Define the lexicographic decision utility function $V : \mathcal{A} \to \{0, 1\} \times (\mathbb{Z} \cup \{-\infty\})$:
$$V(a) = \begin{cases} (0,\; -\infty) & \text{if } \exists \phi \in \mathcal{I}(c).\; \neg \phi(a, \text{ResolvedProjection}) \\ (1,\; U_{\text{causal}}(a)) & \text{if } \forall \phi \in \mathcal{I}(c).\; \phi(a, \text{ResolvedProjection}) \end{cases}$$
ordered lexicographically by $(f_1, u_1) < (f_2, u_2) \iff (f_1 < f_2) \lor (f_1 = f_2 \land u_1 < u_2)$.

**Proof of Non-Compensatory Veto Dominance:**
For any symbolically infeasible action $a_{\text{vetoed}}$ and any symbolically feasible action $a_{\text{feasible}}$, $V(a_{\text{vetoed}}) = (0, -\infty) < (1, U_{\text{causal}}(a_{\text{feasible}}))$ holds unconditionally regardless of how large $U_{\text{causal}}(a_{\text{vetoed}})$ would be. Furthermore, `EvaluateSymbolicGate` partitions candidates into `admitted_actions` ($f = 1$) and `vetoed_action_ids` ($f = 0$) **prior** to invoking `ComputeCausalDecision` and emits `OC-EVT-DECIDE-SYMBOLIC-VETO` whenever any candidate is vetoed. If `admitted_actions == []`, `ComputeCausalDecision` fails closed with `E_DECIDE_ALL_ACTIONS_VETOED`.

---

## 2. Causal Uplift, PII-Free `ContextVector` & `OC-REG-CAUSAL-EVAL` (`S05` — `OC-CTR-DECIDE-002`)

### 2.1 `StructuralCausalModel` Acyclicity & Positivity (`INV-DECIDE-003`, `INV-DECIDE-005`)

1. **Kahn Acyclicity (`ValidateCausalModel`):** Every `StructuralCausalModel` (`TREATMENT`, `OUTCOME`, `CONFOUNDER`, `MEDIATOR`, `INSTRUMENT`) undergoes deterministic Kahn topological sort over `(var_name, parent_vars)` (`E_DECIDE_CAUSAL_MODEL_CYCLE`).
2. **Positivity Overlap Constraint (`INV-DECIDE-005`):** For every admitted action $a \in \text{admitted\_actions}$, the estimated treatment propensity $p(a \mid x) = \text{propensity\_milli} / 1000$ MUST satisfy $\text{propensity\_milli} \ge \text{model.min\_propensity\_milli}$ (`E_DECIDE_CAUSAL_POSITIVITY_VIOLATION`), preventing extrapolation into zero-support covariate regions.

### 2.2 PII-Free `ContextVector` & Seed-Deterministic Ranking (`INV-DECIDE-004`)

- **Zero-PII Structural Boundary (`INV-DECIDE-004`):** `ContextVector` accepts only cohort-bucketed features (`bucket_cohort_id`, `pii_free_features`) accompanied by a verifiable `pii_scrubbed_attestation_digest`. Any unverified context or disallowed personal identifier field fails immediately with `E_DECIDE_PII_CONTAMINATION`.
- **Seed-Deterministic `OC-REG-CAUSAL-EVAL` Port (`INV-DECIDE-008`):** `RegisterCausalEvaluator` registers pure uplift estimators (`DOUBLY_ROBUST | CATE_UPLIFT | THOMPSON_SEEDED`) under `OC-REG-CAUSAL-EVAL` requiring `requires_pii_free_context == true` (`E_DECIDE_EVALUATOR_IMPURE`) and emitting `OC-EVT-DECIDE-CAUSAL-EVAL-REGISTERED`. `ComputeCausalDecision` mixes any exploration strictly from the explicit `seed_digest` (`bounded-stochastic-with-seed`), emits `OC-EVT-DECIDE-DIRECTIVE-EMITTED`, and signs `RankedDecisionDirective` pinning `tx_commit_hash`, `selected_action_id`, `fallback_action_id`, `effective_autonomy_tier`, and `requires_human_signoff`.

---

## 3. Risk-Calibrated Autonomy Governor `A0`–`A4` (`S05` — `OC-CTR-DECIDE-003`)

`S05` enforces five calibrated autonomy tiers (`[[S01::AutonomyTier]]`) governing which decisions may execute autonomously versus requiring [`S03`](03-executable-state-machines.md) `SignOffFSM` human approval. **`EvaluateAutonomyPolicy`** (`OC-CAP-DECIDE-GOVERN`, enforcing `verifier_principal.id != proposer_principal_id`) evaluates a requested tier against `AutonomyPolicyEnvelope`, blast radius, ECE/drift health, and optional `HUMAN_ROOT` `QuorumAttestation`, updating `AutonomyStateSnapshot` deterministically and emitting an `AUTONOMY_POLICY` (or `OC-PROOF-CALIBRATION-DRIFT`) `S01::ProofReceipt`:

| Tier | Operational Authority | Max Blast Radius Without Quorum | Required `ProofReceipt` / Quorum Gate |
|---|---|---|---|
| `A0` | **Observer / Frozen** — read & simulate only; zero autonomous writes | `NONE` | All mutations require `HUMAN_ROOT` quorum |
| `A1` | **Draft-Only** — create `Draft` / `SpeculativeBranch` proposals only | `LOW` | Cannot activate or publish autonomously |
| `A2` | **Bounded Auto-Validate** — promote `LOW` blast-radius items when proofs pass | `LOW` | `AUTONOMY_POLICY` + `S04` proof bundle |
| `A3` | **Calibrated Canary & Experiment** — autonomous `LOW`/`MEDIUM` canary steps | `MEDIUM` | `AUTONOMY_POLICY` + live ECE/drift within envelope |
| `A4` | **Full Delegated Policy Execution** — autonomous promotion within ceiling | `HIGH` (`CRITICAL` always requires human quorum) | `M-of-N` `AUTONOMY_CEILING_ELEVATION` quorum to enter `A4` |

### 3.1 Calibration Drift Auto-Throttle & Recovery (`INV-DECIDE-006`, `INV-DECIDE-007`, `INV-DECIDE-009`)

1. **Drift Auto-Throttle (`ReportCalibrationTelemetry`):** Whenever `observed_ece_milli > policy.max_ece_milli` or `observed_drift_milli > policy.max_drift_milli`, `S05` automatically clamps `effective_tier` down to `A1` (or `A0` on severe drift), sets `throttled = true`, emits `OC-EVT-DECIDE-AUTONOMY-THROTTLED`, and issues an `AUTONOMY_POLICY` receipt with `predicate_id = "OC-PROOF-CALIBRATION-DRIFT"` triggering `LifecycleFSM` `LC-T06`.
2. **Asymmetric Ceiling Elevation (`INV-DECIDE-007`):** Downgrading autonomy is single-step fast-path. Elevating `effective_tier` above `policy.ceiling_tier` or into `A4` without a verified `[[S01::VerifyQuorumAttestation]]` (`ceremony_kind = "AUTONOMY_CEILING_ELEVATION"`) fails with `E_DECIDE_AUTONOMY_CEILING_EXCEEDED` (`AXIOM-TCB-04`).
3. **Replay-Gated Recovery (`RecoverAutonomyThrottle`):** Clearing a throttle autonomously via verified replay metrics (`replay_ece_milli <= max_ece_milli` and `replay_drift_milli <= max_drift_milli`, else `E_DECIDE_CALIBRATION_DRIFT_ACTIVE`) is permitted up to `policy.ceiling_tier` (`<= A3`, enabling `S26::ProveAndReplayCandidate` autonomous replay verification), whereas recovery above `policy.ceiling_tier` or into `A4` requires a verified `HUMAN_ROOT QuorumAttestation` (`E_DECIDE_AUTONOMY_CEILING_EXCEEDED`), emitting `OC-EVT-DECIDE-AUTONOMY-RECOVERED` and `OC-PROOF-CALIBRATION-RECOVERY` for `LifecycleFSM` `LC-T08`.

---

## 4. Decoupled Extension Registry Across 5 `OC-REG-*` Families (`S14` — `OC-CTR-EXT-001`)

`S14` (`OC-EXTENSION-REGISTRY`) provides the universal Layer-2 control plane enabling every `objectcore.ai` plugin family to register, evolve, and hot-swap safely without modifying core engine code (`INV-SYS-012`).

### 4.1 Five Canonical `OC-REG-*` Registry Families

| `ExtensionFamily` | Defining Host Subsystem | Purpose & Isolation Guarantee |
|---|---|---|
| `OC-REG-DXP-ADAPTER` | `S14` (Registry Owner, `L2`) / `S11` (Host SPI `OC-EXT-SPI-ADAPTER`, `L1`) | Pluggable zero-privilege source ingestion adapters implementing the 5-method adapter SPI |
| `OC-REG-SURFACE-COMPILER` | [`S06`](06-dual-surface-compiler.md) (Layer `L3`) | Pure surface emitter plugins targeting human or agent IRs |
| `OC-REG-PROOF-RULE` | [`S04`](04-verification-as-proof-compiler.md) (Layer `L2`) | Pure bounded-step domain proof rule evaluators |
| `OC-REG-CAUSAL-EVAL` | `S05` (Layer `L2`) | Pure seed-deterministic counterfactual uplift estimators |
| `OC-REG-PROTOCOL-TRANSPORT` | [`S07`](07-native-agent-protocols.md) (Layer `L3`) | Transport bindings (`OCAP`, `MCP`, `A2A`) onto canonical protocol verbs |

### 4.2 Manifest Validation, Additive Evolution & Bidirectional Codecs (`INV-EXT-001`, `INV-EXT-004`, `INV-EXT-005`)

1. **Unconditional L0 Rejection (`INV-EXT-001`):** Both `RegisterExtension` (emitting `OC-EVT-EXT-REGISTERED` on success) and `DeprecateExtension` (emitting `OC-EVT-EXT-DEPRECATED` on success) inspect `manifest.target_layer` and `manifest.target_ring`. Any attempt targeting `target_layer == 0` or `target_ring == "L0-immutable-tcb"` fails unconditionally with `E_EXT_L0_IMMUTABLE_REJECTED`. Initial epoch registration via `RegisterExtension` commits the `ExtensionBindingRecord` directly with `status = "ACTIVE"` so subsequent `ResolveActiveExtension` lookups return an `ACTIVE` binding immediately.
2. **Proof-Carrying Registration (`INV-EXT-003`):** Every `RegisterExtensionInput` MUST attach an `[[S04::ProofBundle]]` verified via `[[S04::VerifyProofBundle]]` (`E_EXT_PROOF_BUNDLE_INVALID`), plus an `[[S01::VerifyCapability]]` check over `cap_token_chain` for `OC-CAP-EXT-REGISTER`.
3. **Additive-Only, Major Codecs & Active Resolution (`INV-EXT-004`, `INV-EXT-005`):**
   - Minor/patch upgrades require `additive_only_verified == true` and `unknown_preservation == true` (`E_EXT_COMPATIBILITY_INCOMPATIBLE`).
   - Any major version bump (`manifest.semver.major > previous_major_version`) MUST supply a non-null `CodecDescriptor` with `bidirectional == true` and a valid `roundtrip_proof_digest` (`E_EXT_CODEC_REQUIRED_ON_MAJOR`).
   - `CheckExtensionCompatibility` computes the pure algebraic meet of `(semver, declared_capabilities ∩ capability_ceiling)` before binding.
   - `ResolveActiveExtension` (`OC-CAP-EXT-READ`) deterministically resolves the current active (or requested epoch) `ExtensionBindingRecord` for any `(family, extension_id)`.

---

## 5. 4-Phase Epoch-Draining Hot-Swap Protocol (`S14` — `OC-CTR-EXT-002`)

`S14` coordinates zero-downtime, zero-tearing runtime upgrades strictly across Layers `L1`–`L4` via a monotonic 4-phase state machine (`HotSwapPhase`):

```text
  [BeginEpochHotSwap]
   (requires L1-L4, S01::AdmissionReceipt, S04::ProofBundle, shadow_health_passed)
          │
          ▼
  PHASE_1_PREPARE_SHADOW ──(AdvanceHotSwapPhase)──▶ PHASE_2_DUAL_EPOCH_DRAIN
          │                                                 │
          │ (RollbackHotSwap)                               │ (observed_in_flight_old_epoch == 0
          ▼                                                 │  && now_utc_ms <= drain_deadline_utc_ms)
     ROLLED_BACK ◀──(RollbackHotSwap / timeout)────         ▼
          ▲                                         PHASE_3_ATOMIC_CUTOVER
          │                                                 │
          └──────(RollbackHotSwap before Phase 4)───────────┤ (AdvanceHotSwapPhase)
                                                            ▼
                                                    PHASE_4_RETIRE_OLD
```

1. **Hard L0 Hot-Swap Prohibition (`INV-EXT-001`):** `BeginEpochHotSwap` and `AdvanceHotSwapPhase` immediately reject `target_layer == 0` or `target_ring == "L0-immutable-tcb"` with `E_EXT_L0_HOTSWAP_FORBIDDEN`.
2. **Admission & Proof Prerequisite (`INV-EXT-003`):** `BeginEpochHotSwap` verifies that `admission_decision` is an `[[S01::AdmissionReceipt]]` from `[[S01::AdmitSelfImprovement]]` (`E_EXT_ADMISSION_REQUIRED`) and `proof_bundle` passes `[[S04::VerifyProofBundle]]`, plus `shadow_health_passed == true` (`E_EXT_SHADOW_WARMUP_FAILED`), entering `PHASE_1_PREPARE_SHADOW` and emitting `OC-EVT-EXT-HOTSWAP-STARTED`.
3. **Zero-Tearing Drain Barrier (`INV-EXT-006`):** `PHASE_2_DUAL_EPOCH_DRAIN` routes new requests to `new_epoch` while tracking `in_flight_old_epoch` completions. `AdvanceHotSwapPhase` (emitting `OC-EVT-EXT-HOTSWAP-PHASE-ADVANCED`) gates entry into `PHASE_3_ATOMIC_CUTOVER` strictly on `observed_in_flight_old_epoch == 0` before `drain_deadline_utc_ms` (`E_EXT_DRAIN_TIMEOUT` / `E_EXT_INVALID_PHASE_TRANSITION`).
4. **Atomic Rollback & State Inspection (`INV-EXT-007`):** Prior to `PHASE_4_RETIRE_OLD`, `RollbackHotSwap` atomically restores `old_epoch`, enters `ROLLED_BACK`, and emits `OC-EVT-EXT-HOTSWAP-ROLLED-BACK`. Callers holding `OC-CAP-EXT-READ` inspect any in-progress or completed swap snapshot via `GetHotSwapState(GetHotSwapStateInput) -> HotSwapState`.

---

## 6. Capabilities, Error Codes & Named Invariants (`S05` & `S14`)

### 6.1 Capability Vocabulary (`OC-CAP-DECIDE-*`, `OC-CAP-EXT-*`)
- **`S05`:** `OC-CAP-DECIDE-GATE`, `OC-CAP-DECIDE-POLICY-WRITE`, `OC-CAP-DECIDE-INFER`, `OC-CAP-DECIDE-EVAL-REGISTER`, `OC-CAP-DECIDE-GOVERN`, `OC-CAP-DECIDE-TELEMETRY`.
- **`S14`:** `OC-CAP-EXT-REGISTER`, `OC-CAP-EXT-READ`, `OC-CAP-EXT-GOVERN`, `OC-CAP-EXT-HOTSWAP`.

### 6.2 Normative Error Codes (`E_DECIDE_*`, `E_EXT_*`)
- **`S05` (`E_DECIDE_*`):** `E_DECIDE_UNAUTHORIZED_CAPABILITY`, `E_DECIDE_SYMBOLIC_VETO`, `E_DECIDE_ALL_ACTIONS_VETOED`, `E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED`, `E_DECIDE_CAUSAL_MODEL_CYCLE`, `E_DECIDE_CAUSAL_POSITIVITY_VIOLATION`, `E_DECIDE_PII_CONTAMINATION`, `E_DECIDE_EVALUATOR_NOT_FOUND`, `E_DECIDE_EVALUATOR_IMPURE`, `E_DECIDE_AUTONOMY_THROTTLED`, `E_DECIDE_AUTONOMY_CEILING_EXCEEDED`, `E_DECIDE_CALIBRATION_DRIFT_ACTIVE`, `E_DECIDE_BLAST_RADIUS_EXCEEDED`.
- **`S14` (`E_EXT_*`):** `E_EXT_UNAUTHORIZED_CAPABILITY`, `E_EXT_L0_IMMUTABLE_REJECTED`, `E_EXT_L0_HOTSWAP_FORBIDDEN`, `E_EXT_INVALID_MANIFEST`, `E_EXT_UNKNOWN_FAMILY`, `E_EXT_CODEC_REQUIRED_ON_MAJOR`, `E_EXT_COMPATIBILITY_INCOMPATIBLE`, `E_EXT_PROOF_BUNDLE_INVALID`, `E_EXT_ADMISSION_REQUIRED`, `E_EXT_EXTENSION_NOT_FOUND`, `E_EXT_SHADOW_WARMUP_FAILED`, `E_EXT_DRAIN_TIMEOUT`, `E_EXT_INVALID_PHASE_TRANSITION`, `E_EXT_SWAP_ROLLBACK_FAILED`.

### 6.3 Named Invariants (`INV-DECIDE-001`–`010`, `INV-EXT-001`–`008`)
- **`INV-DECIDE-001` (Lexicographic Symbolic Dominance):** Symbolic vetoes yield $-\infty$ utility and strictly dominate all causal uplift scores.
- **`INV-DECIDE-002` (Stratified & Bounded Symbolic Evaluation):** All symbolic invariants are stratified and bounded within `max_solver_steps <= 4096`.
- **`INV-DECIDE-003` (Causal DAG Acyclicity):** Every `StructuralCausalModel` passes Kahn topological cycle verification.
- **`INV-DECIDE-004` (PII-Free Causal Contexts):** `ContextVector` rejects unverified or raw PII payloads before inference.
- **`INV-DECIDE-005` (Positivity Overlap Enforcement):** Admitted actions meet `propensity_milli >= min_propensity_milli`.
- **`INV-DECIDE-006` (Calibration Drift Auto-Throttle):** ECE/drift threshold breaches automatically downgrade `effective_tier` and emit `OC-PROOF-CALIBRATION-DRIFT`.
- **`INV-DECIDE-007` (Asymmetric Autonomy Ceiling Elevation):** Elevating autonomy above ceiling requires verified `HUMAN_ROOT` quorum (`AXIOM-TCB-04`).
- **`INV-DECIDE-008` (Seed-Deterministic Causal Replay):** Fixed `(seed_digest, snapshot, context)` produces bit-identical `RankedDecisionDirective`s.
- **`INV-DECIDE-009` (Blast-Radius Governance Gate):** Actions exceeding `max_blast_radius` require human signoff regardless of uplift.
- **`INV-DECIDE-010` (Capability-Gated Decision & Policy Ops):** All non-pure operations authorize via `[[S01::VerifyCapability]]`.
- **`INV-EXT-001` (L0 Immutability & Hot-Swap Exclusion):** Any extension registration or hot-swap targeting Layer 0 / `L0-immutable-tcb` fails unconditionally.
- **`INV-EXT-002` (Capability-Gated Registry Operations):** Registration, resolution, deprecation, and hot-swap require attenuated `OC-CAP-EXT-*` tokens.
- **`INV-EXT-003` (Proof- & Admission-Gated Extension Lifecycle):** Registration requires valid `S04::ProofBundle`; hot-swap additionally requires `S01::AdmissionReceipt`.
- **`INV-EXT-004` (Additive Schema Evolution & Unknown Preservation):** Non-major upgrades preserve additive-only semantics and `_preservedExtensions`.
- **`INV-EXT-005` (Bidirectional Major-Version Codecs):** Major version transitions require a roundtrip-verified `CodecDescriptor`.
- **`INV-EXT-006` (Zero-Tearing Epoch Drain Barrier):** `PHASE_3_ATOMIC_CUTOVER` is forbidden until `in_flight_old_epoch == 0`.
- **`INV-EXT-007` (Atomic Pre-Retirement Rollback):** Active swaps revert atomically to `old_epoch` on timeout or rollback signal before `PHASE_4_RETIRE_OLD`.
- **`INV-EXT-008` (Monotonic Epoch & Family Isolation):** Extension IDs and epochs are strictly scoped to the five registered `OC-REG-*` families.

### 6.4 Emitted Events (`OC-EVT-DECIDE-*`, `OC-EVT-EXT-*`)

| Event ID | Contract | Event Name | Payload Type | Emission Guarantee | Trigger |
|---|---|---|---|---|---|
| `OC-EVT-DECIDE-SYMBOLIC-VETO` | `OC-CTR-DECIDE-001` | `SymbolicInvariantVetoed` | `SymbolicGateResult` | `exactly-once-ledger` | `EvaluateSymbolicGate` vetoes one or more candidate actions before causal ranking |
| `OC-EVT-DECIDE-DIRECTIVE-EMITTED` | `OC-CTR-DECIDE-002` | `CausalDirectiveEmitted` | `RankedDecisionDirective` | `exactly-once-ledger` | `ComputeCausalDecision` signs a symbolically feasible, causally ranked directive |
| `OC-EVT-DECIDE-CAUSAL-EVAL-REGISTERED` | `OC-CTR-DECIDE-002` | `CausalEvaluatorRegistered` | `CausalEvalRegistrationReceipt` | `exactly-once-ledger` | `RegisterCausalEvaluator` registers a pure uplift estimator under `OC-REG-CAUSAL-EVAL` |
| `OC-EVT-DECIDE-AUTONOMY-THROTTLED` | `OC-CTR-DECIDE-003` | `AutonomyThrottled` | `AutonomyThrottleNotice` | `exactly-once-ledger` | `ReportCalibrationTelemetry` / `EvaluateAutonomyPolicy` auto-downgrades tier on ECE/drift breach |
| `OC-EVT-DECIDE-AUTONOMY-RECOVERED` | `OC-CTR-DECIDE-003` | `AutonomyRecovered` | `AutonomyGovernanceDecision` | `exactly-once-ledger` | `RecoverAutonomyThrottle` clears throttle after passing replay ECE/drift bounds |
| `OC-EVT-EXT-REGISTERED` | `OC-CTR-EXT-001` | `ExtensionRegistered` | `ExtensionRegistrationReceipt` | `exactly-once-ledger` | `RegisterExtension` registers a proof-verified L1–L4 extension under `OC-REG-*` |
| `OC-EVT-EXT-DEPRECATED` | `OC-CTR-EXT-001` | `ExtensionDeprecated` | `ExtensionLifecycleReceipt` | `exactly-once-ledger` | `DeprecateExtension` transitions an L1–L4 extension epoch to `DEPRECATED` or `REVOKED` |
| `OC-EVT-EXT-HOTSWAP-STARTED` | `OC-CTR-EXT-002` | `HotSwapStarted` | `HotSwapState` | `exactly-once-ledger` | `BeginEpochHotSwap` opens `PHASE_1_PREPARE_SHADOW` after admission and proof checks |
| `OC-EVT-EXT-HOTSWAP-PHASE-ADVANCED` | `OC-CTR-EXT-002` | `HotSwapPhaseAdvanced` | `HotSwapState` | `exactly-once-ledger` | `AdvanceHotSwapPhase` transitions monotonically across `PHASE_2`–`PHASE_4` |
| `OC-EVT-EXT-HOTSWAP-ROLLED-BACK` | `OC-CTR-EXT-002` | `HotSwapRolledBack` | `HotSwapState` | `exactly-once-ledger` | `RollbackHotSwap` reverts active epoch to `old_epoch` and enters `ROLLED_BACK` |
