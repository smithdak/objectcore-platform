# Spec 09 — Human Mission Control Surface (`S09`: `OC-MISSION-CONTROL`)

> **Status:** Normative Specification (`M2`)  
> **Subsystem:** [`S09`](../registry/subsystems/S09-mission-control.json) (`OC-MISSION-CONTROL`, Layer `L4`, `dependencies: ["S01", "S02", "S03", "S04", "S05", "S06", "S08", "S21"]`)  
> **Contracts:** [`C09`](../registry/contracts/C09-control-contracts.json) (`OC-CTR-CTRL-001`, `OC-CTR-CTRL-002`, `OC-CTR-CTRL-003`)  
> **Owned Packages:** `apps/@objectcore/mission-control`  
> **Imported Symbols:**
> - From [`S01`](01-tcb-kernel-and-trust-model.md) (`OC-CTR-TCB-001`, `OC-CTR-TCB-002`): `[[S01::HashAlg]]`, `[[S01::DomainKind]]`, `[[S01::CanonicalProfile]]`, `[[S01::CanonicalValueAST]]`, `[[S01::SignatureAlg]]`, `[[S01::PrincipalClass]]`, `[[S01::ProofKind]]`, `[[S01::BlastRadiusTier]]`, `[[S01::AxisScope]]`, `[[S01::MerkleStep]]`, `[[S01::ContentDigest]]`, `[[S01::SignatureEnvelope]]`, `[[S01::PrincipalId]]`, `[[S01::LatticeScopeDescriptor]]`, `[[S01::ResourceScopeDescriptor]]`, `[[S01::CapabilityToken]]`, `[[S01::RevocationFrontier]]`, `[[S01::ProofReceipt]]`, `[[S01::RootKeySet]]`, `[[S01::TrustedVerifierRegistry]]`, `[[S01::ComputeCanonicalDigest]]`, `[[S01::VerifySignature]]`, `[[S01::VerifyCapability]]`, `[[S01::VerifyProofReceipt]]`, `[[S01::CeremonyKind]]`, `[[S01::AutonomyTier]]`, `[[S01::QuorumSignatureEntry]]`, `[[S01::QuorumAttestation]]`, `[[S01::VerifyQuorumAttestation]]`
> - From [`S02`](02-bitemporal-hypergraph-lattice.md) (`OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`, `OC-CTR-GRAPH-003`): `[[S02::NodeId]]`, `[[S02::EdgeId]]`, `[[S02::RoleName]]`, `[[S02::CanonicalMap]]`, `[[S02::TxCommitHash]]`, `[[S02::TxWindow]]`, `[[S02::ValidWindow]]`, `[[S02::NodeRef]]`, `[[S02::HyperNode]]`, `[[S02::HyperEdge]]`, `[[S02::AxisKind]]`, `[[S02::LatticeCoord]]`, `[[S02::FieldProvenance]]`, `[[S02::ProvenanceTrace]]`, `[[S02::ResolvedProjection]]`, `[[S02::ResolveEffectiveGraph]]`, `[[S02::BranchId]]`, `[[S02::BranchStatus]]`, `[[S02::SpeculativeBranch]]`, `[[S02::SupersessionPair]]`, `[[S02::AttributeOverrideDiff]]`, `[[S02::LatticeShiftDiff]]`, `[[S02::TemporalOverlapDiff]]`, `[[S02::SemanticDelta]]`, `[[S02::ConflictKind]]`, `[[S02::ConflictItem]]`, `[[S02::ConflictBundle]]`, `[[S02::ResolutionAttestation]]`, `[[S02::MergeResult]]`, `[[S02::DiffBranch]]`, `[[S02::ResolveAndMerge]]`
> - From [`S03`](03-executable-state-machines.md) (`OC-CTR-FSM-001`, `OC-CTR-FSM-002`): `[[S03::MachineId]]`, `[[S03::StateId]]`, `[[S03::InstanceId]]`, `[[S03::FSMInstanceState]]`, `[[S03::TransitionReceipt]]`, `[[S03::RequestTransitionInput]]`, `[[S03::InstantiateMachineRequest]]`, `[[S03::InstantiateMachine]]`, `[[S03::RequestTransition]]`, `[[S03::GetInstanceState]]`, `[[S03::VerifyTransitionChain]]`
> - From [`S04`](04-verification-as-proof-compiler.md) (`OC-CTR-PROOF-001`, `OC-CTR-PROOF-003`): `[[S04::ConformanceLevel]]`, `[[S04::DesignTokenBinding]]`, `[[S04::ComputedStyleNode]]`, `[[S04::FocusGraphEdge]]`, `[[S04::SemanticLandmarkNode]]`, `[[S04::ViewportConstraint]]`, `[[S04::VerifiableArtifactIR]]`, `[[S04::CounterexampleWitness]]`, `[[S04::ParityWitness]]`, `[[S04::ProofBundle]]`, `[[S04::VerifyProofBundleInput]]`, `[[S04::ProofBundleVerificationResult]]`, `[[S04::VerifyProofBundle]]`
> - From [`S05`](05-neuro-symbolic-decision-autonomy.md) (`OC-CTR-DECIDE-003`): `[[S05::AutonomyPolicyEnvelope]]`, `[[S05::AutonomyStateSnapshot]]`, `[[S05::AutonomyGovernanceDecision]]`, `[[S05::EvaluateAutonomyInput]]`, `[[S05::EvaluateAutonomyPolicy]]`, `[[S05::RecoverAutonomyInput]]`, `[[S05::RecoverAutonomyThrottle]]`
> - From [`S06`](06-dual-surface-compiler.md) (`OC-CTR-SURF-001`, `OC-CTR-SURF-002`, `OC-CTR-SURF-003`): `[[S06::ExperienceComponentNode]]`, `[[S06::HumanAffordanceSpec]]`, `[[S06::ClaimDisclosureNode]]`, `[[S06::HumanExperienceIR]]`, `[[S06::CanonicalAgentEntity]]`, `[[S06::AgentAffordanceContract]]`, `[[S06::AgentClaimBinding]]`, `[[S06::AgentPolicyGuard]]`, `[[S06::AgentSurfaceIR]]`, `[[S06::CrossSurfaceParityProof]]`
> - From [`S08`](08-bounded-institutional-memory.md) (`OC-CTR-MEM-001`, `OC-CTR-MEM-002`): `[[S08::MemoryClass]]`, `[[S08::MemoryEntryStatus]]`, `[[S08::MemoryId]]`, `[[S08::MemoryEnvelopeRef]]`, `[[S08::RetrieveMemoriesRequest]]`, `[[S08::RetrievedMemoryEntry]]`, `[[S08::MemoryRetrievalResult]]`, `[[S08::RetrieveMemories]]`
> - From `S21` (`spec/11-autonomous-agentic-company.md`, `OC-CTR-GOV-001`): `[[S21::AutonomyBudget]]`, `[[S21::ApprovalRequest]]`, `[[S21::PrincipalRole]]`

---

## 1. Human-on-the-Loop Mission Control Architecture (`INV-CTRL-008`)

In `objectcore.ai`, minimal `HUMAN_ROOT` principals do not author raw pages or manually click routine deployments; they govern autonomous engineering, experience, and delivery agents through **cryptographic blast-radius visibility, proof-carrying sign-off dossiers, risk-calibrated autonomy dials, and an atomic circuit breaker**. `S09` (`OC-MISSION-CONTROL`) is a strict Layer-4 application (`L4-company-ring`) importing solely from `L0`–`L3` subsystems (including governance primitives from `S21` `OC-CTR-GOV-001`) with zero sibling `L4` imports (`INV-CTRL-008`).

---

## 2. Transitive `BlastRadiusGraphDiff` Inspector (`OC-CTR-CTRL-001`, `INV-CTRL-001`)

Before any high-impact speculative branch or upgrade reaches quorum sign-off, `ComputeBlastRadiusDiff` computes its complete transitive impact across the [`S02`](02-bitemporal-hypergraph-lattice.md) hypergraph and 4D BRLC lattice:

1. **Structural Diff:** Invoke `[[S02::DiffBranch]](source_branch_id, target_branch_id)` to extract `SemanticDelta` and any `ConflictItem[]`.
2. **Bounded Transitive Closure ($k \le \text{max\_closure\_hops} \le 32$):** Traverse outgoing and incoming `HyperEdge`s from all changed `NodeId`s to collect `affected_node_ids`, `affected_edge_ids`, `transitive_closure_coords`, `affected_surface_routes`, `affected_claim_ids`, and `affected_memory_ids: [[S08::MemoryId]][]`.
3. **Budget & Quorum Computation:** Evaluate `impact_score_bps` and `computed_tier: [[S01::BlastRadiusTier]]` against `[[S21::AutonomyBudget]]`, deriving `required_quorum_m` (`E_CTRL_BLAST_RADIUS_BOUND_EXCEEDED` if closure exceeds budget).
4. **Proof Issuance:** Sign and attach `blast_radius_proof: [[S01::ProofReceipt]]` (`proof_kind = "BLAST_RADIUS_DIGEST"`, `predicate_id = "OC-PROOF-BLAST-RADIUS"`), emitting `OC-EVT-CTRL-BLAST-RADIUS-COMPUTED`.
5. **Dual-Surface Inspection (`InspectDualSurfacePreview`):** Renders side-by-side `[[S06::HumanExperienceIR]]`, `[[S06::AgentSurfaceIR]]`, `[[S06::CrossSurfaceParityProof]]`, and `[[S04::ProofBundle]]` from the exact same branch snapshot so human approvers inspect identical human and agent realities.

---

## 3. Proof-Carrying `ApprovalDossier` & `SignOffFSM` Ceremony (`OC-CTR-CTRL-002`)

### 3.1 `ApprovalDossier` Schema & `expires_at_ns` Alignment (`INV-CTRL-002`, `INV-CTRL-003`)

`ApprovalDossier` (`OC-SCHEMA-CTRL-ApprovalDossier@v1.0`) binds `[[S21::ApprovalRequest]]`, `[[S21::PrincipalRole]]`, `BlastRadiusGraphDiff`, `[[S04::ProofBundle]]`, `S03::InstanceId` (`OC-FSM-SIGNOFF`), `ceremony_kind`, `required_quorum_m`, `collected_signer_ids`, `issued_at_ns: int64`, and **`expires_at_ns: int64`** (`required: true`, `expires_at_ns = issued_at_ns + ttl_ns`).

Defining `expires_at_ns: int64` directly satisfies [`S03`](03-executable-state-machines.md) `SignOffFSM` transitions `SO-T03`, `SO-T10`, and `SO-T11` (`dossier.expires_at_ns <= eval_time_ns`), guaranteeing stale approval queues cannot deadlock.

- **Dossier Validation Fail-Closed & `SO-T02` Semantics:** Structurally invalid requests (e.g., `expires_at_ns <= issued_at_ns`, malformed inputs prior to `OC-FSM-SIGNOFF` initialization) fail closed immediately with `E_CTRL_DOSSIER_INVALID`. Whenever an `OC-FSM-SIGNOFF` instance was already initialized (`[[S03::InstantiateMachine]]`), dossier verification failure deterministically persists the `SO-T02` (`DOSSIER_INVALID` -> `Rejected`) transition receipt (`COUNTEREXAMPLE_WITNESS:OC-PROOF-DOSSIER-ERROR`) before returning `E_CTRL_DOSSIER_INVALID`. On valid assembly (`SO-T01`), `S09` emits `OC-EVT-CTRL-DOSSIER-ASSEMBLED`.
- **Live Dossier Inspection (`GetDossierStatus`):** Callers holding `OC-CAP-CTRL-INSPECT` invoke `GetDossierStatus(GetDossierStatusRequest) -> DossierStatusView` to retrieve an `ApprovalDossier`, its live `[[S03::FSMInstanceState]]`, and its `[[S03::VerifyTransitionChain]]` verification flag (`E_CTRL_DOSSIER_INVALID` if missing or chain verification fails).

### 3.2 Exact `SignOffFSM` State-Machine Orchestration (`SO-T01`–`SO-T14`)

| `S09` Operation | `SignOffFSM` Transitions | Required `ProofKind` / `OC-PROOF-*` Gate | Outcome |
|---|---|---|---|
| `AssembleApprovalDossier` | `SO-T01` (`DOSSIER_READY`) / `SO-T02` (`DOSSIER_INVALID`) | `BLAST_RADIUS_DIGEST:OC-PROOF-BLAST-RADIUS`, `STRUCTURAL_SCHEMA:OC-PROOF-PROOF-BUNDLE` (or `COUNTEREXAMPLE_WITNESS:OC-PROOF-DOSSIER-ERROR`) | Enters `UnderHumanReview` (or persists `SO-T02` `Rejected` and fails closed with `E_CTRL_DOSSIER_INVALID`) |
| `SubmitQuorumDecision` (`APPROVE`) | `SO-T04`..`SO-T07` (`CAST_APPROVAL`) | `SIGNOFF_ATTESTATION:OC-PROOF-HUMAN-APPROVAL` | Increments `collected_signers`; reaches `Approved` when `QUORUM_COUNT >= required_quorum_m` (`OC-EVT-CTRL-QUORUM-DECISION`) |
| `SubmitQuorumDecision` (`REJECT`) | `SO-T08`..`SO-T09` (`CAST_REJECTION`) | `SIGNOFF_ATTESTATION:OC-PROOF-HUMAN-REJECTION` | Immediate terminal `Rejected` veto (`OC-EVT-CTRL-QUORUM-DECISION`) |
| `SweepExpiredDossiers` | `SO-T03`, `SO-T10`, `SO-T11` (`TTL_EXPIRED`) | `dossier.expires_at_ns <= eval_time_ns` | Transitions expired dossiers to `Expired` (`OC-EVT-CTRL-DOSSIER-EXPIRED`) |
| `TripGlobalCircuitBreaker` | `SO-T12`, `SO-T13`, `SO-T14` (`CIRCUIT_BREAK`) | `CIRCUIT_BREAKER:OC-PROOF-CIRCUIT-BREAKER` | Immediate terminal `CircuitBroken` freeze (`OC-EVT-CTRL-CIRCUIT-TRIPPED`) |

### 3.3 Separation of Duties & Atomic Merge (`INV-CTRL-007`)

`SubmitQuorumDecision` enforces:
1. `signer_principal.principal_class == "HUMAN_ROOT"` and `[[S01::VerifySignature]](signer_signature, signer_principal)` verifies (`E_CTRL_QUORUM_REQUIRED`).
2. `signer_principal.id != approval_request.proposer_principal_id` and `signer_role` authorized for `ceremony_kind` (`E_CTRL_INELIGIBLE_ROLE`).
3. `signer_principal.id ∉ collected_signer_ids` (`E_CTRL_DUPLICATE_SIGNER`).
4. `eval_time_ns < dossier.expires_at_ns` (`E_CTRL_DOSSIER_EXPIRED`).
5. When `SignOffFSM` transitions to `Approved` (`SO-T05` or `SO-T07`), `S09` invokes `[[S02::ResolveAndMerge]]` atomically (`E_CTRL_MERGE_BLOCKED` on unresolved conflicts).

---

## 4. `AutonomyDialPolicy` & `GlobalCircuitBreaker` (`OC-CTR-CTRL-003`)

### 4.1 Asymmetric Autonomy Dial (`INV-CTRL-004`)

`CalibrateAutonomyDial` bridges human governance (`AutonomyDialPolicy` + `[[S21::AutonomyBudget]]`) to [`S05`](05-neuro-symbolic-decision-autonomy.md) `EvaluateAutonomyPolicy` and emits `OC-EVT-CTRL-AUTONOMY-CALIBRATED`:
- **Fast-Path Downgrades:** Lowering `target_autonomy_tier` (e.g., `A3 -> A1`) executes immediately with single-principal authority.
- **Quorum-Gated Elevations:** Raising `target_autonomy_tier` above `ceiling_tier` or into `A4` requires a verified `M-of-N` `HUMAN_ROOT` `QuorumAttestation` (`ceremony_kind = "AUTONOMY_CEILING_ELEVATION"`, `E_CTRL_AUTONOMY_CEILING_EXCEEDED`).

### 4.2 `GlobalCircuitBreaker` Freeze & Human-Only Reset (`INV-CTRL-005`, `INV-CTRL-006`)

1. **`TripGlobalCircuitBreaker`:** Atomically transitions `GlobalCircuitBreaker.state = "TRIPPED_FROZEN"`, clamps `S05` autonomy across `lattice_scope` to `A0`, fires `CIRCUIT_BREAK` (`SO-T12`–`T14`) / `SUSPEND` (`PB-T12`–`T13`) / `QUARANTINE` (`LC-T10`) via `[[S03::RequestTransition]]` carrying `CIRCUIT_BREAKER:OC-PROOF-CIRCUIT-BREAKER`, and emits `OC-EVT-CTRL-CIRCUIT-TRIPPED`.
2. **`ResetGlobalCircuitBreaker`:** Unconditionally rejects `AUTONOMOUS_AGENT` callers (`E_CTRL_AGENT_RESET_FORBIDDEN`). Requires BOTH a verified `M-of-N` `HUMAN_ROOT` `QuorumAttestation` (`ceremony_kind = "EMERGENCY_CIRCUIT_BREAK_RESET"`) AND healthy `[[S05::RecoverAutonomyThrottle]]` replay calibration before restoring `ARMED_NOMINAL` and emitting `OC-EVT-CTRL-CIRCUIT-RESET`.

---

## 5. Capabilities, Error Codes & Named Invariants (`S09`)

### 5.1 Capability Vocabulary (`OC-CAP-CTRL-*`)
`OC-CAP-CTRL-INSPECT`, `OC-CAP-CTRL-DOSSIER-CREATE`, `OC-CAP-CTRL-QUORUM-SIGN`, `OC-CAP-CTRL-SYSTEM-SWEEP`, `OC-CAP-CTRL-AUTONOMY-CALIBRATE`, `OC-CAP-CTRL-CIRCUIT-TRIP`, `OC-CAP-CTRL-CIRCUIT-RESET`.

### 5.2 Normative Error Codes (`E_CTRL_*`)
`E_CTRL_UNAUTHORIZED_CAPABILITY`, `E_CTRL_BLAST_RADIUS_BOUND_EXCEEDED`, `E_CTRL_DOSSIER_EXPIRED`, `E_CTRL_DOSSIER_INVALID`, `E_CTRL_QUORUM_REQUIRED`, `E_CTRL_DUPLICATE_SIGNER`, `E_CTRL_INELIGIBLE_ROLE`, `E_CTRL_AUTONOMY_CEILING_EXCEEDED`, `E_CTRL_CIRCUIT_ALREADY_TRIPPED`, `E_CTRL_AGENT_RESET_FORBIDDEN`, `E_CTRL_MERGE_BLOCKED`.

### 5.3 Named Invariants (`INV-CTRL-001`–`INV-CTRL-008`)
- **`INV-CTRL-001` (Transitive Blast-Radius Closure):** `BlastRadiusGraphDiff` captures transitive nodes, edges, BRLC coordinates, surfaces, claims, and `S08` memories within bounded hop limits.
- **`INV-CTRL-002` (Proof-Carrying Sign-Off Dossiers):** Every `ApprovalDossier` verifies `BlastRadiusGraphDiff` and `S04::ProofBundle` before entering `UnderHumanReview`.
- **`INV-CTRL-003` (`expires_at_ns` FSM TTL Alignment):** `ApprovalDossier.expires_at_ns: int64` enforces bounded-time `SignOffFSM` expiry (`SO-T03`, `SO-T10`, `SO-T11`).
- **`INV-CTRL-004` (Asymmetric Autonomy Calibration):** Autonomy downgrades are fast-path; ceiling elevations require `M-of-N` `HUMAN_ROOT` quorum (`AXIOM-TCB-04`).
- **`INV-CTRL-005` (Atomic Circuit-Breaker Freeze):** Tripping `GlobalCircuitBreaker` clamps autonomy to `A0` and propagates `CIRCUIT_BREAKER` across `S03` statecharts.
- **`INV-CTRL-006` (Human-Root-Only Circuit Reset):** `AUTONOMOUS_AGENT` principals are unconditionally forbidden from resetting `GlobalCircuitBreaker`.
- **`INV-CTRL-007` (Role Eligibility & Separation of Duties):** Approvers must hold `HUMAN_ROOT` + eligible `PrincipalRole`, be distinct from proposer, and never double-vote.
- **`INV-CTRL-008` (Zero L4 Sibling Coupling):** `S09` imports strictly from `L0`–`L3` (`S01`–`S06`, `S08`, `S21`) with zero sibling `L4` dependencies.

### 5.4 Emitted Events (`OC-EVT-CTRL-*`)

| Event ID | Contract | Event Name | Payload Type | Emission Guarantee | Trigger |
|---|---|---|---|---|---|
| `OC-EVT-CTRL-BLAST-RADIUS-COMPUTED` | `OC-CTR-CTRL-001` | `BlastRadiusDiffComputed` | `BlastRadiusGraphDiff` | `best-effort-telemetry` | `ComputeBlastRadiusDiff` computes a transitive `BlastRadiusGraphDiff` |
| `OC-EVT-CTRL-DOSSIER-ASSEMBLED` | `OC-CTR-CTRL-002` | `ApprovalDossierAssembled` | `ApprovalDossier` | `exactly-once-ledger` | `AssembleApprovalDossier` verifies proofs and advances `SO-T01` to `UnderHumanReview` |
| `OC-EVT-CTRL-QUORUM-DECISION` | `OC-CTR-CTRL-002` | `QuorumDecisionRecorded` | `QuorumDecisionOutcome` | `exactly-once-ledger` | `SubmitQuorumDecision` records a `HUMAN_ROOT` approval or rejection vote |
| `OC-EVT-CTRL-DOSSIER-EXPIRED` | `OC-CTR-CTRL-002` | `ApprovalDossierExpired` | `DossierExpirySweepResult` | `exactly-once-ledger` | `SweepExpiredDossiers` expires stale dossiers past `expires_at_ns` (`SO-T03`/`T10`/`T11`) |
| `OC-EVT-CTRL-AUTONOMY-CALIBRATED` | `OC-CTR-CTRL-003` | `AutonomyDialCalibrated` | `AutonomyDialPolicy` | `exactly-once-ledger` | `CalibrateAutonomyDial` updates `A0`–`A4` autonomy bounds in `S05` |
| `OC-EVT-CTRL-CIRCUIT-TRIPPED` | `OC-CTR-CTRL-003` | `GlobalCircuitBreakerTripped` | `GlobalCircuitBreaker` | `exactly-once-ledger` | `TripGlobalCircuitBreaker` freezes autonomy to `A0` and trips `S03` statecharts |
| `OC-EVT-CTRL-CIRCUIT-RESET` | `OC-CTR-CTRL-003` | `GlobalCircuitBreakerReset` | `GlobalCircuitBreaker` | `exactly-once-ledger` | `ResetGlobalCircuitBreaker` restores `ARMED_NOMINAL` under `M-of-N` `HUMAN_ROOT` quorum |
