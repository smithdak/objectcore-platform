# Spec 03 — Executable State Machines & Proof-Carrying Guards (`S03`: `OC-FSM-ENGINE`)

> **Status:** Normative Specification (`M1`)  
> **Subsystem:** [`S03`](../registry/subsystems/S03-executable-state-machines.json) (`OC-FSM-ENGINE`, Layer `L1`, `dependencies: ["S01", "S02"]`)  
> **Contracts:** [`C03`](../registry/contracts/C03-fsm-contracts.json) (`OC-CTR-FSM-001`, `OC-CTR-FSM-002`)  
> **Owned Packages:** `packages/@objectcore/fsm-engine`  
> **Imported Symbols:**
> - From [`S01`](01-tcb-kernel-and-trust-model.md) (`OC-CTR-TCB-001`, `OC-CTR-TCB-002`): `[[S01::PrincipalId]]`, `[[S01::CapabilityToken]]`, `[[S01::ContentDigest]]`, `[[S01::ProofReceipt]]`, `[[S01::ProofKind]]`, `[[S01::RevocationFrontier]]`, `[[S01::LatticeScopeDescriptor]]`, `[[S01::ResourceScopeDescriptor]]`, `[[S01::VerifySignature]]`, `[[S01::VerifyCapability]]`, `[[S01::ComputeCanonicalDigest]]`, `[[S01::VerifyProofReceipt]]`, `[[S01::QuorumAttestation]]`, `[[S01::VerifyQuorumAttestation]]`
> - From [`S02`](02-bitemporal-hypergraph-lattice.md) (`OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`): `[[S02::TxCommitHash]]`, `[[S02::HyperNode]]`, `[[S02::HyperEdge]]`, `[[S02::ValidWindow]]`, `[[S02::CanonicalMap]]`, `[[S02::AppendAssertion]]`, `[[S02::QueryAt]]`, `[[S02::LatticeCoord]]`

---

## 1. Hierarchical & Orthogonal Statechart Formalism (`StatechartSpec`)

Every state machine in `objectcore.ai` is defined by a deterministic hierarchical/orthogonal statechart tuple:
$$\mathcal{M} = (S, \Sigma, \delta, s_0, F, \text{hierarchy}, \text{orthogonal\_regions}, G, \text{actions}, \text{history})$$
1. **$S$ (`StateDef[]`):** Finite non-empty state nodes typed by `StateKind ∈ {"ATOMIC", "COMPOSITE", "ORTHOGONAL", "TERMINAL", "SAFE_REST", "HISTORY_SHALLOW", "HISTORY_DEEP"}`.
2. **$\text{hierarchy}: S \to S \cup \{\bot\}$:** Rooted tree (`parent_id`). Each `COMPOSITE` state declares `initial_child_id ∈ children(s)`.
3. **$\text{orthogonal\_regions}$:** Partitions each `ORTHOGONAL` state into $k \ge 2$ disjoint concurrent regions $R_1, \dots, R_k$; entering an `ORTHOGONAL` state simultaneously activates `initial_child` in every region.
4. **Configuration Validity:** A configuration $C \subseteq S$ is valid iff root $\in C$, every active `COMPOSITE` has 1 active child, every active `ORTHOGONAL` activates all regions $R_i$ (each with 1 active child), and no inactive parent's child is in $C$.
5. **$\Sigma$ (`FSMEventSpec[]`):** Finite typed event alphabet `{ event_type, payload_schema_id, is_internal }`.
6. **$G$ (`ProofCarryingGuard[]`):** Finite map of cryptographically verified transition guards.
7. **$\delta$ (`TransitionDef[]`):** Prioritized transitions (`EXTERNAL | INTERNAL | LOCAL`) with deterministic `exit_actions`, `transition_actions`, `entry_actions`, and optional `max_retry_bound`.
8. **$s_0 \in S$:** Unique initial state expanding to initial configuration $C_0$.
9. **$F = F_{\text{terminal}} \cup F_{\text{safe\_rest}}$:** Absorbing `TERMINAL` states and stable quiescent `SAFE_REST` states reachable from every non-terminal configuration.
10. **Run-to-Completion (RTC) Semantics:** Events process atomically. Concurrent enabled transitions across orthogonal regions execute simultaneously iff their `exit_set`s are disjoint (`INV-FSM-005`), ordered canonically by `(region_index ASC, priority DESC, transition_id ASC)` with internal completion micro-steps bounded by `max_rtc_microsteps` (default `16`).

---

## 2. Three Canonical Core State Machines

Every `ProofCarryingGuard` binds directly to `[[S01::ProofKind]]` values and canonical `OC-PROOF-*` predicate IDs registered in [`S01`](01-tcb-kernel-and-trust-model.md) §6.1, plus `OC-CAP-FSM-*` capabilities.

### 2.1 `LifecycleFSM` (`machine_id: "OC-FSM-LIFECYCLE"`)

Governs the integrity lifecycle of hypergraph entities, experience fragments, claims, and policy bundles:
- **States:** `Draft` (`ATOMIC`, $s_0$), `Validating` (`ATOMIC`), `Proven` (`ATOMIC`), `Active` (`ORTHOGONAL`: `R1_Serving = {Active.ServingReady (init), Active.ServingDegraded}`, `R2_Watchdog = {Active.TelemetryNominal (init), Active.DriftAlert}`), `Deprecated` (`SAFE_REST`), `Quarantined` (`SAFE_REST`), `Archived` (`TERMINAL`).

| ID | From | Event | Guard (`OC-CAP-*`, `ProofKind` / `OC-PROOF-*`, `min_quorum`) | Prio | To | Notes |
|---|---|---|---|---|---|---|
| `LC-T01` | `Draft` | `SUBMIT_FOR_VALIDATION` | `OC-CAP-FSM-LIFECYCLE-SUBMIT`, `proofs: []` | 10 | `Validating` | Lock draft snapshot |
| `LC-T02` | `Validating` | `VALIDATION_PASSED` | `OC-CAP-FSM-LIFECYCLE-PROVE`, `proofs: [STRUCTURAL_SCHEMA:OC-PROOF-STRUCTURAL-SCHEMA, (DESIGN_A11Y:OC-PROOF-DESIGN-A11Y \| CLAIM_EVIDENCE:OC-PROOF-CLAIM-CLOSURE)]` | 10 | `Proven` | `S01`-verified receipts |
| `LC-T03` | `Validating` | `VALIDATION_FAILED` | `OC-CAP-FSM-LIFECYCLE-VALIDATE`, `proofs: [COUNTEREXAMPLE_WITNESS:OC-PROOF-COUNTEREXAMPLE]` | 10 | `Draft` | Attaches counterexample to `S02` |
| `LC-T04` | `Proven` | `ACTIVATE` | `OC-CAP-FSM-LIFECYCLE-ACTIVATE`, `proofs: [(SIGNOFF_ATTESTATION:OC-PROOF-SIGNOFF-APPROVED \| AUTONOMY_POLICY:OC-PROOF-AUTONOMY-POLICY)]` | 10 | `Active` | Enters orthogonal `ServingReady \|\| TelemetryNominal` |
| `LC-T05` | `Proven` | `PROOF_EXPIRED` | `OC-CAP-FSM-SYSTEM-TIMER`, `predicate: (proof.valid_until_tx <= eval_tx) \|\| (proof.valid_until_utc_ms * 1000000 <= eval_time_ns)` | 20 | `Draft` | Automatic proof expiry invalidation |
| `LC-T05a` | `Active.ServingReady` | `PROOF_EXPIRED` | `OC-CAP-FSM-SYSTEM-TIMER`, `predicate: (proof.valid_until_tx <= eval_tx) \|\| (proof.valid_until_utc_ms * 1000000 <= eval_time_ns)` | 20 | `Draft` | Automatic proof expiry invalidation from active serving; exits both orthogonal regions cleanly |
| `LC-T05b` | `Active.ServingDegraded` | `PROOF_EXPIRED` | `OC-CAP-FSM-SYSTEM-TIMER`, `predicate: (proof.valid_until_tx <= eval_tx) \|\| (proof.valid_until_utc_ms * 1000000 <= eval_time_ns)` | 20 | `Draft` | Automatic proof expiry invalidation from degraded active serving; exits both orthogonal regions cleanly |
| `LC-T06` | `Active.TelemetryNominal` | `DRIFT_DETECTED` | `OC-CAP-FSM-WATCHDOG-SIGNAL`, `proofs: [AUTONOMY_POLICY:OC-PROOF-CALIBRATION-DRIFT]` | 10 | `Active.DriftAlert` | Orthogonal sub-transition |
| `LC-T07` | `Active.ServingReady` | `SLIGHT_DEGRADATION` | `OC-CAP-FSM-WATCHDOG-SIGNAL`, `proofs: []` | 10 | `Active.ServingDegraded` | Orthogonal sub-transition |
| `LC-T08` | `Active.DriftAlert` | `DRIFT_CLEARED` | `OC-CAP-FSM-WATCHDOG-SIGNAL`, `proofs: [AUTONOMY_POLICY:OC-PROOF-CALIBRATION-RECOVERY]` | 10 | `Active.TelemetryNominal` | Watchdog recovery |
| `LC-T09` | `Active` | `DEPRECATE` | `OC-CAP-FSM-LIFECYCLE-DEPRECATE`, `proofs: []` | 10 | `Deprecated` | Exits both regions cleanly |
| `LC-T10` | `Active` | `QUARANTINE` | `OC-CAP-FSM-LIFECYCLE-QUARANTINE`, `proofs: [(TCB_FORMAL_SPEC:OC-PROOF-INVARIANT-VIOLATION \| CIRCUIT_BREAKER:OC-PROOF-CIRCUIT-BREAKER)]` | 100 | `Quarantined` | Immediate isolation |
| `LC-T11` | `Proven` | `QUARANTINE` | `OC-CAP-FSM-LIFECYCLE-QUARANTINE`, `proofs: [TCB_FORMAL_SPEC:OC-PROOF-INVARIANT-VIOLATION]` | 100 | `Quarantined` | Failure isolation from `Proven` |
| `LC-T12` | `Deprecated` | `ARCHIVE` | `OC-CAP-FSM-LIFECYCLE-ARCHIVE`, `proofs: [MIGRATION_CODEC:OC-PROOF-RETENTION-POLICY]` | 10 | `Archived` | Terminal tombstone |
| `LC-T13` | `Quarantined` | `REMEDIATE_TO_DRAFT` | `OC-CAP-FSM-LIFECYCLE-REMEDIATE`, `min_quorum: 1`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-REMEDIATION]` | 10 | `Draft` | Human-attested recovery |
| `LC-T14` | `Quarantined` | `FORCE_ARCHIVE` | `OC-CAP-FSM-LIFECYCLE-ARCHIVE`, `min_quorum: 1`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-QUORUM-ATTESTATION]` | 10 | `Archived` | Terminal path from quarantine |
| `LC-T15` | `Draft` | `ABANDON_TO_ARCHIVE` | `OC-CAP-FSM-LIFECYCLE-ARCHIVE`, `proofs: []` | 5 | `Archived` | Deadlock-free exit from `Draft` |

### 2.2 `PublishingFSM` (`machine_id: "OC-FSM-PUBLISHING"`)

Governs edge shadow staging, proof verification, canary rollout, and `<1s` atomic pointer rollback:
- **States:** `Unpublished` (`SAFE_REST`, $s_0$), `StagingShadow` (`ATOMIC`), `ProofVerifying` (`ATOMIC`), `CanaryRollout` (`ORTHOGONAL`: `R1_Traffic = {Cohort5Pct (init), Cohort25Pct, Cohort50Pct}`, `R2_EdgeHealth = {ProbesHealthy (init), ProbesDegraded}`), `PublishedLive` (`SAFE_REST`), `RolledBack` (`SAFE_REST`), `Suspended` (`SAFE_REST`).

| ID | From | Event | Guard (`OC-CAP-*`, `ProofKind` / `OC-PROOF-*`, `min_quorum`) | Prio | To | Notes |
|---|---|---|---|---|---|---|
| `PB-T01` | `Unpublished` | `STAGE_SHADOW` | `OC-CAP-FSM-PUBLISH-STAGE`, `proofs: [FSM_STATIC:OC-PROOF-LIFECYCLE-PROVEN]` | 10 | `StagingShadow` | Requires target `LifecycleFSM` `Proven\|Active` |
| `PB-T02` | `StagingShadow` | `RUN_EDGE_PROOFS` | `OC-CAP-FSM-PUBLISH-VERIFY`, `proofs: [PARITY_CERT:OC-PROOF-SURFACE-PARITY]` | 10 | `ProofVerifying` | Dual-surface parity gate |
| `PB-T03` | `StagingShadow` | `ABORT_STAGE` | `OC-CAP-FSM-PUBLISH-STAGE`, `proofs: []` | 10 | `Unpublished` | Clean abort |
| `PB-T04` | `ProofVerifying` | `EDGE_PROOFS_VERIFIED` | `OC-CAP-FSM-PUBLISH-CANARY`, `proofs: [EDGE_RENDER:OC-PROOF-EDGE-RENDER, DESIGN_A11Y:OC-PROOF-DESIGN-A11Y, CLAIM_EVIDENCE:OC-PROOF-CLAIM-CLOSURE]` | 10 | `CanaryRollout` | Enters `Cohort5Pct \|\| ProbesHealthy` |
| `PB-T05` | `ProofVerifying` | `EDGE_PROOFS_FAILED` | `OC-CAP-FSM-PUBLISH-VERIFY`, `proofs: [COUNTEREXAMPLE_WITNESS:OC-PROOF-EDGE-COUNTEREXAMPLE]` | 10 | `StagingShadow` | Edge counterexample return |
| `PB-T06` | `CanaryRollout.Cohort5Pct` | `STEP_CANARY_25` | `OC-CAP-FSM-PUBLISH-CANARY`, `IN_STATE(CanaryRollout.ProbesHealthy)`, `proofs: [CANARY_TELEMETRY:OC-PROOF-CANARY-TELEMETRY]` | 10 | `CanaryRollout.Cohort25Pct` | Blocked if `ProbesDegraded` |
| `PB-T07` | `CanaryRollout.Cohort25Pct` | `STEP_CANARY_50` | `OC-CAP-FSM-PUBLISH-CANARY`, `IN_STATE(CanaryRollout.ProbesHealthy)`, `proofs: [CANARY_TELEMETRY:OC-PROOF-CANARY-TELEMETRY]` | 10 | `CanaryRollout.Cohort50Pct` | Same health gate |
| `PB-T08` | `CanaryRollout.ProbesHealthy` | `CANARY_PROBE_DEGRADED` | `OC-CAP-FSM-PUBLISH-WATCHDOG`, `proofs: [EDGE_RENDER:OC-PROOF-EDGE-ANOMALY]` | 50 | `CanaryRollout.ProbesDegraded` | Blocks canary step-up |
| `PB-T09` | `CanaryRollout` | `PROMOTE_LIVE` | `OC-CAP-FSM-PUBLISH-PROMOTE`, `IN_STATE(CanaryRollout.Cohort50Pct) && IN_STATE(CanaryRollout.ProbesHealthy)`, `proofs: [CANARY_TELEMETRY:OC-PROOF-CANARY-TELEMETRY, (SIGNOFF_ATTESTATION:OC-PROOF-SIGNOFF-APPROVED \| AUTONOMY_POLICY:OC-PROOF-AUTONOMY-POLICY)]` | 10 | `PublishedLive` | Full production traffic |
| `PB-T10` | `CanaryRollout` | `ROLLBACK` | `OC-CAP-FSM-PUBLISH-ROLLBACK`, `proofs: [ROLLBACK_TRIGGER:OC-PROOF-ROLLBACK-TRIGGER]` | 100 | `RolledBack` | `<1s` atomic pointer revert |
| `PB-T11` | `PublishedLive` | `ROLLBACK` | `OC-CAP-FSM-PUBLISH-ROLLBACK`, `proofs: [ROLLBACK_TRIGGER:OC-PROOF-ROLLBACK-TRIGGER]` | 100 | `RolledBack` | Atomic pointer revert |
| `PB-T12` | `PublishedLive` | `SUSPEND` | `OC-CAP-FSM-PUBLISH-SUSPEND`, `proofs: [CIRCUIT_BREAKER:OC-PROOF-CIRCUIT-BREAKER]` | 100 | `Suspended` | Emergency suspension |
| `PB-T13` | `CanaryRollout` | `SUSPEND` | `OC-CAP-FSM-PUBLISH-SUSPEND`, `proofs: [CIRCUIT_BREAKER:OC-PROOF-CIRCUIT-BREAKER]` | 100 | `Suspended` | Emergency canary freeze |
| `PB-T14` | `PublishedLive` | `UNPUBLISH` | `OC-CAP-FSM-PUBLISH-UNPUBLISH`, `proofs: []` | 10 | `Unpublished` | Graceful unpublish |
| `PB-T15` | `RolledBack` | `RESTAGE` | `OC-CAP-FSM-PUBLISH-STAGE`, `proofs: []` | 10 | `StagingShadow` | Recovery re-stage |
| `PB-T16` | `RolledBack` | `RESET_UNPUBLISHED` | `OC-CAP-FSM-PUBLISH-STAGE`, `proofs: []` | 10 | `Unpublished` | Clean reset |
| `PB-T17` | `Suspended` | `REVERT_TO_ROLLBACK` | `OC-CAP-FSM-PUBLISH-ROLLBACK`, `min_quorum: 1`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-QUORUM-ATTESTATION]` | 10 | `RolledBack` | Quorum-gated revert |
| `PB-T18` | `Suspended` | `RESUME_TO_STAGE` | `OC-CAP-FSM-PUBLISH-STAGE`, `min_quorum: 1`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-QUORUM-ATTESTATION]` | 10 | `StagingShadow` | Quorum-gated resume |

### 2.3 `SignOffFSM` (`machine_id: "OC-FSM-SIGNOFF"`)

Governs proof-carrying human principal approvals, `M-of-N` quorum accumulation, TTL expiration, and emergency circuit-breaking (when `required_m == 1`, `SO-T05` transitions directly to `Approved`; `QuorumPartial` is exercised for all multi-signer quorums `required_m >= 2`):
- **States:** `PendingDossier` (`ATOMIC`, $s_0$), `UnderHumanReview` (`ATOMIC`), `QuorumPartial` (`ATOMIC`), `Approved` (`TERMINAL`), `Rejected` (`TERMINAL`), `Expired` (`TERMINAL`), `CircuitBroken` (`TERMINAL`).

| ID | From | Event | Guard (`OC-CAP-*`, `ProofKind` / `OC-PROOF-*`, `min_quorum`) | Prio | To | Notes |
|---|---|---|---|---|---|---|
| `SO-T01` | `PendingDossier` | `DOSSIER_READY` | `OC-CAP-FSM-SIGNOFF-SUBMIT`, `proofs: [BLAST_RADIUS_DIGEST:OC-PROOF-BLAST-RADIUS, STRUCTURAL_SCHEMA:OC-PROOF-PROOF-BUNDLE]` | 10 | `UnderHumanReview` | Enters human review |
| `SO-T02` | `PendingDossier` | `DOSSIER_INVALID` | `OC-CAP-FSM-SIGNOFF-REJECT`, `proofs: [COUNTEREXAMPLE_WITNESS:OC-PROOF-DOSSIER-ERROR]` | 10 | `Rejected` | Rejects malformed dossier |
| `SO-T03` | `PendingDossier` | `TTL_EXPIRED` | `OC-CAP-FSM-SYSTEM-TIMER`, `predicate: dossier.expires_at_ns <= eval_time_ns` | 20 | `Expired` | Prevents stale queue deadlock |
| `SO-T04` | `UnderHumanReview` | `CAST_APPROVAL` | `OC-CAP-FSM-SIGNOFF-ATTEST`, `valid_distinct_approvals + 1 < required_m`, `min_quorum: 1`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-HUMAN-APPROVAL]` | 10 | `QuorumPartial` | `required_m >= 2` |
| `SO-T05` | `UnderHumanReview` | `CAST_APPROVAL` | `OC-CAP-FSM-SIGNOFF-ATTEST`, `QUORUM_COUNT(valid_distinct_approvals + 1) >= required_m`, `min_quorum: 1`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-HUMAN-APPROVAL]` | 20 | `Approved` | Single-signer `required_m == 1` |
| `SO-T06` | `QuorumPartial` | `CAST_APPROVAL` | `OC-CAP-FSM-SIGNOFF-ATTEST`, `signer_not_yet_recorded && valid_distinct_approvals + 1 < required_m`, `min_quorum: 1`, `max_retry_bound: 64`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-HUMAN-APPROVAL]` | 10 | `QuorumPartial` | Static `max_retry_bound: 64` (`MAX_QUORUM_SIGNERS`); runtime guard enforces `< required_m` (`INV-FSM-004`) |
| `SO-T07` | `QuorumPartial` | `CAST_APPROVAL` | `OC-CAP-FSM-SIGNOFF-ATTEST`, `signer_not_yet_recorded && QUORUM_COUNT(valid_distinct_approvals + 1) >= required_m`, `min_quorum: 1`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-HUMAN-APPROVAL]` | 20 | `Approved` | Completes `M-of-N` quorum |
| `SO-T08` | `UnderHumanReview` | `CAST_REJECTION` | `OC-CAP-FSM-SIGNOFF-REJECT`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-HUMAN-REJECTION]` | 30 | `Rejected` | Explicit human veto |
| `SO-T09` | `QuorumPartial` | `CAST_REJECTION` | `OC-CAP-FSM-SIGNOFF-REJECT`, `proofs: [SIGNOFF_ATTESTATION:OC-PROOF-HUMAN-REJECTION]` | 30 | `Rejected` | Veto overrides partial quorum |
| `SO-T10` | `UnderHumanReview` | `TTL_EXPIRED` | `OC-CAP-FSM-SYSTEM-TIMER`, `dossier.expires_at_ns <= eval_time_ns` | 50 | `Expired` | Expiry path |
| `SO-T11` | `QuorumPartial` | `TTL_EXPIRED` | `OC-CAP-FSM-SYSTEM-TIMER`, `dossier.expires_at_ns <= eval_time_ns` | 50 | `Expired` | Expiry path |
| `SO-T12` | `PendingDossier` | `CIRCUIT_BREAK` | `OC-CAP-FSM-SIGNOFF-CIRCUIT-BREAK`, `proofs: [CIRCUIT_BREAKER:OC-PROOF-CIRCUIT-BREAKER]` | 100 | `CircuitBroken` | Emergency freeze |
| `SO-T13` | `UnderHumanReview` | `CIRCUIT_BREAK` | `OC-CAP-FSM-SIGNOFF-CIRCUIT-BREAK`, `proofs: [CIRCUIT_BREAKER:OC-PROOF-CIRCUIT-BREAKER]` | 100 | `CircuitBroken` | Emergency freeze |
| `SO-T14` | `QuorumPartial` | `CIRCUIT_BREAK` | `OC-CAP-FSM-SIGNOFF-CIRCUIT-BREAK`, `proofs: [CIRCUIT_BREAKER:OC-PROOF-CIRCUIT-BREAKER]` | 100 | `CircuitBroken` | Emergency freeze |

---

## 3. Static Reachability, Deadlock & Livelock Verification (`OC-CTR-FSM-001`)

Executed synchronously inside `RegisterStateMachine` and `VerifyStatechartModel`:
1. **Well-Formedness (`INV-FSM-001`):** `hierarchy` is a single-root acyclic tree; every `COMPOSITE` has a valid `initial_child_id`; every `ORTHOGONAL` has $\ge 2$ disjoint regions; all `from_state`, `to_state`, and `guard_id` resolve (`E_FSM_INVALID_SPEC_STRUCTURE`).
2. **Configuration Graph Expansion:** BFS from $C_0 = \text{ExpandEntry}(s_0)$ bounded by `max_states_checked` (default `65_536`, `E_FSM_MODEL_STATE_EXPLOSION`).
3. **Reachability (`INV-FSM-002`):** Assert $S \setminus \bigcup_{C \in \mathcal{C}_{\text{reach}}} C = \emptyset$ (`E_FSM_UNREACHABLE_STATE`).
4. **Deadlock-Freedom (`INV-FSM-003`):** Reverse-BFS from rest configurations $\mathcal{C}_{\text{rest}}$ (all leaves in $F_{\text{terminal}} \cup F_{\text{safe\_rest}}$) must reach 100% of $\mathcal{C}_{\text{reach}}$, and every non-rest configuration must have out-degree $\ge 1$ (`E_FSM_DEADLOCK_DETECTED`).
5. **Tarjan-SCC Livelock-Freedom (`INV-FSM-004`):** Construct the zero-external-progress subgraph $\mathcal{G}_{\text{auto}}$ (`is_internal == true` or self-loops). Run Tarjan's SCC algorithm: any cycle must either carry a static `max_retry_bound` / strictly monotonic ranking variant (such as `SO-T06` with static `max_retry_bound: 64` matching `MAX_QUORUM_SIGNERS`) or represent an explicit `is_internal == false` external transition with an exiting edge (`E_FSM_LIVELOCK_DETECTED`).
6. **Determinism & Orthogonal Conflict-Freedom (`INV-FSM-005`):** Within any single region, conflicting enabled transitions must have distinct priorities (`E_FSM_NONDETERMINISTIC_TRANSITION`); across orthogonal regions, concurrent enabled transitions must have disjoint `exit_set`s (`E_FSM_ORTHOGONAL_CONFLICT`).
7. **Certified Persistence:** Compute `spec_digest` via `[[S01::ComputeCanonicalDigest]]` and persist `StatechartSpec` + `VerifiedSpecReceipt` in [`S02`](02-bitemporal-hypergraph-lattice.md).

---

## 4. `ProofCarryingGuard` & Pure Custom Guard Registry (`OC-CTR-FSM-002`)

### 4.1 Zero-Cycle TCB-Delegated Verification (`INV-FSM-006`, `INV-FSM-007`)

`S03` depends strictly on `S01` and `S02`—never on L2 verifiers (`S04`). Callers present pre-issued `ProofReceipt[]`, `QuorumAttestation[]`, and `revocation_frontier: [[S01::RevocationFrontier]]` in `RequestTransitionInput`; `S03` resolves the pinned `S02` trust anchor state at `pinned_tx_commit` (or the instance's latest committed `S02` snapshot) to supply `root_key_set`, `committed_merkle_roots`, `trusted_verifiers`, and `eval_tx` to `S01`. Inside `RequestTransition`, `S03` evaluates in exact order:
1. **Capability Gate:** `[[S01::VerifyCapability]]` verifies `OC-CAP-FSM-TRANSITION-EXECUTE` and `guard.required_cap_action` against `revocation_frontier` and `root_key_set` (`E_FSM_UNAUTHORIZED_CAPABILITY`).
2. **Proof Gate:** Every slot in `guard.required_proofs` matches at least one `(proof_kind, predicate_id)` pair (`E_FSM_GUARD_PROOF_MISSING`) and verifies via `[[S01::VerifyProofReceipt]]` using `(revocation_frontier, root_key_set, committed_merkle_roots, trusted_verifiers)` against `instance.subject_digest` and `instance.lattice_coord` (`E_FSM_GUARD_PROOF_INVALID`).
3. **Quorum Gate:** When `guard.min_quorum > 0`, verify `quorum_attestations` via `[[S01::VerifyQuorumAttestation]]` or `[[S01::VerifySignature]]` ensuring distinct valid `HUMAN_ROOT` signers in this transition invocation satisfy `distinct_step_signers >= guard.min_quorum` (`E_FSM_QUORUM_INSUFFICIENT`). For incremental `SignOffFSM` ceremonies, `S03` accumulates verified distinct `HUMAN_ROOT` signer IDs onto `FSMInstanceState.collected_signers` in `S02` (`valid_distinct_approvals = |collected_signers|`), while `GuardAST` (`QUORUM_COUNT`) enforces the cumulative `>= instance.required_quorum_m` threshold on final approval transitions (`SO-T05`, `SO-T07`), allowing `SO-T04` and `SO-T06` (`min_quorum: 1`, `valid_distinct_approvals + 1 < required_m`) to progress incrementally.
4. **Pure `GuardAST` Evaluation (`INV-FSM-008`):** Evaluate `predicate_expr` (and optional `custom_guard_id` registered via extension point `OC-EXT-FSM-CUSTOM-GUARD`) over `(pinned_tx_commit_snapshot, eval_tx, eval_time_ns, verified_proofs, collected_signers, transition_context)` bounded by `max_eval_steps <= 4096` (`E_FSM_GUARD_PREDICATE_FALSE`). `RegisterCustomGuard` rejects any `GuardAST` containing I/O, RNG, wall-clock reads, or unbounded loops (`E_FSM_IMPURE_CUSTOM_GUARD`).

---

## 5. Hash-Chained `TransitionReceipt` Ledger (`INV-FSM-009`)

`InstantiateMachine` creates `FSMInstanceState` in `S02` with `current_seq_num = 0` and `head_receipt_hash = GENESIS_HASH` (all-zero `ContentDigest`). Every committed `RequestTransition` enforces optimistic concurrency (`expected_seq_num == instance.current_seq_num`, else `E_FSM_CONCURRENT_MODIFICATION`), produces an immutable `TransitionReceipt` with `seq_num = instance.current_seq_num` chaining `prev_receipt_hash` (`instance.head_receipt_hash`, which is `GENESIS_HASH` for the first transition at `seq_num = 0`) to `receipt_hash = [[S01::ComputeCanonicalDigest]]("blake3-256", "fsm-tx", ...)`, advances `instance.current_seq_num` to `seq_num + 1` and `instance.head_receipt_hash` to `receipt_hash`, and persists both a `HyperNode(node_kind="TransitionRecord")` and `HyperEdge(edge_kind="FSMTransitionBinding")` in `S02` via `[[S02::AppendAssertion]]`. `VerifyTransitionChain` replays `seq_num` `0 .. current_seq_num - 1` from `GENESIS_HASH` to `head_receipt_hash`, verifying every link (`E_FSM_LEDGER_CHAIN_BROKEN`).

---

## 6. Capabilities, Error Codes & Named Invariants (`S03`)

### 6.1 Capability Vocabulary (`OC-CAP-FSM-*`)
- **Contract-Level:** `OC-CAP-FSM-SPEC-REGISTER`, `OC-CAP-FSM-SPEC-READ`, `OC-CAP-FSM-INSTANCE-CREATE`, `OC-CAP-FSM-INSTANCE-READ`, `OC-CAP-FSM-TRANSITION-EXECUTE`, `OC-CAP-FSM-GUARD-REGISTER`.
- **Canonical Statechart Guard Actions:** `OC-CAP-FSM-LIFECYCLE-SUBMIT`, `OC-CAP-FSM-LIFECYCLE-PROVE`, `OC-CAP-FSM-LIFECYCLE-VALIDATE`, `OC-CAP-FSM-LIFECYCLE-ACTIVATE`, `OC-CAP-FSM-LIFECYCLE-DEPRECATE`, `OC-CAP-FSM-LIFECYCLE-QUARANTINE`, `OC-CAP-FSM-LIFECYCLE-REMEDIATE`, `OC-CAP-FSM-LIFECYCLE-ARCHIVE`, `OC-CAP-FSM-WATCHDOG-SIGNAL`, `OC-CAP-FSM-SYSTEM-TIMER`, `OC-CAP-FSM-PUBLISH-STAGE`, `OC-CAP-FSM-PUBLISH-VERIFY`, `OC-CAP-FSM-PUBLISH-CANARY`, `OC-CAP-FSM-PUBLISH-WATCHDOG`, `OC-CAP-FSM-PUBLISH-PROMOTE`, `OC-CAP-FSM-PUBLISH-ROLLBACK`, `OC-CAP-FSM-PUBLISH-SUSPEND`, `OC-CAP-FSM-PUBLISH-UNPUBLISH`, `OC-CAP-FSM-SIGNOFF-SUBMIT`, `OC-CAP-FSM-SIGNOFF-ATTEST`, `OC-CAP-FSM-SIGNOFF-REJECT`, `OC-CAP-FSM-SIGNOFF-CIRCUIT-BREAK`.

### 6.2 Normative Error Codes (`E_FSM_*`)
`E_FSM_UNAUTHORIZED_CAPABILITY`, `E_FSM_INVALID_SPEC_STRUCTURE`, `E_FSM_UNREACHABLE_STATE`, `E_FSM_DEADLOCK_DETECTED`, `E_FSM_LIVELOCK_DETECTED`, `E_FSM_NONDETERMINISTIC_TRANSITION`, `E_FSM_ORTHOGONAL_CONFLICT`, `E_FSM_MODEL_STATE_EXPLOSION`, `E_FSM_SPEC_NOT_VERIFIED`, `E_FSM_INSTANCE_EXISTS`, `E_FSM_INSTANCE_NOT_FOUND`, `E_FSM_TERMINAL_STATE_LOCKED`, `E_FSM_CONCURRENT_MODIFICATION`, `E_FSM_NO_ENABLED_TRANSITION`, `E_FSM_GUARD_PROOF_MISSING`, `E_FSM_GUARD_PROOF_INVALID`, `E_FSM_QUORUM_INSUFFICIENT`, `E_FSM_GUARD_PREDICATE_FALSE`, `E_FSM_RTC_STEP_OVERFLOW`, `E_FSM_LEDGER_CHAIN_BROKEN`, `E_FSM_IMPURE_CUSTOM_GUARD`.

### 6.3 Named Invariants (`INV-FSM-001`–`INV-FSM-010`)
- **`INV-FSM-001` (Statechart Well-Formedness):** `hierarchy` is a rooted tree with valid composite initial children and disjoint orthogonal regions.
- **`INV-FSM-002` (Full State Reachability):** Every state in $S$ is reachable from initial configuration $C_0$.
- **`INV-FSM-003` (Deadlock Freedom):** Every reachable non-rest configuration has a path to $F_{\text{terminal}} \cup F_{\text{safe\_rest}}$.
- **`INV-FSM-004` (Livelock Freedom & Bounded RTC):** Zero unbounded internal cycles in $\mathcal{G}_{\text{auto}}$; RTC micro-steps $\le \text{max\_rtc\_microsteps}$.
- **`INV-FSM-005` (Deterministic & Conflict-Free Selection):** Unique highest-priority enabled transition per region; disjoint `exit_set`s across concurrent orthogonal regions.
- **`INV-FSM-006` (TCB-Verified Proof-Carrying Guards):** All required proofs and quorums verify strictly through `S01`.
- **`INV-FSM-007` (Zero L2+ Dependency Cycle):** `S03` depends strictly on `S01` and `S02` only.
- **`INV-FSM-008` (Pure Deterministic Custom Guards):** Custom guard ASTs execute zero I/O, zero RNG, zero wall-clock reads within `<= 4096` steps.
- **`INV-FSM-009` (Hash-Chained Ledger Integrity):** `TransitionReceipt` chain preserves contiguous `seq_num`, `prev_receipt_hash`, and `receipt_hash` in `S02`.
- **`INV-FSM-010` (Unregistered / Terminal Protection):** `TERMINAL` states accept zero outgoing transitions; execution requires a `VerifiedSpecReceipt`.

### 6.4 Operations & Capability Summary (`OC-CTR-FSM-001`, `OC-CTR-FSM-002`)

| Contract | Operation (`name`) | Required Capability | Input -> Output | Notes |
|---|---|---|---|---|
| `OC-CTR-FSM-001` | `RegisterStateMachine` | `OC-CAP-FSM-SPEC-REGISTER` | `RegisterStateMachineRequest -> VerifiedSpecReceipt` | Runs static model check (`INV-FSM-001`–`005`) and persists in `S02` |
| `OC-CTR-FSM-001` | `VerifyStatechartModel` | `public-pure` | `StatechartSpec -> ModelCheckReport` | Pure reachability, deadlock, Tarjan-SCC livelock & determinism check |
| `OC-CTR-FSM-001` | `GetStateMachineSpec` | `OC-CAP-FSM-SPEC-READ` | `GetStateMachineSpecRequest -> VerifiedStatechartBundle` | Retrieves digest-verified `StatechartSpec` & `VerifiedSpecReceipt` |
| `OC-CTR-FSM-002` | `InstantiateMachine` | `OC-CAP-FSM-INSTANCE-CREATE` | `InstantiateMachineRequest -> FSMInstanceState` | Anchors `FSMInstanceState` in `S02` at `C0`, `seq_num = 0`, `GENESIS_HASH` |
| `OC-CTR-FSM-002` | `RequestTransition` | `OC-CAP-FSM-TRANSITION-EXECUTE` | `RequestTransitionInput -> TransitionReceipt` | Atomic RTC step with `S01`-verified `ProofCarryingGuard` & ledger chain |
| `OC-CTR-FSM-002` | `SimulateTransition` | `OC-CAP-FSM-INSTANCE-READ` | `RequestTransitionInput -> TransitionSimulationResult` | Pure dry-run guard & configuration prediction without `S02` mutation |
| `OC-CTR-FSM-002` | `GetInstanceState` | `OC-CAP-FSM-INSTANCE-READ` | `GetInstanceStateRequest -> FSMInstanceState` | Current or bi-temporal historical `FSMInstanceState` projection |
| `OC-CTR-FSM-002` | `VerifyTransitionChain` | `OC-CAP-FSM-INSTANCE-READ` | `VerifyTransitionChainRequest -> ChainVerificationResult` | Replays `seq_num` `0 .. current_seq_num - 1` from `GENESIS_HASH` |
| `OC-CTR-FSM-002` | `RegisterCustomGuard` | `OC-CAP-FSM-GUARD-REGISTER` | `CustomGuardSpec -> CustomGuardReceipt` | Registers pure bounded (`<= 4096` steps) `GuardAST` predicate |

### 6.5 Emitted Events (`OC-EVT-FSM-*`)

| Event ID | Contract | Event Name | Payload Type | Emission Guarantee | Trigger |
|---|---|---|---|---|---|
| `OC-EVT-FSM-SPEC-REGISTERED` | `OC-CTR-FSM-001` | `StateMachineRegistered` | `VerifiedSpecReceipt` | `exactly-once-ledger` | `RegisterStateMachine` passes static model check and commits |
| `OC-EVT-FSM-MODEL-CHECK-FAILED` | `OC-CTR-FSM-001` | `StateMachineModelCheckFailed` | `ModelCheckReport` | `at-least-once` | Static reachability, deadlock, or livelock check rejects a spec |
| `OC-EVT-FSM-INSTANCE-CREATED` | `OC-CTR-FSM-002` | `FSMInstanceCreated` | `FSMInstanceState` | `exactly-once-ledger` | `InstantiateMachine` anchors a new FSM instance in `S02` |
| `OC-EVT-FSM-TRANSITION-COMMITTED` | `OC-CTR-FSM-002` | `FSMTransitionCommitted` | `TransitionReceipt` | `exactly-once-ledger` | `RequestTransition` commits atomic RTC step and advances ledger chain |
| `OC-EVT-FSM-TRANSITION-REJECTED` | `OC-CTR-FSM-002` | `FSMTransitionGuardRejected` | `GuardRejectionPayload` | `at-least-once` | `ProofCarryingGuard` capability, proof, quorum, or predicate check fails |
