# Spec 08 — Bounded Institutional Memory (`S08`: `OC-INSTITUTIONAL-MEMORY`)

> **Status:** Normative Specification (`M2`)  
> **Subsystem:** [`S08`](../registry/subsystems/S08-institutional-memory.json) (`OC-INSTITUTIONAL-MEMORY`, Layer `L3`, `dependencies: ["S01", "S02", "S03", "S05"]`)  
> **Contracts:** [`C08`](../registry/contracts/C08-memory-contracts.json) (`OC-CTR-MEM-001`, `OC-CTR-MEM-002`)  
> **Owned Packages:** `packages/@objectcore/memory-ledger`  
> **Imported Symbols:**
> - From [`S01`](01-tcb-kernel-and-trust-model.md) (`OC-CTR-TCB-001`, `OC-CTR-TCB-002`): `[[S01::HashAlg]]`, `[[S01::DomainKind]]`, `[[S01::CanonicalProfile]]`, `[[S01::CanonicalValueAST]]`, `[[S01::SignatureAlg]]`, `[[S01::PrincipalClass]]`, `[[S01::ProofKind]]`, `[[S01::BlastRadiusTier]]`, `[[S01::AxisScope]]`, `[[S01::MerkleStep]]`, `[[S01::ContentDigest]]`, `[[S01::SignatureEnvelope]]`, `[[S01::PrincipalId]]`, `[[S01::LatticeScopeDescriptor]]`, `[[S01::ResourceScopeDescriptor]]`, `[[S01::CapabilityToken]]`, `[[S01::RevocationFrontier]]`, `[[S01::ProofReceipt]]`, `[[S01::RootKeySet]]`, `[[S01::TrustedVerifierRegistry]]`, `[[S01::ComputeCanonicalDigest]]`, `[[S01::VerifyCapability]]`, `[[S01::VerifyProofReceipt]]`, `[[S01::CeremonyKind]]`, `[[S01::QuorumSignatureEntry]]`, `[[S01::QuorumAttestation]]`
> - From [`S02`](02-bitemporal-hypergraph-lattice.md) (`OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`): `[[S02::NodeId]]`, `[[S02::EdgeId]]`, `[[S02::RoleName]]`, `[[S02::CanonicalMap]]`, `[[S02::TxCommitHash]]`, `[[S02::TxWindow]]`, `[[S02::ValidWindow]]`, `[[S02::NodeRef]]`, `[[S02::HyperNode]]`, `[[S02::HyperEdge]]`, `[[S02::AppendAssertion]]`, `[[S02::SupersedeAssertion]]`, `[[S02::QueryAt]]`, `[[S02::AxisKind]]`, `[[S02::LatticeCoord]]`, `[[S02::FieldProvenance]]`, `[[S02::ProvenanceTrace]]`, `[[S02::ResolvedProjection]]`
> - From [`S03`](03-executable-state-machines.md) (`OC-CTR-FSM-001`, `OC-CTR-FSM-002`): `[[S03::MachineId]]`, `[[S03::StateId]]`, `[[S03::InstanceId]]`, `[[S03::TransitionReceipt]]`, `[[S03::RequestTransitionInput]]`, `[[S03::InstantiateMachineRequest]]`, `[[S03::InstantiateMachine]]`, `[[S03::RequestTransition]]`
> - From [`S05`](05-neuro-symbolic-decision-autonomy.md) (`OC-CTR-DECIDE-001`, `OC-CTR-DECIDE-002`): `[[S05::SymbolicLogicDialect]]`, `[[S05::SymbolicVetoInvariant]]`, `[[S05::CandidateAction]]`, `[[S05::SymbolicGateInput]]`, `[[S05::SymbolicActionVerdict]]`, `[[S05::SymbolicGateResult]]`, `[[S05::EvaluateSymbolicGate]]`, `[[S05::CausalVariableRole]]`, `[[S05::CausalVariable]]`, `[[S05::StructuralCausalModel]]`, `[[S05::ContextVector]]`

---

## 1. Bounded Dual-Class Institutional Memory Model

Unbounded agent memory degrades into context rot, stale hallucinations, PII retention violations, and adversarial memory poisoning. `S08` (`OC-INSTITUTIONAL-MEMORY`) enforces **strictly bounded, provenance-pinned, quarantine-capable institutional memory** partitioned into two disjoint `MemoryClass` stores:

1. **`EPISODIC` Memory:** Time-bounded execution traces, experiment outcomes, branch merge lessons, and incident postmortems scoped to `(tenant_id, lattice_coord, valid_window)`.
2. **`PROCEDURAL` Memory:** Verified operational playbooks, lifting heuristics, and reusable workflow patterns distilled from proof-attested episodes.

---

## 2. Hard Capacity Quotas, Fixed-Point Decay & Crypto-Erasure (`OC-CTR-MEM-001`)

### 2.1 Hard Quota Envelopes & Fixed-Point Decay Scoring (`INV-MEM-001`, `INV-MEM-004`)

`ConfigureMemoryQuota` pins per-`(tenant_id, lattice_scope, memory_class)` bounds `{ max_entries, max_bytes, max_ttl_ns, decay_half_life_ns, target_watermark_bps }` and emits `OC-EVT-MEM-QUOTA-CONFIGURED`. `GetQuotaTelemetry` (`OC-CAP-MEM-READ`) returns deterministic utilization telemetry (`QuotaUtilizationReport`: `active_entries`, `quarantined_entries`, `active_bytes`, `quarantined_bytes`, `max_entries`, `max_bytes`) over the pinned snapshot. During `ScoreAndCompact` and `RetrieveMemories`, every active entry receives a **zero-float, fixed-point retention score** (`score_micros: uint64`):

$$\text{score\_micros}(m, t_{\text{eval}}) = \left\lfloor \frac{\text{causal\_utility\_bps}(m) \cdot 10^6}{2^{\lfloor \Delta t / H_{\text{decay}} \rfloor}} \cdot \left(1 - \frac{5000 \cdot (\Delta t \bmod H_{\text{decay}})}{10000 \cdot H_{\text{decay}}}\right) \right\rfloor + B_{\text{pin}}(m)$$
where $\Delta t = \max(0, t_{\text{eval}} - m.\text{valid\_window}.\text{valid\_from\_ns})$, $H_{\text{decay}} = \text{decay\_half\_life\_ns}$, and $B_{\text{pin}} = 10^{12}$ iff `m.pinned == true`.

**Quarantine Quota Accounting & Compaction Ordering (`INV-MEM-001`):** To prevent quarantine-slab exhaustion (denial-of-service via repeated poisoned writes), `QUARANTINED` entries **are counted** against hard `(max_entries, max_bytes)` storage and entry quotas (`total_entries = active_entries + quarantined_entries`, `total_bytes = active_bytes + quarantined_bytes`). Whenever `total_entries >= max_entries` or `total_bytes >= max_bytes`:
1. `ScoreAndCompact` first evicts lowest-scoring unpinned `ACTIVE` entries in deterministic `(score_micros ASC, memory_id ASC)` order down to `target_watermark_bps` (emitting `OC-EVT-MEM-COMPACTED`).
2. Confirmed-poison (`POISON_CONFIRMED`) or expired-TTL/valid-window (`ttl_expires_at_ns <= eval_time_ns` or `valid_window.valid_to_ns <= eval_time_ns`) `QUARANTINED` entries are crypto-erased on sweep via `CryptoEraseExpired`.
3. If `active + quarantined` (including pinned and unexpired non-poison-confirmed quarantined entries) still exhausts `(max_entries, max_bytes)`, `WriteMemoryEntry` and `ScoreAndCompact` fail closed with `E_MEM_QUOTA_EXCEEDED`.

### 2.2 Envelope-Encrypted Cryptographic Erasure (`crypto-erasure`, `INV-MEM-002`, `INV-MEM-008`)

How can an append-only immutable [`S02`](02-bitemporal-hypergraph-lattice.md) hypergraph enforce hard TTL deletion and tenant purges?
`S08` resolves this tension via **Envelope-Encrypted Cryptographic Erasure (`crypto-erasure`)**:
1. [`S02`](02-bitemporal-hypergraph-lattice.md) stores ONLY `MemoryEnvelopeRef` (`OC-SCHEMA-MEM-MemoryEnvelopeRef@v1.0`) containing `ciphertext_digest`, `key_slot_id`, `valid_window`, and `ttl_expires_at_ns` with status `MemoryEntryStatus ∈ {"ACTIVE", "QUARANTINED", "CRYPTO_ERASED"}`.
2. Encrypted payload bytes live in an isolated ciphertext slab encrypted under a unique per-entry Data Encryption Key (`DEK[key_slot_id]`).
3. On `TTL_EXPIRED` (`ttl_expires_at_ns <= eval_time_ns`), `VALID_WINDOW_EXPIRED` (`valid_window.valid_to_ns <= eval_time_ns`), `QUOTA_EVICTION`, `POISON_CONFIRMED`, or `TENANT_PURGE`, `CryptoEraseExpired` irreversibly shreds `DEK[key_slot_id]`, reclaims the ciphertext slab, supersedes `MemoryEnvelopeRef.status = "CRYPTO_ERASED"`, appends an `S01`-signed `ErasureAttestation` (`INV-MEM-008`), and emits `OC-EVT-MEM-CRYPTO-ERASED`.

---

## 3. Provenance-Pinned Writes, Quarantine & Bounded Retrieval (`OC-CTR-MEM-002`)

### 3.1 Provenance Pinning & Symbolic Policy Gate (`INV-MEM-003`, `INV-MEM-006`)

`WriteMemoryEntry` rejects any ungrounded memory write (`E_MEM_MISSING_PROVENANCE`):
1. Caller MUST supply `source_tx_commit` (`[[S02::TxCommitHash]]`), `author_principal`, PII-free `[[S05::ContextVector]]` (`causal_context_digest`), and verified `[[S01::ProofReceipt]]`s.
2. Before persistence, `S08` invokes `[[S05::EvaluateSymbolicGate]]` over `symbolic_invariants` to reject PII leakage, ungrounded normative claims, or lattice violations (`E_MEM_SYMBOLIC_POLICY_VIOLATION`), enforces positive bounded TTL (`0 < (ttl_expires_at_ns - eval_time_ns) <= quota.max_ttl_ns`, else `E_MEM_INVALID_TTL`), and verifies quota headroom across `active + quarantined` (`E_MEM_QUOTA_EXCEEDED`). On persistence, `S08` emits `OC-EVT-MEM-ENTRY-WRITTEN`.

### 3.2 Contradiction & Poisoning `quarantine` State Machine (`INV-MEM-005`)

Every `MemoryEnvelopeRef` is bound to an [`S03`](03-executable-state-machines.md) `LifecycleFSM` instance (`fsm_instance_id`):
1. **Automatic Poisoning / Contradiction Detection:** On write (or background sweep), `S08` checks for active `S02` `NegatesEdge`s, contradicting overlapping assertions, or anomalous utility/context signals (`QuarantineReason ∈ {"CONTRADICTING_ASSERTION", "NEGATES_EDGE_ACTIVE", "UNGROUNDED_CLAIM", "STATISTICAL_POISON_ANOMALY", "SYMBOLIC_DRIFT"}`).
2. **Immediate Isolation (`QuarantineMemoryEntry`):** Transitions `status = "QUARANTINED"`, records a `QuarantineDossier` (`OC-EVT-MEM-QUARANTINED`), and **unconditionally excludes** the entry from `RetrieveMemories`.
3. **Proof-Carrying Adjudication (`AdjudicateQuarantine`):** Only a verified `S01::ProofReceipt` (e.g., `SIGNOFF_ATTESTATION:OC-PROOF-REMEDIATION`) can reinstate `ACTIVE` or trigger permanent `POISON_CONFIRMED` crypto-erasure, emitting `OC-EVT-MEM-ADJUDICATED`.

### 3.3 Bounded Deterministic Retrieval (`INV-MEM-004`, `INV-MEM-007`)

`RetrieveMemories` guarantees zero unbounded context bloat and zero cross-tenant leakage:
- Enforces `1 <= max_results <= 64` (`E_MEM_RETRIEVAL_BOUND_EXCEEDED`).
- Filters strictly by `tenant_id`, `status == "ACTIVE"`, `lattice_coord ⊑ entry.lattice_coord`, and `valid_window` containing `valid_time_ns` (and `eval_time_ns < ttl_expires_at_ns`).
- Sorts deterministically by `(score_micros DESC, memory_id ASC)`, truncates to `max_results`, and returns `result_digest = [[S01::ComputeCanonicalDigest]]("blake3-256", "memory-trace", entries)`.

---

## 4. Capabilities, Error Codes & Named Invariants (`S08`)

### 4.1 Capability Vocabulary (`OC-CAP-MEM-*`)
`OC-CAP-MEM-QUOTA-WRITE`, `OC-CAP-MEM-COMPACT`, `OC-CAP-MEM-ERASE`, `OC-CAP-MEM-READ`, `OC-CAP-MEM-WRITE`, `OC-CAP-MEM-QUARANTINE`, `OC-CAP-MEM-ADJUDICATE`.

### 4.2 Normative Error Codes (`E_MEM_*`)
`E_MEM_UNAUTHORIZED_CAPABILITY`, `E_MEM_QUOTA_EXCEEDED`, `E_MEM_INVALID_TTL`, `E_MEM_MISSING_PROVENANCE`, `E_MEM_SYMBOLIC_POLICY_VIOLATION`, `E_MEM_POISONING_DETECTED`, `E_MEM_ENTRY_NOT_FOUND`, `E_MEM_ENTRY_CRYPTO_ERASED`, `E_MEM_ENTRY_QUARANTINED`, `E_MEM_RETRIEVAL_BOUND_EXCEEDED`.

### 4.3 Named Invariants (`INV-MEM-001`–`INV-MEM-008`)
- **`INV-MEM-001` (Hard Capacity & TTL Quota Containment):** `EPISODIC` and `PROCEDURAL` stores never exceed configured `(max_entries, max_bytes, max_ttl_ns)` after compaction.
- **`INV-MEM-002` (Irreversible Envelope Crypto-Erasure):** Expired, evicted, or poison-confirmed entries undergo irreversible DEK shredding while preserving `S02` append-only history.
- **`INV-MEM-003` (Mandatory Provenance Pinning):** Every memory envelope pins `source_tx_commit`, `author_principal`, `causal_context_digest`, and `proof_receipt_digests`.
- **`INV-MEM-004` (Bounded Deterministic Retrieval & Scoring):** `RetrieveMemories` caps `max_results <= 64` using zero-float fixed-point `score_micros` and produces a canonical `memory-trace` digest.
- **`INV-MEM-005` (Fail-Closed Quarantine Exclusion):** `QUARANTINED` and `CRYPTO_ERASED` entries never appear in `RetrieveMemories` results.
- **`INV-MEM-006` (Symbolic Invariant Admission Gate):** Every `WriteMemoryEntry` passes `S05::EvaluateSymbolicGate` before activation.
- **`INV-MEM-007` (Tenant, Lattice & Valid-Window Isolation):** Retrieval and compaction strictly isolate tenant, 4D BRLC coordinate, and bi-temporal validity boundaries.
- **`INV-MEM-008` (Signed Append-Only Erasure Audit):** Every crypto-erasure event commits an `S01`-signed `ErasureAttestation` to `S02`.

### 4.4 Emitted Events (`OC-EVT-MEM-*`)

| Event ID | Contract | Event Name | Payload Type | Emission Guarantee | Trigger |
|---|---|---|---|---|---|
| `OC-EVT-MEM-QUOTA-CONFIGURED` | `OC-CTR-MEM-001` | `MemoryQuotaConfigured` | `MemoryQuotaPolicy` | `exactly-once-ledger` | `ConfigureMemoryQuota` creates or updates a bounded quota policy |
| `OC-EVT-MEM-COMPACTED` | `OC-CTR-MEM-001` | `MemoryStoreCompacted` | `CompactionReport` | `exactly-once-ledger` | `ScoreAndCompact` scores entries and evicts lowest-scoring unpinned `ACTIVE` entries |
| `OC-EVT-MEM-CRYPTO-ERASED` | `OC-CTR-MEM-001` | `MemoryCryptoErased` | `ErasureAttestation` | `exactly-once-ledger` | `CryptoEraseExpired` / `ScoreAndCompact` shreds DEKs and reclaims ciphertext slabs |
| `OC-EVT-MEM-ENTRY-WRITTEN` | `OC-CTR-MEM-002` | `MemoryEntryWritten` | `WriteMemoryEntryResult` | `exactly-once-ledger` | `WriteMemoryEntry` persists a provenance-pinned `MemoryEnvelopeRef` in `S02` |
| `OC-EVT-MEM-QUARANTINED` | `OC-CTR-MEM-002` | `MemoryEntryQuarantined` | `QuarantineDossier` | `exactly-once-ledger` | `QuarantineMemoryEntry` / `WriteMemoryEntry` isolates an entry into `QUARANTINED` |
| `OC-EVT-MEM-ADJUDICATED` | `OC-CTR-MEM-002` | `MemoryQuarantineAdjudicated` | `MemoryEnvelopeRef` | `exactly-once-ledger` | `AdjudicateQuarantine` reinstates `ACTIVE` or triggers permanent crypto-erasure |
