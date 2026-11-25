# Spec 07 — Native Agent Protocols (`S07`: `OC-AGENT-PROTOCOL`)

> **Status:** Normative Specification (`M2`)  
> **Subsystem:** [`S07`](../registry/subsystems/S07-agent-protocol.json) (`OC-AGENT-PROTOCOL`, Layer `L3`, `dependencies: ["S01", "S02", "S03", "S06", "S14"]`)  
> **Contracts:** [`C07`](../registry/contracts/C07-protocol-contracts.json) (`OC-CTR-PROTO-001`, `OC-CTR-PROTO-002`; Extension Port: `OC-REG-PROTOCOL-TRANSPORT`)  
> **Owned Packages:** `protocols/@objectcore/agent-ocap`, `protocols/@objectcore/agent-mcp`, `protocols/@objectcore/agent-a2a`  
> **Imported Symbols:**
> - From [`S01`](01-tcb-kernel-and-trust-model.md) (`OC-CTR-TCB-001`, `OC-CTR-TCB-002`): `[[S01::HashAlg]]`, `[[S01::DomainKind]]`, `[[S01::CanonicalProfile]]`, `[[S01::CanonicalValueAST]]`, `[[S01::SignatureAlg]]`, `[[S01::PrincipalClass]]`, `[[S01::ProofKind]]`, `[[S01::BlastRadiusTier]]`, `[[S01::AxisScope]]`, `[[S01::MerkleStep]]`, `[[S01::ContentDigest]]`, `[[S01::SignatureEnvelope]]`, `[[S01::PrincipalId]]`, `[[S01::LatticeScopeDescriptor]]`, `[[S01::ResourceScopeDescriptor]]`, `[[S01::CapabilityToken]]`, `[[S01::RevocationFrontier]]`, `[[S01::ProofReceipt]]`, `[[S01::RootKeySet]]`, `[[S01::TrustedVerifierRegistry]]`, `[[S01::ComputeCanonicalDigest]]`, `[[S01::VerifySignature]]`, `[[S01::VerifyCapability]]`, `[[S01::AttenuateCapabilityInput]]`, `[[S01::AttenuateCapability]]`, `[[S01::VerifyProofReceipt]]`, `[[S01::CeremonyKind]]`, `[[S01::AutonomyTier]]`, `[[S01::QuorumSignatureEntry]]`, `[[S01::QuorumAttestation]]`
> - From [`S02`](02-bitemporal-hypergraph-lattice.md) (`OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`, `OC-CTR-GRAPH-003`): `[[S02::NodeId]]`, `[[S02::EdgeId]]`, `[[S02::RoleName]]`, `[[S02::CanonicalMap]]`, `[[S02::TxCommitHash]]`, `[[S02::TxWindow]]`, `[[S02::ValidWindow]]`, `[[S02::NodeRef]]`, `[[S02::HyperNode]]`, `[[S02::HyperEdge]]`, `[[S02::HyperNodeInput]]`, `[[S02::HyperEdgeInput]]`, `[[S02::AppendAssertion]]`, `[[S02::QueryAt]]`, `[[S02::AxisKind]]`, `[[S02::LatticeCoord]]`, `[[S02::FieldProvenance]]`, `[[S02::ProvenanceTrace]]`, `[[S02::ResolvedProjection]]`, `[[S02::ResolveEffectiveGraph]]`, `[[S02::BranchId]]`, `[[S02::BranchStatus]]`, `[[S02::SpeculativeBranch]]`, `[[S02::SupersessionPair]]`, `[[S02::AttributeOverrideDiff]]`, `[[S02::LatticeShiftDiff]]`, `[[S02::TemporalOverlapDiff]]`, `[[S02::SemanticDelta]]`, `[[S02::ConflictKind]]`, `[[S02::ConflictItem]]`, `[[S02::ConflictBundle]]`, `[[S02::ForkBranch]]`, `[[S02::DiffBranch]]`, `[[S02::ResolveAndMerge]]`
> - From [`S03`](03-executable-state-machines.md) (`OC-CTR-FSM-001`, `OC-CTR-FSM-002`): `[[S03::MachineId]]`, `[[S03::StateId]]`, `[[S03::InstanceId]]`, `[[S03::TransitionReceipt]]`, `[[S03::TransitionSimulationResult]]`, `[[S03::RequestTransitionInput]]`, `[[S03::RequestTransition]]`, `[[S03::SimulateTransition]]`
> - From [`S06`](06-dual-surface-compiler.md) (`OC-CTR-SURF-002`, `OC-CTR-SURF-003`): `[[S06::CanonicalAgentEntity]]`, `[[S06::AgentAffordanceContract]]`, `[[S06::AgentClaimBinding]]`, `[[S06::AgentPolicyGuard]]`, `[[S06::AgentSurfaceIR]]`, `[[S06::CompileAgentSurface]]`, `[[S06::CrossSurfaceParityProof]]`
> - From [`S05`](05-neuro-symbolic-decision-autonomy.md) (`S14` `OC-CTR-EXT-001`, `OC-CTR-EXT-002`): `[[S14::ExtensionFamily]]`, `[[S14::TcbRingTag]]`, `[[S14::ExtensionStatus]]`, `[[S14::CodecDescriptor]]`, `[[S14::ExtensionManifest]]`, `[[S14::ExtensionRegistrationReceipt]]`, `[[S14::ResolveExtensionInput]]`, `[[S14::ExtensionBindingRecord]]`, `[[S14::ResolveActiveExtension]]`, `[[S14::HotSwapPhase]]`, `[[S14::HotSwapState]]`, `[[S14::GetHotSwapStateInput]]`, `[[S14::GetHotSwapState]]`

---

## 1. Pure Protocol Kernel & Isomorphic `OCAP` / `MCP` / `A2A` Wire Adapters

`objectcore.ai` is built by agents for agents first. `S07` (`OC-AGENT-PROTOCOL`) eliminates brittle HTML scraping and ambient-credential API gateways by exposing one **protocol-agnostic, capability-enforced semantic kernel** mapped identically across three thin, non-privileged wire adapters (`INV-PROTO-002`):

1. **`protocols/@objectcore/agent-ocap` (`OCAP`):** Native binary `OC-CANON-CBOR-v1` object-capability stream protocol carrying explicit capability chains, zero ambient cookies/headers, and multiplexed proof receipts.
2. **`protocols/@objectcore/agent-mcp` (`MCP`):** Model Context Protocol (JSON-RPC 2.0) adapter mapping `S06::AgentSurfaceIR` onto deterministic resource URIs (`oc://surface/<tx_hash>/<coord>/<entity_id>`) and exposing the three canonical verbs as typed tools: `oc.query`, `oc.simulate_branch_action`, and `oc.act`.
3. **`protocols/@objectcore/agent-a2a` (`A2A`):** Agent-to-Agent protocol adapter projecting `AgentAffordanceContract[]` into signed Agent Cards, enforcing monotonic `DelegateSessionCapability` attenuation across multi-agent hops, and returning cryptographic task receipts.

None of `agent-ocap`, `agent-mcp`, or `agent-a2a` may bypass `OC-CTR-PROTO-001` or `OC-CTR-PROTO-002` or grant elevated authority (`INV-PROTO-001`).

---

## 2. Capability Handshake, Algebraic Version Meet & Transport Hot-Swap (`OC-CTR-PROTO-001`)

### 2.1 `NegotiateSession` Handshake & Compatibility Meet (`INV-PROTO-001`, `INV-PROTO-007`)

Every agent session opens with `NegotiateSession(SessionHandshakeRequest) -> SessionHandshakeResponse`:
1. **Identity & Revocation Gate:** Verify `client_signature` via `[[S01::VerifySignature]]` (`E_PROTO_SIGNATURE_INVALID`) and verify `cap_token_chain` against a non-stale `RevocationFrontier` via `[[S01::VerifyCapability]]` (`E_PROTO_CAPABILITY_DENIED`, `E_PROTO_REVOCATION_STALE`).
2. **Transport Resolution (`OC-REG-PROTOCOL-TRANSPORT`):** Resolve `transport_id` through `[[S14::ResolveActiveExtension]]` (`family = "OC-REG-PROTOCOL-TRANSPORT"`), confirming `status == "ACTIVE"` (`E_PROTO_TRANSPORT_NOT_FOUND`). During an active `S14` `OC-CTR-EXT-002` hot-swap (`PHASE_2_DUAL_EPOCH_DRAIN`), existing sessions continue draining on `old_epoch` while new sessions pin `new_epoch` (`INV-PROTO-008`).
3. **Algebraic `(major, minor, cap_vec)` Meet:**
   - Assert `client_version.major == server_version.major` (unless a registered `S14::CodecDescriptor` bridges the major versions, else `E_PROTO_VERSION_INCOMPATIBLE`).
   - Compute `negotiated_version.minor = min(client_version.minor, server_version.minor)` and `effective_cap_vec = client_cap_vec ∩ transport.supported_cap_vec`.
   - Unknown additive fields on inbound envelopes are preserved losslessly in `_preservedExtensions: [[S02::CanonicalMap]]` (`INV-PROTO-007`).
4. **Snapshot & Autonomy Pinning:** Pin `pinned_tx_snapshot` (`[[S02::TxCommitHash]]`), `effective_lattice_scope`, `max_autonomy_tier`, and dual-clock expiry `(expires_at_tx, expires_at_ns)` in the server-signed `SessionHandshakeResponse`, emitting `OC-EVT-PROTO-SESSION-OPENED`.

### 2.2 Monotonic `A2A` Delegation (`DelegateSessionCapability`, `INV-PROTO-006`)

When an orchestrator agent delegates work to a specialist sub-agent over `A2A`, `DelegateSessionCapability(DelegateSessionCapabilityRequest)` invokes `[[S01::AttenuateCapability]]` enforcing strict semilattice narrowing ($T_{\text{child}} \sqsubseteq T_{\text{parent}}$ across actions, 4D BRLC lattice, resource prefixes/blast-radius, dual-clock lease, and `max_delegation_depth <= parent.max_delegation_depth - 1`). Any widening attempt fails immediately with `E_PROTO_DELEGATION_VIOLATION`.

**Deterministic Pre-Sign Digest & `ns -> utc_ms` Conversion:** `DelegateSessionCapabilityRequest` supplies explicit `token_id: string` and `revocation_epoch: uint64` alongside nanosecond bounds (`child_not_before_ns >= 0`, `child_not_after_ns >= child_not_before_ns`, `eval_time_ns >= 0`). `S07` converts nanosecond timestamps deterministically to `[[S01::AttenuateCapabilityInput]]` millisecond bounds via:
$$\text{child\_not\_before\_utc\_ms} = \lfloor \text{child\_not\_before\_ns} / 1\_000\_000 \rfloor, \quad \text{child\_not\_after\_utc\_ms} = \lfloor \text{child\_not\_after\_ns} / 1\_000\_000 \rfloor, \quad \text{now\_utc\_ms} = \lfloor \text{eval\_time\_ns} / 1\_000\_000 \rfloor$$
Callers compute and sign `child.token_digest = [[S01::ComputeCanonicalDigest]](alg, "cap-token", canonical_body)` over all canonical fields (`token_id`, `issuer = parent.subject`, `subject = delegate_principal`, `actions = attenuated_actions`, `lattice_scope`, `resource_scope`, `not_before_tx`, `not_after_tx`, `not_before_utc_ms`, `not_after_utc_ms`, `max_delegation_depth`, `parent_token_hash = parent.token_digest`, `root_quorum_hash`, `revocation_epoch`, `nonce`) using `issuer_signature` prior to calling `DelegateSessionCapability`, ensuring bit-exact agreement with `[[S01::AttenuateCapabilityInput]]`.

### 2.3 Transport Binding & Explicit Session Closure (`BindProtocolTransport`, `CloseSession`)

- **`BindProtocolTransport` (`OC-CAP-PROTO-TRANSPORT-REGISTER`):** Verifies `author_signature` (`[[S01::VerifySignature]]`), `extension_point_id == "OC-REG-PROTOCOL-TRANSPORT"`, and the caller-supplied `[[S14::ExtensionRegistrationReceipt]]` against `S14` via `[[S14::ResolveActiveExtension]]` (`family = "OC-REG-PROTOCOL-TRANSPORT"`, `extension_id = spec.transport_id`, `requested_epoch = registration_receipt.epoch_id`, asserting `status == "ACTIVE"` and matching `manifest_digest`, else `E_PROTO_TRANSPORT_NOT_FOUND`), then binds the signed `ProtocolTransportSpec` into `S07` at `epoch_id` without granting elevated semantic bypasses and emits `OC-EVT-PROTO-TRANSPORT-BOUND`. (Note: Callers such as `S22::ExecuteGenesisBoot` first register each transport's `[[S14::ExtensionManifest]]` + `ProofBundle` via `[[S14::RegisterExtension]]` and pass the returned `ExtensionRegistrationReceipt` to `BindProtocolTransport`.)
- **`CloseSession` (`OC-CAP-PROTO-SESSION-CLOSE`):** Explicitly terminates an active session (`SessionId`), commits a `SessionCloseReceipt` (`closed_at_tx`, `closed_at_ns`), emits `OC-EVT-PROTO-SESSION-CLOSED`, and rejects all subsequent verb calls with `E_PROTO_SESSION_NOT_FOUND`.

---

## 3. Proof-Carrying `Query`, Dry-Run `SimulateBranchAction` & `Act` Verbs (`OC-CTR-PROTO-002`)

Every verb response wraps payload data inside a `DeterministicResponseEnvelope` (`OC-SCHEMA-PROTO-DeterministicResponseEnvelope@v1.0`) pinning `tx_snapshot_hash: TxSnapshotHash` (alias `[[S02::TxCommitHash]]`), `valid_time_window: ValidTimeWindow` (alias `[[S02::ValidWindow]]`), `lattice_coord`, `proof_receipts[]`, optional `parity_proof_digest`, and `responder_signature` (`INV-PROTO-003`).

### 3.1 `ExecuteQuery` (`QUERY` Verb)

Reads `[[S06::AgentSurfaceIR]]` and (when `include_parity_proof == true`) `[[S06::CrossSurfaceParityProof]]` at `(branch_id, tx_time, valid_time_ns, lattice_coord)`. Because `AgentSurfaceIR` is canonically serialized (`INV-SURF-003`), repeated queries at identical coordinates return byte-identical `payload_digest` and `response_digest`.

### 3.2 `SimulateBranchAction` (Zero-Side-Effect `dry-run` / `simulate` Verb, `INV-PROTO-004`)

Agents NEVER mutate trunk blindly. `SimulateBranchAction` implements mandatory pre-flight dry-run verification:
1. Opens or targets an isolated `[[S02::SpeculativeBranch]]` via `[[S02::ForkBranch]]` (leaving trunk byte-for-byte untouched).
2. Applies `proposed_nodes` and `proposed_edges` via `[[S02::AppendAssertion]]` inside the branch scope.
3. Evaluates every candidate FSM transition via `[[S03::SimulateTransition]]` (producing `TransitionSimulationResult[]` without advancing any committed FSM ledger).
4. Computes `[[S02::DiffBranch]]` (`SemanticDelta`), checks prospective merge conflicts against `target_branch_id`, optionally compiles simulated `[[S06::AgentSurfaceIR]]` via `[[S06::CompileAgentSurface]]` when `compile_agent_surface == true`, sets `would_commit_cleanly = (predicted_conflicts == [] && all fsm_simulations.would_succeed)`, and emits `OC-EVT-PROTO-SIMULATE-EXECUTED`.

### 3.3 `ExecuteAct` (`ACT` Verb, `INV-PROTO-005`)

`ExecuteAct` commits real changes only when **all four** cryptographic gates hold simultaneously in one atomic step:
1. **Optimistic Snapshot Check:** Target branch head `TxCommitHash` MUST equal `expected_tx_snapshot_hash` (`E_PROTO_SNAPSHOT_MISMATCH`).
2. **Proof Verification:** Every attached `[[S01::ProofReceipt]]` passes `[[S01::VerifyProofReceipt]]` (`E_PROTO_PROOF_VERIFICATION_FAILED`).
3. **State-Machine Execution:** Each transition executes via `[[S03::RequestTransition]]` producing hash-chained `TransitionReceipt[]` (`E_PROTO_FSM_TRANSITION_REJECTED`).
4. **Conflict-Free Branch Merge:** When `source_branch_id != null`, `[[S02::ResolveAndMerge]]` commits atomically with zero unresolved conflicts and emits `OC-EVT-PROTO-ACT-COMMITTED`; any `[[S02::ConflictBundle]]` aborts atomically with `E_PROTO_MERGE_CONFLICT_BLOCKED` and emits `OC-EVT-PROTO-ACT-REJECTED`.

---

## 4. Capabilities, Error Codes & Named Invariants (`S07`)

### 4.1 Capability Vocabulary (`OC-CAP-PROTO-*`)
`OC-CAP-PROTO-SESSION-OPEN`, `OC-CAP-PROTO-DELEGATE`, `OC-CAP-PROTO-TRANSPORT-REGISTER`, `OC-CAP-PROTO-SESSION-CLOSE`, `OC-CAP-PROTO-QUERY`, `OC-CAP-PROTO-SIMULATE`, `OC-CAP-PROTO-ACT`.

### 4.2 Normative Error Codes (`E_PROTO_*`)
`E_PROTO_CAPABILITY_DENIED`, `E_PROTO_REVOCATION_STALE`, `E_PROTO_VERSION_INCOMPATIBLE`, `E_PROTO_TRANSPORT_NOT_FOUND`, `E_PROTO_DELEGATION_VIOLATION`, `E_PROTO_SESSION_EXPIRED`, `E_PROTO_SESSION_NOT_FOUND`, `E_PROTO_SIGNATURE_INVALID`, `E_PROTO_SNAPSHOT_MISMATCH`, `E_PROTO_PROOF_VERIFICATION_FAILED`, `E_PROTO_MERGE_CONFLICT_BLOCKED`, `E_PROTO_FSM_TRANSITION_REJECTED`, `E_PROTO_SURFACE_PARITY_FAILED`.

### 4.3 Named Invariants (`INV-PROTO-001`–`INV-PROTO-008`)
- **`INV-PROTO-001` (Zero-Ambient Capability Gate):** Every session handshake and verb call authorizes explicitly through attenuated `[[S01::CapabilityToken]]` chains and fresh `RevocationFrontier`.
- **`INV-PROTO-002` (Wire-Protocol Semantic Equivalence):** `OCAP`, `MCP`, and `A2A` adapters map onto identical `OC-CTR-PROTO-001`/`002` semantics with zero privileged wire backdoors.
- **`INV-PROTO-003` (Deterministic Proof-Carrying Envelope):** Every response binds `TxSnapshotHash`, `ValidTimeWindow`, `lattice_coord`, `proof_receipts`, and `responder_signature`.
- **`INV-PROTO-004` (Dry-Run Trunk Isolation):** `SimulateBranchAction` executes strictly inside CoW `SpeculativeBranch` and `S03::SimulateTransition` with zero trunk mutation.
- **`INV-PROTO-005` (Fail-Closed Atomic Act Gate):** `ExecuteAct` aborts atomically on any snapshot mismatch, unverified proof, FSM rejection, or `S02` `ConflictBundle`.
- **`INV-PROTO-006` (Monotonic A2A Delegation):** Sub-agent capability delegation narrows authority strictly across all five `S01` capability semilattice dimensions.
- **`INV-PROTO-007` (Additive Wire Compatibility):** Algebraic version meet and `_preservedExtensions` preserve forward/backward wire compatibility.
- **`INV-PROTO-008` (Epoch-Drained Transport Hot-Swap):** `OC-REG-PROTOCOL-TRANSPORT` upgrades coordinate through `S14` 4-phase epoch draining without tearing active sessions.

### 4.4 Emitted Events (`OC-EVT-PROTO-*`)

| Event ID | Contract | Event Name | Payload Type | Emission Guarantee | Trigger |
|---|---|---|---|---|---|
| `OC-EVT-PROTO-SESSION-OPENED` | `OC-CTR-PROTO-001` | `ProtocolSessionOpened` | `SessionHandshakeResponse` | `exactly-once-ledger` | `NegotiateSession` completes capability and version meet |
| `OC-EVT-PROTO-SESSION-CLOSED` | `OC-CTR-PROTO-001` | `ProtocolSessionClosed` | `SessionCloseReceipt` | `exactly-once-ledger` | `CloseSession` explicitly terminates an active session |
| `OC-EVT-PROTO-TRANSPORT-BOUND` | `OC-CTR-PROTO-001` | `ProtocolTransportBound` | `TransportBindingReceipt` | `exactly-once-ledger` | `BindProtocolTransport` binds a wire transport under `OC-REG-PROTOCOL-TRANSPORT` |
| `OC-EVT-PROTO-SIMULATE-EXECUTED` | `OC-CTR-PROTO-002` | `ProtocolSimulationExecuted` | `SimulateBranchActionResponse` | `best-effort-telemetry` | `SimulateBranchAction` completes a zero-trunk-mutation dry-run |
| `OC-EVT-PROTO-ACT-COMMITTED` | `OC-CTR-PROTO-002` | `ProtocolActCommitted` | `ActVerbResponse` | `exactly-once-ledger` | `ExecuteAct` commits proof-verified FSM transitions and branch merge |
| `OC-EVT-PROTO-ACT-REJECTED` | `OC-CTR-PROTO-002` | `ProtocolActRejected` | `ProtocolRejectionPayload` | `exactly-once-ledger` | `ExecuteAct` fails closed on snapshot, proof, FSM, or merge conflict gates |
