# Spec 12 — Multi-Agent Parallel Build DAG, Evolution & Hot-Swap Architecture (`R4`)

> **Status:** Normative Specification (`M5`)  
> **Scope:** `objectcore.ai` Requirement `R4` (`R4.1`–`R4.8`), `R5` (`R5.1`–`R5.4`)  
> **Subsystems:** All [`S01`](../registry/subsystems/S01-tcb-kernel.json)–[`S26`](../registry/subsystems/S26-self-improvement.json) (Primary Evolution Governance: [`S01`](01-tcb-kernel-and-trust-model.md), [`S10`](10-unified-dxp-migration-engine.md), [`S11`](10-unified-dxp-migration-engine.md), [`S14`](05-neuro-symbolic-decision-autonomy.md))  
> **Contracts:** [`C01`](../registry/contracts/C01-tcb-contracts.json)–[`C26`](../registry/contracts/C26-self-improvement-contracts.json) (`OC-CTR-TCB-001`..`002`, `OC-CTR-IR-001`..`002`, `OC-CTR-SPI-001`..`002`, `OC-CTR-EXT-001`..`002`, plus all 46 `OC-CTR-*` contracts)  
> **Workstreams:** `registry/workstreams/WS-*.json` (`OC-WS-W0-001`–`OC-WS-W5-008`, `OC-GATE-000`–`OC-GATE-005`)  
> **Imported Symbols:** `[[S01::CapabilityToken]]`, `[[S01::VerifyCapability]]`, `[[S01::AdmitSelfImprovement]]`, `[[S01::AdmissionReceipt]]`, `[[S01::QuorumAttestation]]`, `[[S01::VerifyQuorumAttestation]]`, `[[S01::ContentDigest]]`, `[[S01::ComputeCanonicalDigest]]`, `[[S01::PreservedExtensionBag]]`, `[[S02::CanonicalMap]]`, `[[S04::ProofBundle]]`, `[[S04::VerifyProofBundle]]`, `[[S10::SemVer]]`, `[[S10::IRUnknownFieldBag]]`, `[[S10::UpgradeIRBundle]]`, `[[S10::DowngradeIRBundle]]`, `[[S10::VerifyCodecRoundTrip]]`, `[[S11::ConformanceHarness]]`, `[[S14::ExtensionFamily]]`, `[[S14::TcbRingTag]]`, `[[S14::CodecDescriptor]]`, `[[S14::ExtensionManifest]]`, `[[S14::CheckExtensionCompatibility]]`, `[[S14::CompatibilityMeetResult]]`, `[[S14::RegisterExtension]]`, `[[S14::BeginEpochHotSwap]]`, `[[S14::AdvanceHotSwapPhase]]`, `[[S14::RollbackHotSwap]]`, `[[S14::HotSwapPhase]]`, `[[S14::HotSwapState]]`

---

## 1. 1-Package-to-1-Workstream Ownership Seams (`R4.1`–`R4.3`, `INV-SYS-004`)

To eliminate merge conflicts, coordination bottlenecks, and ambiguous module boundaries when dozens of autonomous agents build `objectcore.ai` concurrently, every target package directory in [`@objectcore/*`](13-target-monorepo-blueprint.md) is partitioned along strict **ownership seams** governed by machine-validated manifests in `registry/workstreams/WS-*.json` (`registry/schemas/workstream.schema.json`).

### 1.1 Disjoint 1-Package-1-Stream Seam Law

1. **1-Package-1-Stream Bijection (Waves 1–5):** Across all 36 `owned_target_packages` declared by [`S01`](../registry/subsystems/S01-tcb-kernel.json)–[`S26`](../registry/subsystems/S26-self-improvement.json), each package directory maps 1:1 to **exactly one** implementation workstream (`OC-WS-W1-001` through `OC-WS-W5-008`). Multi-package subsystems split deterministically into disjoint single-package streams:
   - `S01` (`3` packages) $\to$ `OC-WS-W1-001` (`crypto-proofs`), `OC-WS-W1-002` (`capability-tokens`), `OC-WS-W1-003` (`tcb-kernel`)
   - `S02` (`2` packages) $\to$ `OC-WS-W2-001` (`hypergraph-core`), `OC-WS-W2-002` (`lattice-core`)
   - `S07` (`3` packages) $\to$ `OC-WS-W4-002` (`agent-ocap`), `OC-WS-W4-003` (`agent-mcp`), `OC-WS-W4-004` (`agent-a2a`)
   - `S19` (`4` packages) $\to$ `OC-WS-W4-010` (`runtime-vercel-edge`), `OC-WS-W4-011` (`runtime-node`), `OC-WS-W4-012` (`ui-react`), `OC-WS-W4-013` (`ui-web-components`) with zero sibling cross-dependencies
   - `S22` (`2` packages) $\to$ `OC-WS-W5-002` (`bootstrap-kernel`), `OC-WS-W5-003` (`objectcore-web`)
   - `S25` (`2` packages) $\to$ `OC-WS-W5-006` (`company-delivery`), `OC-WS-W5-007` (`migration-runner`)
2. **Same-Wave Path Disjointness (`WAVE_PATH_OVERLAP = 0`):** Within any wave $w \in \{0..5\}$, for any two distinct workstreams $u \ne v$, their declared `owned_paths` are strictly disjoint:
   $$\text{owned\_paths}(u) \cap \text{owned\_paths}(v) = \emptyset$$
   No two agents executing in the same wave ever possess write authority over the same file, directory, or root manifest.
3. **Contract-Only Cross-Seam Coupling (`OC-CTR-*`, `OC-REG-*`):** Implementation streams never reach into another stream's internal source tree. Cross-seam interaction occurs solely through frozen Wave 0 `OC-CTR-*` contract packages (`contracts/@objectcore/*`) and capability-checked `OC-REG-*` / `OC-EXT-*` extension points.

---

## 2. Six-Wave Acyclic Work-Stream DAG (`Wave 0`–`Wave 5` & `OC-GATE-000`–`OC-GATE-005`)

All **43 disjoint workstreams** (`7` Wave 0 foundation/contract streams + `36` Wave 1–5 implementation streams) form a strict Directed Acyclic Graph satisfying wave monotonicity ($\forall (u, v) \in E_{\text{ws}},\; \text{wave}(v) \le \text{wave}(u)$) and zero sibling adapter/application cross-imports (`INV-SYS-004`, verified by `verify_dag` Tarjan SCC + Kahn topological sort).

**Dual-Schedule Semantics (`mock_ready_after` vs. `integration_depends_on` / `depends_on`) & Ownership Conventions:**
- **`mock_ready_after` (Mock-Bound Fan-Out Schedule):** For Waves 1–5, `mock_ready_after` lists strictly the upstream Wave 0 `OC-WS-W0-*` contract/harness provider workstreams. Immediately upon `OC-GATE-000` (contract freeze), all `36` Wave 1–5 workstreams (`3`-way Wave 1, `5`-way Wave 2, `5`-way Wave 3, full `15`-way Wave 4, `8`-way Wave 5) unlock concurrently against `contracts/@objectcore/*/harness`.
- **`integration_depends_on` / `depends_on` (Intra-Wave `workspace:*` Integration Sub-Stages):** Encodes full `workspace:*` build/integration edges (`OC-GATE-001`..`OC-GATE-005`), e.g. Wave 4 intra-wave sub-stages (`6 -> 5 -> 4` across `S06` -> `S07` -> `S19` and `S08` -> `S20`/`S21`) where downstream packages link real `workspace:*` upstream builds after mock-bound unit/harness verification passes.
- **Wave 0 Lead-Owner & Multi-Package Granularity:** Wave 0 streams `OC-WS-W0-003`..`007` produce multi-subsystem contract packages (`contracts/@objectcore/*`) under one designated lead `owner_subsystem` for single-owner `workstream.schema.json` conformance. In Waves 1–5, multi-package subsystems assign fine-grained non-overlapping `contracts_produced` and `provides_mocks_for` (`OC-WS-W4-010`..`013` map 1:1 to `OC-CTR-PLAT-001`..`004`; `OC-WS-W2-001` -> `OC-CTR-GRAPH-001`, `003` and `OC-WS-W2-002` -> `OC-CTR-GRAPH-002`; `OC-WS-W1-001` -> `OC-CTR-TCB-001` (`ComputeCanonicalDigest`, `VerifySignature`, `VerifyProofReceipt`), `OC-WS-W1-002` -> `OC-CTR-TCB-001` (`AttenuateCapability`, `VerifyCapability`) + `OC-CTR-TCB-002` (`VerifyQuorumAttestation`), and `OC-WS-W1-003` -> `OC-CTR-TCB-002` (`EvaluateConstitutionalAxioms`, `AdmitSelfImprovement`) plus L0 facade re-export of `OC-CTR-TCB-001`; `OC-WS-W4-002`..`004` partition `agent-ocap`, `agent-mcp`, and `agent-a2a` transport/verb bindings over `OC-CTR-PROTO-001`, `002`).

| Wave | Gate ID | Topological Scope | Workstream IDs (`OC-WS-*`) & Subsystems | Exit Gate Criteria |
|---|---|---|---|---|
| **Wave 0** | `OC-GATE-000` | Monorepo tooling, `turbo boundaries`, 6 frozen `contracts/@objectcore/*` & `contracts/@objectcore/*/harness` packages | [`OC-WS-W0-001`](../registry/workstreams/WS-W0-001.json) (`tooling/*`, `pnpm-workspace.yaml`, `turbo.json`, `package.json`, `S01`), [`OC-WS-W0-002`](../registry/workstreams/WS-W0-002.json) (`tcb-contracts`, `S01`), [`OC-WS-W0-003`](../registry/workstreams/WS-W0-003.json) (`graph-contracts`, `S02`/`S03`), [`OC-WS-W0-004`](../registry/workstreams/WS-W0-004.json) (`ir-contracts`, `S10`/`S11`), [`OC-WS-W0-005`](../registry/workstreams/WS-W0-005.json) (`decision-contracts`, `S04`/`S05`/`S12`–`S14`), [`OC-WS-W0-006`](../registry/workstreams/WS-W0-006.json) (`protocol-contracts`, `S06`–`S08`/`S15`–`S20`), [`OC-WS-W0-007`](../registry/workstreams/WS-W0-007.json) (`company-contracts`, `S09`/`S21`–`S26`) | Contract freeze: all 46 `OC-CTR-*` schemas typecheck, `verify_dag` + `verify_xref` + all 7 `OC-HARNESS-*` self-tests pass |
| **Wave 1** | `OC-GATE-001` | Layer `L0` Immutable TCB (`S01`) | [`OC-WS-W1-001`](../registry/workstreams/WS-W1-001.json) (`crypto-proofs`), [`OC-WS-W1-002`](../registry/workstreams/WS-W1-002.json) (`capability-tokens`), [`OC-WS-W1-003`](../registry/workstreams/WS-W1-003.json) (`tcb-kernel`) | `AXIOM-TCB-01`–`08` & `INV-TCB-001`–`010` formal proofs + `OC-HARNESS-TCB-CONTRACTS` fuzzer green |
| **Wave 2** | `OC-GATE-002` | Layer `L1` Graph, Lattice, FSM, Canonical IR & SPI (`S02`, `S03`, `S10`, `S11`) | [`OC-WS-W2-001`](../registry/workstreams/WS-W2-001.json) (`hypergraph-core`, `S02`), [`OC-WS-W2-002`](../registry/workstreams/WS-W2-002.json) (`lattice-core`, `S02`), [`OC-WS-W2-003`](../registry/workstreams/WS-W2-003.json) (`fsm-engine`, `S03`), [`OC-WS-W2-004`](../registry/workstreams/WS-W2-004.json) (`canonical-ir`, `S10`), [`OC-WS-W2-005`](../registry/workstreams/WS-W2-005.json) (`adapter-spi`, `S11`) | Bi-temporal determinism, BRLC meet totality, FSM static reachability/SCC checks, `IRBundle` codec round-trip & `OC-HARNESS-IR-CONTRACTS` pass |
| **Wave 3** | `OC-GATE-003` | Layer `L2` Proof Compiler, Neuro-Symbolic, Registry, Lifter & Parity (`S04`, `S05`, `S14`, `S12`, `S13`) | [`OC-WS-W3-001`](../registry/workstreams/WS-W3-001.json) (`proof-verifier`, `S04`), [`OC-WS-W3-002`](../registry/workstreams/WS-W3-002.json) (`neuro-symbolic-engine`, `S05`), [`OC-WS-W3-003`](../registry/workstreams/WS-W3-003.json) (`extension-registry`, `S14`), [`OC-WS-W3-004`](../registry/workstreams/WS-W3-004.json) (`migration-lifter`, `S12`), [`OC-WS-W3-005`](../registry/workstreams/WS-W3-005.json) (`migration-parity`, `S13`) | Symbolic veto dominance, 4-phase `L1`–`L4` hot-swap & `L0` rejection, `LiftTraceMap` bijection, 3-plane `MigrationParityCertificate` pass |
| **Wave 4** | `OC-GATE-004` | Layer `L3` Surfaces, Protocols, Memory, DXP/Platform Adapters, Cutover & Governance (`S06`–`S08`, `S15`–`S21`) — peak 15-way parallel fan-out | [`OC-WS-W4-001`](../registry/workstreams/WS-W4-001.json) (`dual-compiler`, `S06`), [`OC-WS-W4-002`](../registry/workstreams/WS-W4-002.json)–[`OC-WS-W4-004`](../registry/workstreams/WS-W4-004.json) (`agent-ocap`, `agent-mcp`, `agent-a2a`, `S07`), [`OC-WS-W4-005`](../registry/workstreams/WS-W4-005.json) (`memory-ledger`, `S08`), [`OC-WS-W4-006`](../registry/workstreams/WS-W4-006.json) (`dxp-sitecore`, `S15`), [`OC-WS-W4-007`](../registry/workstreams/WS-W4-007.json) (`dxp-umbraco`, `S16`), [`OC-WS-W4-008`](../registry/workstreams/WS-W4-008.json) (`dxp-optimizely`, `S17`), [`OC-WS-W4-009`](../registry/workstreams/WS-W4-009.json) (`dxp-generic-web`, `S18`), [`OC-WS-W4-010`](../registry/workstreams/WS-W4-010.json)–[`OC-WS-W4-013`](../registry/workstreams/WS-W4-013.json) (`runtime-vercel-edge`, `runtime-node`, `ui-react`, `ui-web-components`, `S19`), [`OC-WS-W4-014`](../registry/workstreams/WS-W4-014.json) (`edge-strangler`, `S20`), [`OC-WS-W4-015`](../registry/workstreams/WS-W4-015.json) (`company-primitives`, `S21`) | 3-way dual-surface parity, `S15`–`S18` symmetric `ConformanceHarness`, zero `S19` sibling cross-imports, `CutoverFSM` sub-second rollback & `S21` budget/telemetry checks pass |
| **Wave 5** | `OC-GATE-005` | Layer `L4` Mission Control & Autonomous Agentic Company (`S09`, `S22`–`S26`) | [`OC-WS-W5-001`](../registry/workstreams/WS-W5-001.json) (`mission-control`, `S09`), [`OC-WS-W5-002`](../registry/workstreams/WS-W5-002.json)–[`OC-WS-W5-003`](../registry/workstreams/WS-W5-003.json) (`bootstrap-kernel`, `objectcore-web`, `S22`), [`OC-WS-W5-004`](../registry/workstreams/WS-W5-004.json) (`company-engineering`, `S23`), [`OC-WS-W5-005`](../registry/workstreams/WS-W5-005.json) (`company-growth`, `S24`), [`OC-WS-W5-006`](../registry/workstreams/WS-W5-006.json)–[`OC-WS-W5-007`](../registry/workstreams/WS-W5-007.json) (`company-delivery`, `migration-runner`, `S25`), [`OC-WS-W5-008`](../registry/workstreams/WS-W5-008.json) (`self-improvement`, `S26`) | Full E2E integration, Day-1 `GenesisBootSequence`, `AgentActionEnvelope` zero-backdoor proof & `S26` L0 write-DENY verification pass |

---

## 3. Deterministic Mock/Stub Contract Harnesses (`R4.5`, `contracts/@objectcore/*/harness`)

Downstream waves never stall waiting for upstream implementations. Every Wave 0 workstream publishes a deterministic **Mock/Stub Contract Harness** (`OC-HARNESS-*`) co-located inside its frozen contract package (or `tooling/@objectcore/spec-verifier/harness`) covering all 46 `OC-CTR-*` contracts:

| Harness ID | Harness Path | Conformance Mode | Mocked Contracts (`provides_mocks_for`) |
|---|---|---|---|
| `OC-HARNESS-W0-TOOLING` | `tooling/@objectcore/spec-verifier/harness` | `e2e-harness` | Tooling & `turbo boundaries` graph verification (`verify_dag`, `verify_xref`, `verify_naming`) |
| `OC-HARNESS-TCB-CONTRACTS` | `contracts/@objectcore/tcb-contracts/harness` | `property-based-fuzzer` | `OC-CTR-TCB-001`, `OC-CTR-TCB-002` |
| `OC-HARNESS-GRAPH-CONTRACTS` | `contracts/@objectcore/graph-contracts/harness` | `deterministic-stub` | `OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`, `OC-CTR-GRAPH-003`, `OC-CTR-FSM-001`, `OC-CTR-FSM-002` |
| `OC-HARNESS-IR-CONTRACTS` | `contracts/@objectcore/ir-contracts/harness` | `property-based-fuzzer` | `OC-CTR-IR-001`, `OC-CTR-IR-002`, `OC-CTR-SPI-001`, `OC-CTR-SPI-002` |
| `OC-HARNESS-DECISION-CONTRACTS` | `contracts/@objectcore/decision-contracts/harness` | `deterministic-stub` | `OC-CTR-PROOF-001`..`003`, `OC-CTR-DECIDE-001`..`003`, `OC-CTR-EXT-001`..`002`, `OC-CTR-LIFT-001`, `OC-CTR-PARITY-001` |
| `OC-HARNESS-PROTOCOL-CONTRACTS` | `contracts/@objectcore/protocol-contracts/harness` | `replay-snapshot` | `OC-CTR-SURF-001`..`003`, `OC-CTR-PROTO-001`..`002`, `OC-CTR-MEM-001`..`002`, `OC-CTR-DXP-001`..`004`, `OC-CTR-PLAT-001`..`004`, `OC-CTR-CUTOVER-001` |
| `OC-HARNESS-COMPANY-CONTRACTS` | `contracts/@objectcore/company-contracts/harness` | `e2e-harness` | `OC-CTR-GOV-001`, `OC-CTR-CTRL-001`..`003`, `OC-CTR-BOOT-001`, `OC-CTR-ENG-001`, `OC-CTR-EXP-001`, `OC-CTR-DELIV-001`, `OC-CTR-IMP-001` |

**Unblocked Dual-Binding Protocol:**
1. Immediately upon `OC-GATE-000` (contract freeze), agents in Waves 1–5 schedule along `mock_ready_after` (`36`-way post-`OC-GATE-000` concurrency including full `15`-way Wave 4 parallelism) to compile and execute behavioral tests against the upstream `contracts/@objectcore/*/harness` deterministic stub, property-based fuzzer, or replay-snapshot fixtures.
2. Every upstream implementation stream MUST pass its own contract's `OC-HARNESS-*` conformance suite before clearing its `OC-GATE-00{1..4}` gate, guaranteeing Liskov-substitutable equivalence between the Wave 0 mock harness and the Wave $k$ production package.
3. Along `integration_depends_on` (`depends_on`) at intra-wave integration sub-stages and `OC-GATE-00{k}`, downstream consumers re-run their exact test suites with real `workspace:*` upstream implementations bound in place of stubs—requiring zero changes to consumer source code.

---

## 4. Additive-Only Wire & IR Evolution Rules (`E1`–`E4`), `_preservedExtensions` & `contract-codegen` (`R4.7`, `INV-SYS-012`)

Every `OC-CTR-*` contract and `OC-SCHEMA-*` payload enforces strict forward and backward evolution guarantees without breaking live deployments:

1. **Rule E1 — Zero Breaking Field Mutations (`additive_only: true`):** Within any major version `M`, existing required or optional fields in a contract struct may NEVER be deleted, renamed, re-typed incompatibly, or reordered in canonical `OC-CANON-JSON-v1` / `OC-CANON-CBOR-v1` serialization.
2. **Rule E2 — Optional-With-Default Additions & Canonical Default-Elision:** Any newly introduced field within major version `M` MUST specify `"required": false` with an explicit schema-declared `"default"` value (`{}`, `[]`, `null`, etc.) so older readers and writers remain mutually valid. Under `OC-CANON-JSON-v1` / `OC-CANON-CBOR-v1`, `required: false` fields equal to their schema-declared `"default"` (including empty `_preservedExtensions: {}`) are canonically elided prior to computing `ComputeCanonicalDigest` (or tracked via `"__oc_codec_v"` during `Codec` upgrades), preserving bit-identical hashes across versions.
3. **Rule E3 — Open Discriminants, Unknown-Variant Preservation & Direct Materialization of `_preservedExtensions` / `unknown_*` (`unknown_preservation: true`):**
   Open string-tagged variant fields (e.g., `node_kind`, `edge_kind`, `kind`) MUST enforce **unknown-variant preservation** verbatim across serialization, relay, and hashing boundaries (never normalizing an unrecognized variant string to a generic `"UNKNOWN"` token), and all **`41` `extensible: true` structs** directly materialize their forward-compatible extension bag in `TypeDef.fields` (zero implicit codegen-only fields):
   - **`C02`–`C09` Direct Materialization (`15` structs):** `HyperNode`, `HyperEdge`, `SpeculativeBranch`, `StatechartSpec`, `TransitionReceipt`, `VerifiableArtifactIR`, `EdgeRenderEnvelope`, `ProofBundle`, `StructuralCausalModel`, `RankedDecisionDirective`, `HumanExperienceIR`, `AgentSurfaceIR`, `DeterministicResponseEnvelope`, `MemoryEnvelopeRef`, and `ApprovalDossier` explicitly materialize `"_preservedExtensions": { "type": "S02::CanonicalMap", "required": false, "default": {} }`.
   - **`C10` Zero-Dependency Stash (`11` structs, `IRUnknownFieldBag`):** Because `S10` (`C10`) has `dependencies: []`, `IRBundle` and `IRBehavioralTraceBundle` materialize `"unknown_extensions": { "type": "[[S10::IRUnknownFieldBag]]", "required": true }` (defaulting to `{}`) alongside `"UnknownType"` in `IRFieldType`, using `"__oc_codec_v"` ([Spec 10 §2.3](10-unified-dxp-migration-engine.md)), while `C10`'s `9` inner domain structs (`IRSchema`, `IREntity`, `IRCompositionNode`, `IRExperiencePolicy`, `IRWorkflow`, `IRRouteTable`, `IRAsset`, `IRIdentityPolicy`, `IRSideEffect`) materialize `"unknown_fields": { "type": "[[S10::IRUnknownFieldBag]]", "required": true }`.
   - **`C11`–`C14` & `C19`–`C22` Direct Materialization (`15` structs):** All `15` remaining `extensible: true` structs directly materialize `"_preservedExtensions": { "type": "...", "required": false, "default": {} }` while respecting every acyclic layer/non-`S02` boundary:
     - `C12::LiftTraceMap`, `C13::MigrationParityCertificate`, `C22::{GenesisBootSequence, AgentActionEnvelope}` $\to$ `"S02::CanonicalMap"`
     - `C14::ExtensionManifest`, `C19::{EdgeHttpRequestEnvelope, NodeWorkerHostConfig, ReactSlotBindingMap, CustomElementSlotDefinition}`, `C20::CutoverSessionState` (preserving `S20` zero-`S02` boundary!), `C21::{ConstitutionalPolicyContract, AutonomyBudget, ApprovalRequest, OutcomeTelemetryEvent}` $\to$ `"[[S01::PreservedExtensionBag]]"`
     - `C11::ConnectionSpec` (`S11` depends strictly on `S10`) $\to$ `"[[S10::IRUnknownFieldBag]]"`
4. **Rule E4 — Major Epoch Coexistence & Codec Gate (`codec_required_on_major: true`):** Any non-additive structural change MUST increment `SemVer.major` ($V_n \to V_{n+1}$) and is unconditionally rejected unless paired with a certified bidirectional `Codec<V_n, V_{n+1}>` (`[[S14::CodecDescriptor]]` with `bidirectional == true` and verified `roundtrip_proof_digest`).
5. **`tooling/@objectcore/contract-codegen` Enforcement Rules:** At Wave 0 (`OC-WS-W0-001`) and CI (`verify-contracts`), `contract-codegen` compiles `registry/contracts/C01..C26` into typed `contracts/@objectcore/*` TypeScript DTOs and enforces: (a) every `extensible: true` struct materializes `_preservedExtensions` or `unknown_*` in `TypeDef.fields` (fail-closed build error if omitted); (b) every `required: false` field carries an explicit schema `"default"`; and (c) generated `ComputeCanonicalDigest` serializers apply canonical default-elision and verbatim open-variant preservation prior to hashing.

---

## 5. Algebraic `(major, minor, cap_vec)` Version × Capability Negotiation (`R4.7`)

Compatibility between any evolving module/extension $P_A = (\text{maj}_A, \text{min}_A, \text{cap\_vec}_A)$ and host/peer contract $P_B = (\text{maj}_B, \text{min}_B, \text{cap\_vec}_B)$ under an attenuated Layer-0 `[[S01::CapabilityToken]]` lease $T_{\text{lease}}$ is governed by a pure algebraic **version × capability meet** evaluated by `[[S14::CheckExtensionCompatibility]]` (returning `[[S14::CompatibilityMeetResult]]`) and enforced at session boundary by `S07` `OC-CTR-PROTO-001` (`NegotiateSession`):

$$\text{Negotiate}(P_A, P_B, T_{\text{lease}}) = \bigl(V_{\text{eff}},\; C_{\text{eff}}\bigr)$$

1. **Version Lattice Component ($V_{\text{eff}}$):**
   - If $\text{maj}_A = \text{maj}_B$: by additive Rules E1–E2, the pair negotiates cleanly at $V_{\text{eff}} = (\text{maj}_A, \min(\text{min}_A, \text{min}_B))$ (`requires_codec = false`).
   - If $\text{maj}_A \ne \text{maj}_B$: `CheckExtensionCompatibility` sets `requires_codec = true` and requires an active bidirectional `[[S14::CodecDescriptor]]` bridging $\min(\text{maj}_A, \text{maj}_B) \leftrightarrow \max(\text{maj}_A, \text{maj}_B)$; otherwise it fails closed with `E_EXT_CODEC_REQUIRED_ON_MAJOR` or `E_EXT_COMPATIBILITY_INCOMPATIBLE`.
2. **Capability Vector Meet ($C_{\text{eff}}$):**
   $$C_{\text{eff}} = \text{cap\_vec}_A \cap \text{cap\_vec}_B \cap \text{allowed\_actions}(T_{\text{lease}})$$
   Every member of $C_{\text{eff}}$ is verified against $T_{\text{lease}}$ via `[[S01::VerifyCapability]]`. An evolvable module or extension upgrade can **only attenuate** capabilities within its parent lease—any proposal requesting $\text{cap\_vec}_{\text{new}} \nsubseteq \text{allowed\_actions}(T_{\text{lease}})$ is rejected (`E_TCB_CAPABILITY_CEILING_EXCEEDED` / `E_EXT_COMPATIBILITY_INCOMPATIBLE`) unless escalated through `[[S21::CreateApprovalRequest]]` and signed by an `M-of-N` `HUMAN_ROOT` `[[S01::QuorumAttestation]]` in `S09` `SignOffFSM`.

---

## 6. Bidirectional `Codec<V_n, V_{n+1}>` Round-Trip & Invariant Preservation Laws (`S10`, `S14`)

Whenever a major epoch transition ($V_n \to V_{n+1}$) occurs, `S10` (`[[S10::UpgradeIRBundle]]`, `[[S10::DowngradeIRBundle]]`, `[[S10::VerifyCodecRoundTrip]]`) and `S14` (`[[S14::CodecDescriptor]]`) enforce three formal laws verified prior to admission:

1. **Law C1 — Canonical Round-Trip Identity (`INV-IR-002`):**
   $$\forall x \in V_n,\quad \text{Downgrade}_{n+1 \to n}\bigl(\text{Upgrade}_{n \to n+1}(x)\bigr) =_{\text{canon}} x$$
   Bit-identical canonical equality under `OC-CANON-CBOR-v1` / `OC-CANON-JSON-v1` ensures zero silent schema drift across upgrades. Canonical encoding elides `required: false` fields equal to their schema-declared `"default"` (including empty `_preservedExtensions: {}`) prior to digesting, OR `Codec` tracks upgrade-synthesized defaults under `"__oc_codec_v"` metadata so `Downgrade(Upgrade(x))` yields bit-identical canonical bytes, while unrecognized open-variant strings remain verbatim.
2. **Law C2 — Backward Stash Fidelity (`_preservedExtensions` / `"__oc_codec_v"`):**
   $$\forall y \in V_{n+1},\quad \text{Upgrade}_{n \to n+1}\bigl(\text{Downgrade}_{n+1 \to n}(y)\bigr) =_{\text{canon}} y$$
   Fields introduced in $V_{n+1}$ that lack native slots in $V_n$ are stashed losslessly in `unknown_extensions` under the reserved `"__oc_codec_v"` prefix (or `_preservedExtensions`), unless explicitly annotated as lossy-downcast (any undeclared loss raises `E_IR_CODEC_ROUNDTRIP_LOSS`).
3. **Law C3 — TCB & Symbolic Invariant Preservation:**
   $$\forall x \in V_n,\quad \text{TCB\_Invariants}(x) \implies \text{TCB\_Invariants}\bigl(\text{Upgrade}_{n \to n+1}(x)\bigr)$$
   Verified by an attached `[[S04::ProofBundle]]` (`MIGRATION_CODEC` / `OC-PROOF-MIGRATION-CODEC`) checked via `[[S04::VerifyProofBundle]]` before `[[S14::RegisterExtension]]` admits the new major epoch.

---

## 7. Five `OC-REG-*` Extension Registries (`S14`) & 4-Phase Epoch-Draining Hot-Swap Isolated from `L0` (`S01`)

`S14` (`OC-EXTENSION-REGISTRY`, Layer `L2`) exposes `OC-CTR-EXT-001` and `OC-CTR-EXT-002` ([Spec 05 §4–5](05-neuro-symbolic-decision-autonomy.md)) across all **five canonical `OC-REG-*` extension registries** (`[[S14::ExtensionFamily]]`):

1. `OC-REG-DXP-ADAPTER` (owned by `S14`, binding `S11` `OC-EXT-SPI-ADAPTER` equal-class DXP adapters `S15`–`S18`)
2. `OC-REG-SURFACE-COMPILER` (dual-surface emitters for `S06`)
3. `OC-REG-PROOF-RULE` (pure bounded-step domain proof rules for `S04`)
4. `OC-REG-CAUSAL-EVAL` (seed-deterministic counterfactual uplift evaluators for `S05`)
5. `OC-REG-PROTOCOL-TRANSPORT` (protocol transport bindings for `S07` `OCAP` / `MCP` / `A2A`)

### 7.1 Four-Phase Epoch-Draining Hot-Swap Protocol (`OC-CTR-EXT-002`)

Live upgrades across Layers `L1`–`L4` execute without tearing in-flight sessions or violating determinism via `[[S14::BeginEpochHotSwap]]`, `[[S14::AdvanceHotSwapPhase]]`, and `[[S14::RollbackHotSwap]]` (`[[S14::HotSwapPhase]]`, `[[S14::HotSwapState]]`):

1. **`PHASE_1_PREPARE_SHADOW`:** Validates `[[S01::AdmissionReceipt]]` from `[[S01::AdmitSelfImprovement]]` (`E_EXT_ADMISSION_REQUIRED`), verifies `[[S04::VerifyProofBundle]]`, warms the candidate epoch in shadow isolation (`shadow_health_passed == true`, else `E_EXT_SHADOW_WARMUP_FAILED`), and emits `OC-EVT-EXT-HOTSWAP-STARTED`.
2. **`PHASE_2_DUAL_EPOCH_DRAIN`:** Routes all new requests to the candidate epoch while existing sessions finish cleanly against their pinned `old_epoch_id` until `observed_in_flight_old_epoch == 0` within `drain_deadline_utc_ms` (timeout or failure raises `E_EXT_DRAIN_TIMEOUT` and triggers `RollbackHotSwap`).
3. **`PHASE_3_ATOMIC_CUTOVER`:** Once old-epoch in-flight count reaches zero, atomically promotes `candidate_epoch_id` to active in `ResolveActiveExtension` (`INV-EXT-006`).
4. **`PHASE_4_RETIRE_OLD` (or `ROLLED_BACK`):** Retires the drained prior epoch cleanly (emitting `OC-EVT-EXT-HOTSWAP-PHASE-ADVANCED`) or executes deterministic pre-retirement rollback (`OC-EVT-EXT-HOTSWAP-ROLLED-BACK`).

### 7.2 Unconditional Layer-0 TCB Isolation (`INV-SYS-001`, `INV-EXT-001`)

`S01` (`OC-TCB-KERNEL`, `tcb_ring: "L0-immutable-tcb"`, `hot_swappable: false`) is strictly unreachable by dynamic extension registration, epoch hot-swap, or autonomous agent writes:
- `RegisterExtension` and `DeprecateExtension` targeting `target_layer == 0` or `target_ring == "L0-immutable-tcb"` fail unconditionally with `E_EXT_L0_IMMUTABLE_REJECTED`.
- `BeginEpochHotSwap` and `AdvanceHotSwapPhase` targeting Layer `L0` fail unconditionally with `E_EXT_L0_HOTSWAP_FORBIDDEN`.
- Direct autonomous writes targeting Layer `L0` fail unconditionally in `S01` (`[[S01::AdmitSelfImprovement]]`) with `E_TCB_L0_WRITE_DENIED` (`AXIOM-TCB-01`). Layer-0 evolution occurs exclusively offline via formal machine-checked specification proofs and `M-of-N` `HUMAN_ROOT` `[[S01::QuorumAttestation]]` (`upgrade_mode: "offline-quorum-attestation"`).
