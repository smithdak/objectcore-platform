# objectcore.ai — System Architecture Specification

> **Category-Defining, Graph-Native, State-Machine-Governed Meta-Experience OS and Autonomous Agentic Company** — designed from first principles for `objectcore.ai` (`@objectcore/*`), built by agents for agents first.

This repository is a **specification-only production execution blueprint** (zero implementation code; zero third-party CMS/DXP runtime foundations; TanStack pure-core + micro-adapter and Vercel `pnpm` + Turborepo + `turbo boundaries` used strictly as monorepo structural baselines).

---

## 1. Executive Architecture Overview & Dual-Representation Model

`objectcore.ai` eliminates the false divide between content repositories, personalization engines, runtime delivery layers, verification tooling, and company operations. Every entity, relationship, policy, claim, proof, and organizational decision executes over one unified substrate governed by an immutable Layer-0 Trusted Computing Base (`S01`).

To guarantee **massive multi-agent parallelizability (`R4`)** and **automated formal verifiability**, this blueprint uses a **Dual-Representation Specification Model**:

1. **Authoritative Narrative & Formal Specifications (`README.md`, [`spec/00`](spec/00-system-axioms-and-topology.md)–[`spec/13`](spec/13-target-monorepo-blueprint.md), [`verification/*.md`](verification/automated-checks-spec.md)):**
   Human- and agent-polished architectural specifications detailing algebraic data models, formal statecharts, cryptographic protocols, named invariants, and operational semantics.
2. **Machine-Validated Sharded Registries (`registry/**/*.json`):**
   Strict JSON Schema Draft 2020-12 validated manifests sharded per subsystem ([`S01`](registry/subsystems/S01-tcb-kernel.json)–[`S26`](registry/subsystems/S26-self-improvement.json)), per contract group ([`C01`](registry/contracts/C01-tcb-contracts.json)–[`C26`](registry/contracts/C26-self-improvement-contracts.json)), per work-stream ([`registry/workstreams/`](registry/workstreams/), 43 disjoint manifests `WS-W0-001.json`–`WS-W5-008.json`), and global canonical glossary ([`registry/glossary/terms.json`](registry/glossary/terms.json)).

---

## 2. Category-Defining Thesis (Why ObjectCore Supersedes Legacy CMS/DXP)

| Legacy CMS / DXP Assumption | `objectcore.ai` First-Principles Breakthrough | Primary Subsystems |
|---|---|---|
| Flat page trees and mutable localization clones with silent overwrite races | **Bi-Temporal Hypergraph + 4D `Brand × Region × Locale × Channel` (`BRLC`) Product Lattice** with append-only `(tx_time, valid_time)` assertions, $O(1)$ Copy-on-Write speculative branching, and fail-closed semantic conflict resolution | [`S02`](spec/02-bitemporal-hypergraph-lattice.md) |
| Ad-hoc status flags, imperative hooks, and unverified webhook triggers | **Formal Executable Hierarchical/Orthogonal Statecharts** statically verified for reachability, deadlock-freedom, and Tarjan-SCC livelock-freedom, gated by `S01`-verified cryptographic `ProofCarryingGuard`s and hash-chained ledgers | [`S01`](spec/01-tcb-kernel-and-trust-model.md), [`S03`](spec/03-executable-state-machines.md) |
| Opaque heuristic personalization and unbounded black-box agent loops | **Neuro-Symbolic Decision Engine** where deterministic Datalog/SMT symbolic invariants strictly veto causal/contextual uplift under calibrated `A0`–`A4` autonomy controls and bounded institutional memory | [`S05`](spec/05-neuro-symbolic-decision-autonomy.md), [`S08`](spec/08-bounded-institutional-memory.md) |
| Post-deploy manual QA, ungrounded marketing copy, and drift-prone edge caches | **Verification-as-Compiler-Proof** emitting Merkle-committed `ProofReceipt`s and `ProofBundle`s for design tokens, WCAG accessibility, evidence-bound claims, and Point-of-Presence edge render attestation | [`S04`](spec/04-verification-as-proof-compiler.md) |
| Human-only HTML portals with bolted-on REST/GraphQL scrapers | **Single-Source Dual-Surface Compilation** compiling one `(TxSnapshot, LatticeCoord)` into parity-proven `HumanExperienceIR` and deterministic `AgentSurfaceIR` served natively via `OCAP`, MCP, and A2A | [`S06`](spec/06-dual-surface-compiler.md), [`S07`](spec/07-native-agent-protocols.md), [`S19`](spec/10-unified-dxp-migration-engine.md) |
| Vendor-coupled migration rewrites and human-heavy static org charts | **Equal-Class Canonical Migration IR (`S10`–`S20`) + Day-1 Autonomous Agentic Company (`S21`–`S26`)** operating `objectcore.ai` on ObjectCore itself with zero shadow backdoors and 4-phase epoch hot-swaps | [`S10`–`S18`, `S20`](spec/10-unified-dxp-migration-engine.md), [`S21`–`S26`](spec/11-autonomous-agentic-company.md) |

---

## 3. Strictly Acyclic L0–L4 Layer Map (`S01`–`S26`)

Dependencies are strictly downward and potential-descending ($\Phi(v) < \Phi(u)$ in [System Axioms & Topology](spec/00-system-axioms-and-topology.md)), with zero cycles, zero sibling L3 adapter cross-imports, and zero sibling L4 application cross-imports:

```text
  L0 (Immutable TCB)     S01 (OC-TCB-KERNEL)
                           │
  L1 (Formal Core & IR)  S02 (OC-HYPERGRAPH) ──▶ S03 (OC-FSM-ENGINE)      S10 (OC-INGEST-IR) ──▶ S11 (OC-ADAPTER-SPI)
                           │                                                │
  L2 (Engines & Provers) S04 (Proof), S05 (Neuro-Symbolic), S14 (ExtReg), S12 (Lifter), S13 (ParityProver)
                           │
  L3 (Surfaces, Adapters S06 (DualSurf), S07 (AgentProto), S08 (Memory), S15..S18 (Equal DXP Adapters),
      & Gov Primitives)  S19 (Platform/UI Adapters), S20 (Cutover), S21 (TCB Governance)
                           │
  L4 (Apps & Company)    S09 (Mission Control), S22 (Dogfood), S23 (Eng), S24 (Growth), S25 (Delivery), S26 (Self-Improve)
```

> **Milestone Status:** Complete specifications (`spec/00`–`spec/13`, `verification/*.md`) and validated manifests (`S01`–`S26`, `C01`–`C26`, `WS-W0-001`–`WS-W5-008`, `terms.json`) are delivered across Milestones `M1`–`M5`.

| ID | Code | Layer | Target Packages (`@objectcore/*`) | Dependencies | Pinned Exported Contracts & Extension Ports | Milestone |
|---|---|---|---|---|---|---|
| [`S01`](registry/subsystems/S01-tcb-kernel.json) | `OC-TCB-KERNEL` | `L0` | `packages/@objectcore/tcb-kernel`, `packages/@objectcore/crypto-proofs`, `packages/@objectcore/capability-tokens` | `[]` | `OC-CTR-TCB-001`, `OC-CTR-TCB-002` | `M1` |
| [`S02`](registry/subsystems/S02-hypergraph-lattice.json) | `OC-HYPERGRAPH` | `L1` | `packages/@objectcore/hypergraph-core`, `packages/@objectcore/lattice-core` | `S01` | `OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`, `OC-CTR-GRAPH-003` | `M1` |
| [`S03`](registry/subsystems/S03-executable-state-machines.json) | `OC-FSM-ENGINE` | `L1` | `packages/@objectcore/fsm-engine` | `S01`, `S02` | `OC-CTR-FSM-001`, `OC-CTR-FSM-002`, `OC-EXT-FSM-CUSTOM-GUARD` | `M1` |
| [`S10`](registry/subsystems/S10-ingest-ir.json) | `OC-INGEST-IR` | `L1` | `packages/@objectcore/canonical-ir` | `[]` | `OC-CTR-IR-001`, `OC-CTR-IR-002`, `OC-EXT-IR-CODEC` | `M3` |
| [`S11`](registry/subsystems/S11-adapter-spi.json) | `OC-ADAPTER-SPI` | `L1` | `packages/@objectcore/adapter-spi` | `S10` | `OC-CTR-SPI-001`, `OC-CTR-SPI-002` (port `OC-EXT-SPI-ADAPTER` $\to$ `S14` `OC-REG-DXP-ADAPTER`) | `M3` |
| [`S04`](registry/subsystems/S04-proof-compiler.json) | `OC-PROOF-COMPILER` | `L2` | `packages/@objectcore/proof-verifier` | `S01`, `S02` | `OC-CTR-PROOF-001`, `OC-CTR-PROOF-002`, `OC-CTR-PROOF-003`, `OC-REG-PROOF-RULE` | `M2` |
| [`S05`](registry/subsystems/S05-neuro-symbolic.json) | `OC-NEURO-SYMBOLIC` | `L2` | `packages/@objectcore/neuro-symbolic-engine` | `S01`, `S02` | `OC-CTR-DECIDE-001`, `OC-CTR-DECIDE-002`, `OC-CTR-DECIDE-003`, `OC-REG-CAUSAL-EVAL` | `M2` |
| [`S14`](registry/subsystems/S14-extension-registry.json) | `OC-EXTENSION-REGISTRY` | `L2` | `packages/@objectcore/extension-registry` | `S01`, `S04` | `OC-CTR-EXT-001`, `OC-CTR-EXT-002`, `OC-REG-DXP-ADAPTER` (hosts `OC-REG-*` family) | `M2` |
| [`S12`](registry/subsystems/S12-lifter-engine.json) | `OC-LIFTER-ENGINE` | `L2` | `packages/@objectcore/migration-lifter` | `S01`, `S02`, `S03`, `S05`, `S10` | `OC-CTR-LIFT-001` | `M3` |
| [`S13`](registry/subsystems/S13-parity-prover.json) | `OC-PARITY-PROVER` | `L2` | `packages/@objectcore/migration-parity` | `S01`, `S02`, `S04`, `S10`, `S12` | `OC-CTR-PARITY-001` | `M3` |
| [`S06`](registry/subsystems/S06-dual-surface.json) | `OC-DUAL-SURFACE` | `L3` | `packages/@objectcore/dual-compiler` | `S01`, `S02`, `S04`, `S05`, `S14` | `OC-CTR-SURF-001`, `OC-CTR-SURF-002`, `OC-CTR-SURF-003`, `OC-REG-SURFACE-COMPILER` | `M2` |
| [`S07`](registry/subsystems/S07-agent-protocol.json) | `OC-AGENT-PROTOCOL` | `L3` | `protocols/@objectcore/agent-ocap`, `protocols/@objectcore/agent-mcp`, `protocols/@objectcore/agent-a2a` | `S01`, `S02`, `S03`, `S06`, `S14` | `OC-CTR-PROTO-001`, `OC-CTR-PROTO-002`, `OC-REG-PROTOCOL-TRANSPORT` | `M2` |
| [`S08`](registry/subsystems/S08-institutional-memory.json) | `OC-INSTITUTIONAL-MEMORY` | `L3` | `packages/@objectcore/memory-ledger` | `S01`, `S02`, `S03`, `S05` | `OC-CTR-MEM-001`, `OC-CTR-MEM-002` | `M2` |
| [`S15`](registry/subsystems/S15-adapter-sitecore.json) | `OC-ADAPTER-SITECORE` | `L3` | `adapters/@objectcore/dxp-sitecore` | `S10`, `S11`, `S14` | `OC-CTR-DXP-001` | `M3` |
| [`S16`](registry/subsystems/S16-adapter-umbraco.json) | `OC-ADAPTER-UMBRACO` | `L3` | `adapters/@objectcore/dxp-umbraco` | `S10`, `S11`, `S14` | `OC-CTR-DXP-002` | `M3` |
| [`S17`](registry/subsystems/S17-adapter-optimizely.json) | `OC-ADAPTER-OPTIMIZELY` | `L3` | `adapters/@objectcore/dxp-optimizely` | `S10`, `S11`, `S14` | `OC-CTR-DXP-003` | `M3` |
| [`S18`](registry/subsystems/S18-adapter-generic-dxp.json) | `OC-ADAPTER-GENERIC-DXP` | `L3` | `adapters/@objectcore/dxp-generic-web` | `S10`, `S11`, `S14` | `OC-CTR-DXP-004` | `M3` |
| [`S19`](registry/subsystems/S19-platform-adapters.json) | `OC-PLATFORM-ADAPTERS` | `L3` | `adapters/@objectcore/runtime-vercel-edge`, `adapters/@objectcore/runtime-node`, `adapters/@objectcore/ui-react`, `adapters/@objectcore/ui-web-components` | `S01`, `S06`, `S07`, `S14` | `OC-CTR-PLAT-001`, `OC-CTR-PLAT-002`, `OC-CTR-PLAT-003`, `OC-CTR-PLAT-004` | `M3` |
| [`S20`](registry/subsystems/S20-cutover-orchestrator.json) | `OC-CUTOVER-ORCHESTRATOR` | `L3` | `protocols/@objectcore/edge-strangler` | `S01`, `S03`, `S08`, `S10`, `S11`, `S13` | `OC-CTR-CUTOVER-001` | `M3` |
| [`S21`](registry/subsystems/S21-tcb-governance.json) | `OC-TCB-GOVERNANCE` | `L3` | `packages/@objectcore/company-primitives` | `S01`, `S03`, `S04`, `S08` | `OC-CTR-GOV-001` | `M4` |
| [`S09`](registry/subsystems/S09-mission-control.json) | `OC-MISSION-CONTROL` | `L4` | `apps/@objectcore/mission-control` | `S01`, `S02`, `S03`, `S04`, `S05`, `S06`, `S08`, `S21` | `OC-CTR-CTRL-001`, `OC-CTR-CTRL-002`, `OC-CTR-CTRL-003` | `M2` |
| [`S22`](registry/subsystems/S22-bootstrap-dogfood.json) | `OC-BOOTSTRAP-DOGFOOD` | `L4` | `apps/@objectcore/objectcore-web`, `apps/@objectcore/bootstrap-kernel` | `S01`, `S02`, `S04`, `S06`, `S07`, `S14`, `S21` | `OC-CTR-BOOT-001` | `M4` |
| [`S23`](registry/subsystems/S23-team-engineering.json) | `OC-TEAM-ENGINEERING` | `L4` | `apps/@objectcore/company-engineering` | `S01`, `S02`, `S03`, `S04`, `S05`, `S07`, `S08`, `S21` | `OC-CTR-ENG-001` | `M4` |
| [`S24`](registry/subsystems/S24-team-experience.json) | `OC-TEAM-EXPERIENCE` | `L4` | `apps/@objectcore/company-growth` | `S01`, `S02`, `S03`, `S04`, `S05`, `S06`, `S07`, `S08`, `S21` | `OC-CTR-EXP-001` | `M4` |
| [`S25`](registry/subsystems/S25-team-delivery.json) | `OC-TEAM-DELIVERY` | `L4` | `apps/@objectcore/company-delivery`, `apps/@objectcore/migration-runner` | `S01`, `S02`, `S03`, `S04`, `S05`, `S07`, `S08`, `S10`, `S11`, `S12`, `S13`, `S14`, `S20`, `S21` | `OC-CTR-DELIV-001` | `M4` |
| [`S26`](registry/subsystems/S26-self-improvement.json) | `OC-SELF-IMPROVEMENT` | `L4` | `apps/@objectcore/self-improvement` | `S01`, `S02`, `S03`, `S04`, `S05`, `S07`, `S08`, `S21` | `OC-CTR-IMP-001` | `M4` |

---

## 4. Repository Reading Guide (`spec/00`–`13`, `registry/*`, `verification/*`)

### 4.1 Normative Specifications (`spec/00`–`spec/13`)

- **Topology & First Principles:** [System Axioms & Topology](spec/00-system-axioms-and-topology.md)
- **M1 Core Foundations (`S01`–`S03`):**
  - [`spec/01`: TCB Kernel & Trust Model](spec/01-tcb-kernel-and-trust-model.md)
  - [`spec/02`: Bi-Temporal Hypergraph & 4D BRLC Lattice](spec/02-bitemporal-hypergraph-lattice.md)
  - [`spec/03`: Executable State Machines & Proof-Carrying Guards](spec/03-executable-state-machines.md)
- **M2 Meta-OS L2–L4 Subsystems (`S04`–`S09`, `S14`):**
  - [`spec/04`: Verification-as-Proof Compiler](spec/04-verification-as-proof-compiler.md)
  - [`spec/05`: Neuro-Symbolic Decisioning, Autonomy & `S14` Extension Registry](spec/05-neuro-symbolic-decision-autonomy.md)
  - [`spec/06`: Single-Source Dual-Surface Compiler](spec/06-dual-surface-compiler.md)
  - [`spec/07`: Native Agent Protocols (`OCAP` / MCP / A2A)](spec/07-native-agent-protocols.md)
  - [`spec/08`: Bounded Institutional Memory & Poison Quarantine](spec/08-bounded-institutional-memory.md)
  - [`spec/09`: Human Mission Control Surface](spec/09-human-mission-control.md)
- **M3 Unified Autonomous DXP Migration Engine (`S10`–`S13`, `S15`–`S20`):**
  - [`spec/10`: Canonical IR, Equal-Class DXP Adapters, Lifting, Parity Certs, `S19` Micro-Adapters & Strangler Cutover](spec/10-unified-dxp-migration-engine.md)
- **M4 Autonomous Agentic Company (`S21`–`S26`):**
  - [`spec/11`: Constitutional Governance, Day-1 Dogfooding, Eng/Growth/Delivery Teams & Self-Improvement](spec/11-autonomous-agentic-company.md)
- **M5 Parallel Build DAG, Evolution & Monorepo Blueprint (`R4`, `R5`):**
  - [`spec/12`: Multi-Agent Parallel Build DAG, Evolution & Hot-Swap Architecture](spec/12-parallel-build-and-evolution.md)
  - [`spec/13`: Target `@objectcore/*` Monorepo & `turbo boundaries` Blueprint](spec/13-target-monorepo-blueprint.md)

### 4.2 Machine-Validated Registries & Verification Specifications

- **JSON Schemas (Draft 2020-12):** [`subsystem.schema.json`](registry/schemas/subsystem.schema.json), [`contract.schema.json`](registry/schemas/contract.schema.json), [`workstream.schema.json`](registry/schemas/workstream.schema.json), [`glossary.schema.json`](registry/schemas/glossary.schema.json)
- **Subsystem Manifests (`S01`–`S26`):** [`S01`](registry/subsystems/S01-tcb-kernel.json), [`S02`](registry/subsystems/S02-hypergraph-lattice.json), [`S03`](registry/subsystems/S03-executable-state-machines.json), [`S04`](registry/subsystems/S04-proof-compiler.json), [`S05`](registry/subsystems/S05-neuro-symbolic.json), [`S06`](registry/subsystems/S06-dual-surface.json), [`S07`](registry/subsystems/S07-agent-protocol.json), [`S08`](registry/subsystems/S08-institutional-memory.json), [`S09`](registry/subsystems/S09-mission-control.json), [`S10`](registry/subsystems/S10-ingest-ir.json), [`S11`](registry/subsystems/S11-adapter-spi.json), [`S12`](registry/subsystems/S12-lifter-engine.json), [`S13`](registry/subsystems/S13-parity-prover.json), [`S14`](registry/subsystems/S14-extension-registry.json), [`S15`](registry/subsystems/S15-adapter-sitecore.json), [`S16`](registry/subsystems/S16-adapter-umbraco.json), [`S17`](registry/subsystems/S17-adapter-optimizely.json), [`S18`](registry/subsystems/S18-adapter-generic-dxp.json), [`S19`](registry/subsystems/S19-platform-adapters.json), [`S20`](registry/subsystems/S20-cutover-orchestrator.json), [`S21`](registry/subsystems/S21-tcb-governance.json), [`S22`](registry/subsystems/S22-bootstrap-dogfood.json), [`S23`](registry/subsystems/S23-team-engineering.json), [`S24`](registry/subsystems/S24-team-experience.json), [`S25`](registry/subsystems/S25-team-delivery.json), [`S26`](registry/subsystems/S26-self-improvement.json)
- **Contract Manifests (`C01`–`C26`):** [`C01`](registry/contracts/C01-tcb-contracts.json), [`C02`](registry/contracts/C02-hypergraph-contracts.json), [`C03`](registry/contracts/C03-fsm-contracts.json), [`C04`](registry/contracts/C04-proof-contracts.json), [`C05`](registry/contracts/C05-decision-contracts.json), [`C06`](registry/contracts/C06-surface-contracts.json), [`C07`](registry/contracts/C07-protocol-contracts.json), [`C08`](registry/contracts/C08-memory-contracts.json), [`C09`](registry/contracts/C09-control-contracts.json), [`C10`](registry/contracts/C10-ir-contracts.json), [`C11`](registry/contracts/C11-spi-contracts.json), [`C12`](registry/contracts/C12-lifter-contracts.json), [`C13`](registry/contracts/C13-parity-contracts.json), [`C14`](registry/contracts/C14-extension-contracts.json), [`C15`](registry/contracts/C15-sitecore-contracts.json), [`C16`](registry/contracts/C16-umbraco-contracts.json), [`C17`](registry/contracts/C17-optimizely-contracts.json), [`C18`](registry/contracts/C18-generic-dxp-contracts.json), [`C19`](registry/contracts/C19-platform-contracts.json), [`C20`](registry/contracts/C20-cutover-contracts.json), [`C21`](registry/contracts/C21-governance-contracts.json), [`C22`](registry/contracts/C22-bootstrap-contracts.json), [`C23`](registry/contracts/C23-engineering-contracts.json), [`C24`](registry/contracts/C24-experience-contracts.json), [`C25`](registry/contracts/C25-delivery-contracts.json), [`C26`](registry/contracts/C26-self-improvement-contracts.json)
- **Work-Stream DAG & Glossary:** [`registry/workstreams/`](registry/workstreams/) (`43` sharded manifests [`WS-W0-001.json`](registry/workstreams/WS-W0-001.json)–[`WS-W5-008.json`](registry/workstreams/WS-W5-008.json)) and [`registry/glossary/terms.json`](registry/glossary/terms.json)
- **Verification & Judge Specifications:** [`verification/automated-checks-spec.md`](verification/automated-checks-spec.md) and [`verification/judge-review-rubric.md`](verification/judge-review-rubric.md)

---

## 5. Complete `R1`–`R5` Traceability Matrix

| Req ID | Requirement Domain | Owning Subsystems | Spec Document(s) | Contract Groups & Pinned Contracts (`OC-CTR-*`) | Work-Stream Waves | Verification Gate |
|---|---|---|---|---|---|---|
| `R1` / `R1.1` | Bi-temporal hypergraph, 4D BRLC lattice, CoW branches, semantic merge | `S02` | [`spec/02`](spec/02-bitemporal-hypergraph-lattice.md) | [`C02`](registry/contracts/C02-hypergraph-contracts.json): `OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`, `OC-CTR-GRAPH-003` | Wave 0, Wave 2 (`OC-GATE-002`) | `D1.1` + `verify_dag` + `verify_xref` |
| `R1.2` | Executable hierarchical/orthogonal statecharts & proof-carrying guards | `S03` | [`spec/03`](spec/03-executable-state-machines.md) | [`C03`](registry/contracts/C03-fsm-contracts.json): `OC-CTR-FSM-001`, `OC-CTR-FSM-002` | Wave 0, Wave 2 (`OC-GATE-002`) | `D1.2` + `verify_dag` + `verify_xref` |
| `R1.3` | Neuro-symbolic decisioning, `A0`–`A4` autonomy, dual-surface compiler | `S05`, `S06` | [`spec/05`](spec/05-neuro-symbolic-decision-autonomy.md), [`spec/06`](spec/06-dual-surface-compiler.md) | [`C05`](registry/contracts/C05-decision-contracts.json): `OC-CTR-DECIDE-001`..`003`; [`C06`](registry/contracts/C06-surface-contracts.json): `OC-CTR-SURF-001`..`003` | Wave 3–4 (`OC-GATE-003`, `OC-GATE-004`) | `D1.3` + `verify_xref` |
| `R1.4` | Verification-as-proof compiler (design/a11y, claims, edge probes) | `S04` | [`spec/04`](spec/04-verification-as-proof-compiler.md) | [`C04`](registry/contracts/C04-proof-contracts.json): `OC-CTR-PROOF-001`..`003` | Wave 0, Wave 3 (`OC-GATE-003`) | `D1.4` + `verify_xref` |
| `R1.5` | Immutable TCB, native protocols, bounded memory, Mission Control | `S01`, `S07`, `S08`, `S09` | [`spec/01`](spec/01-tcb-kernel-and-trust-model.md), [`spec/07`](spec/07-native-agent-protocols.md)–[`spec/09`](spec/09-human-mission-control.md) | [`C01`](registry/contracts/C01-tcb-contracts.json): `OC-CTR-TCB-001`..`002`; [`C07`](registry/contracts/C07-protocol-contracts.json): `OC-CTR-PROTO-001`..`002`; [`C08`](registry/contracts/C08-memory-contracts.json): `OC-CTR-MEM-001`..`002`; [`C09`](registry/contracts/C09-control-contracts.json): `OC-CTR-CTRL-001`..`003` | Wave 1, Wave 4, Wave 5 | `D1.4` + `BG-01`..`BG-07` |
| `R2` (`R2-F01`–`R2-F18`) | Unified canonical migration IR, equal DXP adapters, lifting, parity certs, strangler cutover | `S10`–`S13`, `S15`–`S18`, `S20` | [`spec/10`](spec/10-unified-dxp-migration-engine.md) | [`C10`](registry/contracts/C10-ir-contracts.json)–[`C13`](registry/contracts/C13-parity-contracts.json), [`C15`](registry/contracts/C15-sitecore-contracts.json)–[`C18`](registry/contracts/C18-generic-dxp-contracts.json), [`C20`](registry/contracts/C20-cutover-contracts.json): `OC-CTR-IR-001`..`002`, `OC-CTR-SPI-001`..`002`, `OC-CTR-LIFT-001`, `OC-CTR-PARITY-001`, `OC-CTR-DXP-001`..`004`, `OC-CTR-CUTOVER-001` | Wave 2–4 (`OC-GATE-002`–`004`) | `D2.1`–`D2.4` + `BG-07` |
| `R3` (`R3-F01`–`R3-F08`) | Day-1 `objectcore.ai` dogfooding, human TCB custody, Eng/Growth/Delivery/Self-Improve teams | `S21`–`S26` | [`spec/11`](spec/11-autonomous-agentic-company.md) | [`C21`](registry/contracts/C21-governance-contracts.json)–[`C26`](registry/contracts/C26-self-improvement-contracts.json): `OC-CTR-GOV-001`, `OC-CTR-BOOT-001`, `OC-CTR-ENG-001`, `OC-CTR-EXP-001`, `OC-CTR-DELIV-001`, `OC-CTR-IMP-001` | Wave 4–5 (`OC-GATE-004`, `OC-GATE-005`) | `D1.5` + `verify_dag` + `verify_xref` |
| `R4` (`R4.1`–`R4.8`) | Disjoint ownership seams, Wave 0–5 build DAG, additive evolution, `S14` hot-swap, TanStack+Vercel monorepo | All `S01`–`S26`, `S14`, `S19` | [`spec/00`](spec/00-system-axioms-and-topology.md), [`spec/05`](spec/05-neuro-symbolic-decision-autonomy.md), [`spec/12`](spec/12-parallel-build-and-evolution.md), [`spec/13`](spec/13-target-monorepo-blueprint.md) | [`C14`](registry/contracts/C14-extension-contracts.json): `OC-CTR-EXT-001`..`002`; [`C19`](registry/contracts/C19-platform-contracts.json): `OC-CTR-PLAT-001`..`004`; [`WS-*.json`](registry/workstreams/WS-W0-001.json) (`OC-WS-W0-001`–`OC-WS-W5-008`) | Wave 0–5 (`OC-GATE-000`–`005`) | `D3.1`–`D3.4`, `D4.1`–`D4.4` + `verify_dag` + `BG-04` |
| `R5` (`R5.1`–`R5.4`) & `AC-1`–`AC-3` | Canonical `objectcore.ai` naming, zero forbidden legacy references, glossary cohesion & independent judge verification | All | [`README.md`](README.md), [`spec/00`](spec/00-system-axioms-and-topology.md), [`automated-checks-spec.md`](verification/automated-checks-spec.md), [`judge-review-rubric.md`](verification/judge-review-rubric.md), [`terms.json`](registry/glossary/terms.json) | All 46 `OC-CTR-*`, all 5 `OC-REG-*`, `OC-JUDGE-RUBRIC-001` | All Waves (`OC-GATE-000`–`005`) | `D5.1`–`D5.4` + `verify_naming` + `verify_xref` + `BG-01`–`BG-07` |
