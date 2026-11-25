# Spec 00 — System Axioms, Topological Hierarchy & Monorepo Architecture (`objectcore.ai`)

> **Status:** Normative Root Specification (`M1`)  
> **Scope:** Global System (`S01`–`S26`, `L0`–`L4`)  
> **Governs:** Dependency acyclicity, Trusted Computing Base ring isolation, `@objectcore/*` monorepo layout, global invariants (`INV-SYS-001`–`INV-SYS-012`), and canonical identifier grammar.

---

## 1. Five Foundational System Axioms (`AXIOM-01`–`AXIOM-05`)

Every subsystem of `objectcore.ai` is architected from **first principles**—with zero third-party CMS/DXP runtime foundations and zero adapted external blueprints—derived from five non-negotiable architectural axioms:

1. **`AXIOM-01` — Reality-as-BiTemporal-Hypergraph (`S02`)**:
   Every domain entity, semantic relationship, normative claim, design token, statechart assertion, and projection is stored as an immutable, append-only assertion in `(tx_time, valid_time)` anchored to a coordinate in the 4D `Brand × Region × Locale × Channel` (`BRLC`) product lattice. In-place destructive mutation or silent overwrite is structurally impossible.
2. **`AXIOM-02` — Governance-as-Proof-Carrying-FSM (`S01`, `S03`)**:
   Every lifecycle, publishing, migration cutover, and human sign-off state change executes inside statically verified hierarchical/orthogonal statecharts whose transitions are unlocked exclusively by `S01`-verified cryptographic `ProofReceipt`s, attenuated `CapabilityToken` chains, and hash-chained `TransitionReceipt` ledgers.
3. **`AXIOM-03` — Verification-as-Compiler-Proof (`S04`, `S13`)**:
   Design token compliance, WCAG accessibility invariants, evidence-bound factual claim closure, Point-of-Presence edge rendering fidelity, and DXP migration parity are deterministic compiler proof obligations backed by Merkle-committed receipts and explicit counterexample witnesses—never advisory lints.
4. **`AXIOM-04` — Evolvability-via-TCB-Ring-Separation (`S01`, `S14`)**:
   The Layer-0 Trusted Computing Base (`S01`) is cryptographically isolated and unconditionally write-denied to autonomous agents. All domain engines, verifiers, protocols, adapters, and company applications reside in evolvable rings (`L1`–`L4`) upgraded via additive-only schemas, bidirectional version codecs, and 4-phase epoch-draining hot-swaps.
5. **`AXIOM-05` — Agent-First-Dual-Surface (`S06`, `S07`, `S22`)**:
   Every `(TxSnapshot, LatticeCoord)` compiles from one authoritative hypergraph source into parity-proven `HumanExperienceIR` and deterministic `AgentSurfaceIR` served over native `OCAP`, MCP, and A2A protocols. Internal autonomous company teams (`S22`–`S26`) operate exclusively through these same capability-governed primitives with zero privileged shadow backdoors.

---

## 2. L0–L4 Topological Hierarchy & Mathematical Zero-Cycle Proof

Let $G = (V, E)$ be the subsystem dependency graph over $V = \{S01, \dots, S26\}$, where a directed edge $(u, v) \in E$ means subsystem $u$ depends on subsystem $v$.

### 2.1 Layer & Intra-Layer Rank Assignment

Define layer function $L: V \to \{0, 1, 2, 3, 4\}$ and intra-layer rank function $\rho: V \to \{0, \dots, 99\}$:

| Layer | Subsystem IDs & Assigned Intra-Layer Rank $\rho(u)$ |
|---|---|
| `L0` ($L=0$) | `S01` ($\rho=0$) |
| `L1` ($L=1$) | `S10` ($\rho=10$), `S11` ($\rho=11$), `S02` ($\rho=20$), `S03` ($\rho=21$) |
| `L2` ($L=2$) | `S04` ($\rho=30$), `S05` ($\rho=31$), `S14` ($\rho=32$), `S12` ($\rho=33$), `S13` ($\rho=34$) |
| `L3` ($L=3$) | `S06` ($\rho=40$), `S07` ($\rho=41$), `S19` ($\rho=42$), `S08` ($\rho=43$), `S20` ($\rho=44$), `S21` ($\rho=45$), `S15` ($\rho=46$), `S16` ($\rho=47$), `S17` ($\rho=48$), `S18` ($\rho=49$) |
| `L4` ($L=4$) | `S09` ($\rho=50$), `S22` ($\rho=51$), `S23` ($\rho=52$), `S24` ($\rho=53$), `S25` ($\rho=54$), `S26` ($\rho=55$) |

### 2.2 Five Topological Laws

1. **Law T1 (Layer Monotonicity):** $\forall (u, v) \in E,\; L(v) \le L(u)$. No subsystem may depend on a higher-layer subsystem.
2. **Law T2 (L0 Root Isolation):** $L(u) = 0 \implies \text{outdeg}(u) = 0$. `S01` (`OC-TCB-KERNEL`) has zero dependencies.
3. **Law T3 (Strict Intra-Layer Rank Order):** $\forall (u, v) \in E,\; L(u) = L(v) \implies \rho(v) < \rho(u)$.
4. **Law T4 (Zero Sibling L3 Adapter Cross-Imports):** $\forall u, v \in \{S15, S16, S17, S18, S19\},\; (u, v) \notin E$. DXP and platform adapters are strictly disjoint.
5. **Law T5 (Zero Sibling L4 Application Cross-Imports):** $\forall u, v \in V,\; (L(u) = 4 \land L(v) = 4) \implies (u, v) \notin E$. Mission Control (`S09`) and autonomous company apps (`S22`–`S26`) coordinate solely through `S01`–`S08` and `S21` contracts.

### 2.3 Formal Proof of Zero-Cycle Guarantee

**Theorem:** Under Laws T1 and T3, the subsystem dependency graph $G = (V, E)$ is a strict Directed Acyclic Graph (DAG).

**Proof:** Define the scalar integer potential function $\Phi: V \to \mathbb{Z}_{\ge 0}$ by:
$$\Phi(u) = 100 \cdot L(u) + \rho(u)$$
Consider any dependency edge $(u, v) \in E$:
- **Case 1 ($L(v) < L(u)$):** Since $L(v) \le L(u) - 1$ and $\rho(v) \le 99 < 100$,
  $$\Phi(v) = 100 \cdot L(v) + \rho(v) \le 100(L(u) - 1) + 99 = 100 \cdot L(u) - 1 < 100 \cdot L(u) \le \Phi(u).$$
- **Case 2 ($L(v) = L(u)$):** By Law T3, $\rho(v) < \rho(u)$, so
  $$\Phi(v) = 100 \cdot L(u) + \rho(v) < 100 \cdot L(u) + \rho(u) = \Phi(u).$$

Thus $\forall (u, v) \in E,\; \Phi(v) < \Phi(u)$. Suppose for contradiction that $G$ contains a directed cycle $u_0 \to u_1 \to \dots \to u_k = u_0$ ($k \ge 1$). By transitivity of strict inequality on $\mathbb{Z}$, $\Phi(u_0) > \Phi(u_1) > \dots > \Phi(u_k) = \Phi(u_0)$, an impossibility. Therefore $G$ contains zero circular dependencies. $\blacksquare$

---

## 3. Target Monorepo Architecture (`@objectcore/*`, TanStack + Vercel Baseline)

The target implementation monorepo follows **TanStack's pure-core + thin micro-adapter** separation and **Vercel's `pnpm` + Turborepo + `turbo boundaries`** topology:

```text
objectcore-platform/
├── pnpm-workspace.yaml
├── turbo.json                                   # ^build, ^typecheck, ^verify-contracts, boundary tags
├── contracts/@objectcore/                       # Pure wire/IR schemas & contract conformance harnesses
├── packages/@objectcore/
│   ├── tcb-kernel/                              # S01 (L0)
│   ├── crypto-proofs/                           # S01 (L0)
│   ├── capability-tokens/                       # S01 (L0)
│   ├── hypergraph-core/                         # S02 (L1)
│   ├── lattice-core/                            # S02 (L1)
│   ├── fsm-engine/                              # S03 (L1)
│   ├── canonical-ir/                            # S10 (L1)
│   ├── adapter-spi/                             # S11 (L1)
│   ├── proof-verifier/                          # S04 (L2)
│   ├── neuro-symbolic-engine/                   # S05 (L2)
│   ├── extension-registry/                      # S14 (L2)
│   ├── migration-lifter/                        # S12 (L2)
│   ├── migration-parity/                        # S13 (L2)
│   ├── dual-compiler/                           # S06 (L3)
│   ├── memory-ledger/                           # S08 (L3)
│   └── company-primitives/                      # S21 (L3)
├── protocols/@objectcore/
│   ├── agent-ocap/                              # S07 (L3)
│   ├── agent-mcp/                               # S07 (L3)
│   ├── agent-a2a/                               # S07 (L3)
│   └── edge-strangler/                          # S20 (L3)
├── adapters/@objectcore/
│   ├── dxp-<source>/                            # S15–S18: equal-class pluggable DXP adapters (defined in spec/10 & spec/13)
│   ├── runtime-vercel-edge/                     # S19 (L3)
│   ├── runtime-node/                            # S19 (L3)
│   ├── ui-react/                                # S19 (L3)
│   └── ui-web-components/                       # S19 (L3)
└── apps/@objectcore/
    ├── mission-control/                         # S09 (L4)
    ├── objectcore-web/                          # S22 (L4)
    ├── bootstrap-kernel/                        # S22 (L4)
    ├── company-engineering/                     # S23 (L4)
    ├── company-growth/                          # S24 (L4)
    ├── company-delivery/                        # S25 (L4)
    ├── migration-runner/                        # S25 (L4)
    └── self-improvement/                        # S26 (L4)
```

### 3.1 `turbo boundaries` Tag Enforcement Matrix

| Boundary Tag | Applies To | Allowed `dependencies` | Denied `dependencies` | Hot-Swap Ring |
|---|---|---|---|---|
| `contracts` | `contracts/@objectcore/*` | `contracts` (lower domain), `tooling` | `layer-0`..`layer-4` | Additive versioned |
| `layer-0` | `S01` (`tcb-kernel`, `crypto-proofs`, `capability-tokens`) | `contracts` (tcb), `tooling` | `layer-1`..`layer-4` | `L0-immutable-tcb` |
| `layer-1` | `S02`, `S03`, `S10`, `S11` | `contracts`, `layer-0`, `layer-1` ($\rho <$) | `layer-2`..`layer-4` | `L1-core-ring` |
| `layer-2` | `S04`, `S05`, `S12`, `S13`, `S14` | `contracts`, `layer-0`..`layer-2` ($\rho <$) | `layer-3`, `layer-4` | `L2-engine-ring` |
| `layer-3` | `S06`–`S08`, `S15`–`S21` | `contracts`, `layer-0`..`layer-3` ($\rho <$, no sibling adapters) | `layer-4`, sibling `dxp-*` / `runtime-*` / `ui-*` | `L3-adapter-ring` |
| `layer-4` | `S09`, `S22`–`S26` | `contracts`, `layer-0`..`layer-3` | `layer-4` (`dependents: deny`) | `L4-company-ring` |

**TanStack Core + Micro-Adapter Separation:** Pure core packages (`L0`–`L2`) prohibit HTTP framework, DOM/UI framework, and vendor DXP SDK imports. All runtime bindings (`runtime-vercel-edge`, `runtime-node`), UI bindings (`ui-react`, `ui-web-components`), and DXP connectors (`dxp-*`) reside strictly in `L3` `adapters/@objectcore/*` implementing pure `L1`–`L3` contracts.

---

## 4. Global System Invariant Catalog (`INV-SYS-001`–`INV-SYS-012`)

| ID | Title | Scope | Formal Predicate | Violation Code |
|---|---|---|---|---|
| `INV-SYS-001` | TCB Immutability & Fail-Closed Admission | `S01` (All) | Autonomous principals have unconditional `WRITE_DENY` to `S01`; every capability, signature, and proof check fails closed on missing or stale `RevocationFrontier`. | `E_TCB_L0_WRITE_DENIED` |
| `INV-SYS-002` | Bi-Temporal Append-Only Determinism | `S02` | Assertions committed at $t_1$ are never physically overwritten or deleted; `QueryAt(branch, tx, valid, coord)` is pure and yields identical `result_digest`. | `E_GRAPH_IMMUTABILITY_VIOLATION` |
| `INV-SYS-003` | Proof-Carrying State Transitions | `S03` | Transition $s \xrightarrow{e} s'$ fires iff `S01` validates every `ProofReceipt`, `CapabilityToken`, and `QuorumAttestation` required by `ProofCarryingGuard`. | `E_FSM_GUARD_PROOF_MISSING` |
| `INV-SYS-004` | Acyclic Layer Monotonicity | All (`S01`–`S26`) | $\forall (u,v) \in E,\; \Phi(v) < \Phi(u)$ and zero sibling L3 adapter or L4 app edges exist. | `E_ENG_DEPENDENCY_CYCLE_DETECTED` |
| `INV-SYS-005` | Universal Proof Before External Emission | `S04`, `S06` | No experience bundle reaches `PublishedLive` without verified proof receipts covering design/a11y, claim-evidence closure, and rendered edge fidelity. | `E_PROOF_BUNDLE_INCOMPLETE` / `E_SURF_PROOF_GATE_FAILED` |
| `INV-SYS-006` | Symbolic Veto Dominance | `S05` | Whenever symbolic invariant filtering emits a veto, candidate action utility is $-\infty$ with zero probabilistic or uplift override. | `E_DECIDE_SYMBOLIC_VETO` |
| `INV-SYS-007` | Single-Source Dual-Surface Parity | `S06`, `S07` | `HumanExperienceIR` and `AgentSurfaceIR` compiled from `(TxSnapshot, LatticeCoord)` prove identical claim closure and policy invariants. | `E_SURF_CLAIM_PARITY_DRIFT` / `E_PROTO_SURFACE_PARITY_FAILED` |
| `INV-SYS-008` | Bounded Institutional Memory & Quarantine | `S08` | Episodic and procedural memory respects capacity/TTL quota envelopes; expired or contradicted entries are crypto-erased or quarantined prior to retrieval. | `E_MEM_QUOTA_EXCEEDED` / `E_MEM_POISONING_DETECTED` |
| `INV-SYS-009` | Zero-Privilege Equal-Class Migration IR | `S10`, `S11`, `S15`–`S18` | `S10` canonical IR and `S11` SPI contain zero vendor-specific DXP types; all DXP adapters pass identical black-box conformance harnesses. | `E_SPI_VENDOR_LEAKAGE_DETECTED` / `E_SPI_CONFORMANCE_FAILED` |
| `INV-SYS-010` | Parity-Gated Zero-Downtime Cutover | `S13`, `S20` | Edge strangler cutover blocks traffic shift unless `S13` issues an `S01`-signed `MigrationParityCertificate` across routing, semantic, and behavioral parity. | `E_PARITY_PROOF_RECEIPT_INVALID` / `E_CUTOVER_INVALID_PARITY_CERT` |
| `INV-SYS-011` | Single-Substrate Dogfood Parity | `S21`–`S26` | All `objectcore.ai` autonomous company operations execute through the same capability-enforced `S01`–`S08` substrate with zero shadow backdoors. | `E_BOOT_SUBSTRATE_BYPASS_DENIED` |
| `INV-SYS-012` | Additive Evolution & Epoch Quiescence | `S10`, `S14` | Minor contract evolution is strictly additive with unknown-field preservation; major bumps require bidirectional codecs; L1–L4 swaps drain via 4-phase epochs. | `E_EXT_COMPATIBILITY_INCOMPATIBLE` / `E_IR_CODEC_ROUNDTRIP_LOSS` |

---

## 5. Canonical Naming, Cross-Reference Token Grammar & Non-Reference Rules

### 5.1 Canonical Platform & Package Identity

- **Platform / Site Name:** Always `objectcore.ai` (prose entity `ObjectCore`).
- **Target Monorepo Package Scope:** Always `@objectcore/*`.
- **Canonical Identifier Prefix:** Always `OC-*`.

### 5.2 Automated Cross-Reference Token Grammar

All machine-checked identifiers across `spec/*.md` and `registry/**/*.json` adhere to strict regular grammars validated by the schemas in [`registry/schemas/`](../registry/schemas/subsystem.schema.json):

- **Subsystems & Contract Groups:** `S[0-9]{2}` (`S01`–`S26`), `C[0-9]{2}` (`C01`–`C26`), subsystem codes `<PREFIX>-<SUBSYSTEM>` (`^OC-[A-Z0-9-]+$`).
- **Contracts, Capabilities, Registries, Extensions, Events, Workstreams, Gates:**
  - Contracts: `^OC-CTR-[A-Z0-9-]+$`
  - Capabilities: `^OC-CAP-[A-Z0-9-]+$` (or `public-pure` for pure zero-authority operations)
  - Extension Registries & Hooks: `^OC-(?:REG|EXT)-[A-Z0-9-]+$`
  - Events: `^OC-EVT-[A-Z0-9-]+$`
  - Workstreams & Gates: `^OC-WS-[A-Z0-9-]+$`, `^OC-GATE-[A-Z0-9-]+$`, `^OC-HARNESS-[A-Z0-9-]+$`
- **Axioms, Invariants & Error Codes:**
  - Foundational & TCB Axioms: `AXIOM-01`..`AXIOM-05`, `AXIOM-TCB-01`..`AXIOM-TCB-08`
  - Invariants: `^INV-(?:SYS|[A-Z0-9-]+)-[0-9]{3}$`
  - Errors: `^E_[A-Z0-9_]+$`
- **Qualified Cross-Subsystem Symbol References:** `[[SXX::SymbolName]]` (resolved against `Cxx-*.json` `types` and `operations`).

### 5.3 Authoring & Non-Reference Discipline

1. **Zero Dangling Example Tokens:** Specification authors MUST NOT invent unregistered literal identifiers as hypothetical examples; always cite registered identifiers from `registry/` or generic unregistered tokens without registered prefixes.
2. **M1 Link Hygiene:** Markdown hyperlinks target only files present in the current milestone (`README.md`, `spec/00`–`03`, `registry/schemas/*.schema.json`, `S01`–`S03`, `C01`–`C03`). Scheduled `M2`–`M5` artifacts are referenced as inline code paths until authored.
3. **Clean-Room Originality:** Zero third-party CMS/DXP runtime foundations, zero adapted competitor blueprints, and zero references to any prior external codebase.
