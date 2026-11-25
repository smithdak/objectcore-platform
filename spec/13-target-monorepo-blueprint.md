# Spec 13 — Target `@objectcore/*` Monorepo & `turbo boundaries` Blueprint (`R4`)

> **Status:** Normative Specification (`M5`)  
> **Scope:** `objectcore.ai` Requirement `R4` (`R4.1`–`R4.6`), `R1.5`, `R2`, `R3`, `R5`  
> **Subsystems:** All [`S01`](../registry/subsystems/S01-tcb-kernel.json)–[`S26`](../registry/subsystems/S26-self-improvement.json)  
> **Contracts:** All 46 `OC-CTR-*` contracts, explicitly [`C19`](../registry/contracts/C19-platform-contracts.json) (`OC-CTR-PLAT-001`–`OC-CTR-PLAT-004`), [`C20`](../registry/contracts/C20-cutover-contracts.json) (`OC-CTR-CUTOVER-001`), [`C25`](../registry/contracts/C25-delivery-contracts.json) (`OC-CTR-DELIV-001`)  
> **Baselines:** **TanStack** (pure computational core + thin framework/runtime micro-adapter split) & **Vercel** (`pnpm` strict `workspace:*` + Turborepo + `turbo boundaries` tag enforcement)  
> **Imported Symbols:** `[[S01::CapabilityToken]]`, `[[S01::AttenuateCapability]]`, `[[S02::LatticeCoord]]`, `[[S02::ValidWindow]]`, `[[S20::evaluateShadowTraffic]]`, `[[S20::syncCdcDelta]]`, `[[S20::triggerRollback]]`, `[[S20::decommissionLegacy]]`, `[[S25::CertifyAndLaunchTenantCutover]]`

---

## 1. Structural Baselines: TanStack Pure-Core Split & Vercel Turborepo Workspace

The `objectcore.ai` target implementation monorepo adopts two permitted structural repository baselines—**TanStack** and **Vercel**—while remaining 100% original in runtime primitives and free of any third-party CMS/DXP runtime foundation (`AXIOM-01`–`AXIOM-05`):

1. **TanStack Pure-Core + Thin Micro-Adapter Split (`S19`, `S15`–`S18`):**
   - All computational cores (`packages/@objectcore/*` in `L0`–`L2` plus pure `L3` engines `dual-compiler`, `memory-ledger`, `company-primitives`) are framework-agnostic, pure TypeScript modules with zero imports of HTTP server runtimes, DOM/React/Web-Component APIs, Vercel platform SDKs, or legacy DXP vendor SDKs.
   - Thin runtime and UI micro-adapters reside strictly in `adapters/@objectcore/*` (`L3`): [`S19`](../registry/subsystems/S19-platform-adapters.json) exposes `OC-CTR-PLAT-001` (`runtime-vercel-edge`), `OC-CTR-PLAT-002` (`runtime-node`), `OC-CTR-PLAT-003` (`ui-react`), and `OC-CTR-PLAT-004` (`ui-web-components`), while [`S15`](../registry/subsystems/S15-adapter-sitecore.json)–[`S18`](../registry/subsystems/S18-adapter-generic-dxp.json) isolate DXP connectors (`dxp-sitecore`, `dxp-umbraco`, `dxp-optimizely`, `dxp-generic-web`) behind `S11`'s zero-privilege SPI (`OC-CTR-SPI-001`).
2. **Vercel `pnpm` + Turborepo + `turbo boundaries` Enforcement:**
   - `pnpm-workspace.yaml` uses strict `workspace:*` internal dependency resolution with isolated `node-linker` semantics (zero phantom hoisting across packages).
   - `turbo.json` defines topological build/verification pipelines (`build`, `typecheck`, `test`, `verify-contracts`, `verify-boundaries` with `dependsOn: ["^build"]`) paired with `turbo boundaries` package tag rules (`boundaries.tags`) that structurally enforce `L0`–`L4` layer monotonicity and sibling isolation at CI/build time.

---

## 2. Complete Physical Target Monorepo Layout (`objectcore.ai`)

Every workspace directory below maps 1:1 to a disjoint workstream in `registry/workstreams/WS-*.json` ([Spec 12 §2](12-parallel-build-and-evolution.md)):

```text
objectcore-platform/
├── package.json                                 # OC-WS-W0-001 (workspace root scripts & engines)
├── pnpm-workspace.yaml                          # OC-WS-W0-001 (contracts/*, packages/*, protocols/*, adapters/*, apps/*, tooling/*)
├── turbo.json                                   # OC-WS-W0-001 (task DAG + turbo boundaries tag matrix)
├── contracts/@objectcore/
│   ├── tcb-contracts/                           # OC-WS-W0-002 (src/ + harness/ [OC-HARNESS-TCB-CONTRACTS])
│   ├── graph-contracts/                         # OC-WS-W0-003 (src/ + harness/ [OC-HARNESS-GRAPH-CONTRACTS])
│   ├── ir-contracts/                            # OC-WS-W0-004 (src/ + harness/ [OC-HARNESS-IR-CONTRACTS])
│   ├── decision-contracts/                      # OC-WS-W0-005 (src/ + harness/ [OC-HARNESS-DECISION-CONTRACTS])
│   ├── protocol-contracts/                      # OC-WS-W0-006 (src/ + harness/ [OC-HARNESS-PROTOCOL-CONTRACTS])
│   └── company-contracts/                       # OC-WS-W0-007 (src/ + harness/ [OC-HARNESS-COMPANY-CONTRACTS])
├── packages/@objectcore/
│   ├── crypto-proofs/                           # Wave 1: OC-WS-W1-001 (S01, L0)
│   ├── capability-tokens/                       # Wave 1: OC-WS-W1-002 (S01, L0)
│   ├── tcb-kernel/                              # Wave 1: OC-WS-W1-003 (S01, L0)
│   ├── hypergraph-core/                         # Wave 2: OC-WS-W2-001 (S02, L1)
│   ├── lattice-core/                            # Wave 2: OC-WS-W2-002 (S02, L1)
│   ├── fsm-engine/                              # Wave 2: OC-WS-W2-003 (S03, L1)
│   ├── canonical-ir/                            # Wave 2: OC-WS-W2-004 (S10, L1)
│   ├── adapter-spi/                             # Wave 2: OC-WS-W2-005 (S11, L1)
│   ├── proof-verifier/                          # Wave 3: OC-WS-W3-001 (S04, L2)
│   ├── neuro-symbolic-engine/                   # Wave 3: OC-WS-W3-002 (S05, L2)
│   ├── extension-registry/                      # Wave 3: OC-WS-W3-003 (S14, L2)
│   ├── migration-lifter/                        # Wave 3: OC-WS-W3-004 (S12, L2)
│   ├── migration-parity/                        # Wave 3: OC-WS-W3-005 (S13, L2)
│   ├── dual-compiler/                           # Wave 4: OC-WS-W4-001 (S06, L3)
│   ├── memory-ledger/                           # Wave 4: OC-WS-W4-005 (S08, L3)
│   └── company-primitives/                      # Wave 4: OC-WS-W4-015 (S21, L3)
├── protocols/@objectcore/
│   ├── agent-ocap/                              # Wave 4: OC-WS-W4-002 (S07, L3)
│   ├── agent-mcp/                               # Wave 4: OC-WS-W4-003 (S07, L3)
│   ├── agent-a2a/                               # Wave 4: OC-WS-W4-004 (S07, L3)
│   └── edge-strangler/                          # Wave 4: OC-WS-W4-014 (S20, L3)
├── adapters/@objectcore/
│   ├── dxp-sitecore/                            # Wave 4: OC-WS-W4-006 (S15, L3)
│   ├── dxp-umbraco/                             # Wave 4: OC-WS-W4-007 (S16, L3)
│   ├── dxp-optimizely/                          # Wave 4: OC-WS-W4-008 (S17, L3)
│   ├── dxp-generic-web/                         # Wave 4: OC-WS-W4-009 (S18, L3)
│   ├── runtime-vercel-edge/                     # Wave 4: OC-WS-W4-010 (S19, L3)
│   ├── runtime-node/                            # Wave 4: OC-WS-W4-011 (S19, L3)
│   ├── ui-react/                                # Wave 4: OC-WS-W4-012 (S19, L3)
│   └── ui-web-components/                       # Wave 4: OC-WS-W4-013 (S19, L3)
├── apps/@objectcore/
│   ├── mission-control/                         # Wave 5: OC-WS-W5-001 (S09, L4)
│   ├── bootstrap-kernel/                        # Wave 5: OC-WS-W5-002 (S22, L4)
│   ├── objectcore-web/                          # Wave 5: OC-WS-W5-003 (S22, L4)
│   ├── company-engineering/                     # Wave 5: OC-WS-W5-004 (S23, L4)
│   ├── company-growth/                          # Wave 5: OC-WS-W5-005 (S24, L4)
│   ├── company-delivery/                        # Wave 5: OC-WS-W5-006 (S25, L4)
│   ├── migration-runner/                        # Wave 5: OC-WS-W5-007 (S25, L4)
│   └── self-improvement/                        # Wave 5: OC-WS-W5-008 (S26, L4)
└── tooling/@objectcore/
    ├── typescript-config/                       # Wave 0: OC-WS-W0-001
    ├── eslint-boundaries/                       # Wave 0: OC-WS-W0-001
    ├── spec-verifier/                           # Wave 0: OC-WS-W0-001 (+ harness/ [OC-HARNESS-W0-TOOLING])
    └── contract-codegen/                        # Wave 0: OC-WS-W0-001 (validates _preservedExtensions/defaults & emits TS DTOs + canon-elision bindings)
```

**`tooling/@objectcore/contract-codegen` Responsibilities:** Compiles `registry/contracts/C01..C26` into `contracts/@objectcore/*` TypeScript schemas and validators, rejecting any `extensible: true` struct lacking `_preservedExtensions`/`unknown_*` or any `required: false` field lacking an explicit `"default"`, and generating canonical default-elision + verbatim open-variant serializers bound to `[[S01::ComputeCanonicalDigest]]` ([Spec 12 §4](12-parallel-build-and-evolution.md)).

---

## 3. Complete 1:1 `S01`–`S26` Mapping to `owned_target_packages` & Contracts

The table below reconciles every subsystem (`S01`–`S26`), its topological rank ($\Phi$), all `36` `owned_target_packages`, its Wave 0 `contracts/@objectcore/*` package, and its implementation workstream(s):

| Subsystem | Code | Layer ($\Phi$) | `owned_target_packages` (`@objectcore/*`) | Wave 0 Contract Package | Implementation Workstreams |
|---|---|---|---|---|---|
| `S01` | `OC-TCB-KERNEL` | `L0` (`0`) | `packages/@objectcore/crypto-proofs`, `packages/@objectcore/capability-tokens`, `packages/@objectcore/tcb-kernel` | `contracts/@objectcore/tcb-contracts` | `OC-WS-W1-001`, `OC-WS-W1-002`, `OC-WS-W1-003` |
| `S10` | `OC-INGEST-IR` | `L1` (`110`) | `packages/@objectcore/canonical-ir` | `contracts/@objectcore/ir-contracts` | `OC-WS-W2-004` |
| `S11` | `OC-ADAPTER-SPI` | `L1` (`111`) | `packages/@objectcore/adapter-spi` | `contracts/@objectcore/ir-contracts` | `OC-WS-W2-005` |
| `S02` | `OC-HYPERGRAPH` | `L1` (`120`) | `packages/@objectcore/hypergraph-core`, `packages/@objectcore/lattice-core` | `contracts/@objectcore/graph-contracts` | `OC-WS-W2-001`, `OC-WS-W2-002` |
| `S03` | `OC-FSM-ENGINE` | `L1` (`121`) | `packages/@objectcore/fsm-engine` | `contracts/@objectcore/graph-contracts` | `OC-WS-W2-003` |
| `S04` | `OC-PROOF-COMPILER` | `L2` (`230`) | `packages/@objectcore/proof-verifier` | `contracts/@objectcore/decision-contracts` | `OC-WS-W3-001` |
| `S05` | `OC-NEURO-SYMBOLIC` | `L2` (`231`) | `packages/@objectcore/neuro-symbolic-engine` | `contracts/@objectcore/decision-contracts` | `OC-WS-W3-002` |
| `S14` | `OC-EXTENSION-REGISTRY` | `L2` (`232`) | `packages/@objectcore/extension-registry` | `contracts/@objectcore/decision-contracts` | `OC-WS-W3-003` |
| `S12` | `OC-LIFTER-ENGINE` | `L2` (`233`) | `packages/@objectcore/migration-lifter` | `contracts/@objectcore/decision-contracts` | `OC-WS-W3-004` |
| `S13` | `OC-PARITY-PROVER` | `L2` (`234`) | `packages/@objectcore/migration-parity` | `contracts/@objectcore/decision-contracts` | `OC-WS-W3-005` |
| `S06` | `OC-DUAL-SURFACE` | `L3` (`340`) | `packages/@objectcore/dual-compiler` | `contracts/@objectcore/protocol-contracts` | `OC-WS-W4-001` |
| `S07` | `OC-AGENT-PROTOCOL` | `L3` (`341`) | `protocols/@objectcore/agent-ocap`, `protocols/@objectcore/agent-mcp`, `protocols/@objectcore/agent-a2a` | `contracts/@objectcore/protocol-contracts` | `OC-WS-W4-002`, `OC-WS-W4-003`, `OC-WS-W4-004` |
| `S19` | `OC-PLATFORM-ADAPTERS` | `L3` (`342`) | `adapters/@objectcore/runtime-vercel-edge`, `adapters/@objectcore/runtime-node`, `adapters/@objectcore/ui-react`, `adapters/@objectcore/ui-web-components` | `contracts/@objectcore/protocol-contracts` | `OC-WS-W4-010`, `OC-WS-W4-011`, `OC-WS-W4-012`, `OC-WS-W4-013` |
| `S08` | `OC-INSTITUTIONAL-MEMORY` | `L3` (`343`) | `packages/@objectcore/memory-ledger` | `contracts/@objectcore/protocol-contracts` | `OC-WS-W4-005` |
| `S20` | `OC-CUTOVER-ORCHESTRATOR` | `L3` (`344`) | `protocols/@objectcore/edge-strangler` | `contracts/@objectcore/protocol-contracts` | `OC-WS-W4-014` |
| `S21` | `OC-TCB-GOVERNANCE` | `L3` (`345`) | `packages/@objectcore/company-primitives` | `contracts/@objectcore/company-contracts` | `OC-WS-W4-015` |
| `S15` | `OC-ADAPTER-SITECORE` | `L3` (`346`) | `adapters/@objectcore/dxp-sitecore` | `contracts/@objectcore/protocol-contracts` | `OC-WS-W4-006` |
| `S16` | `OC-ADAPTER-UMBRACO` | `L3` (`347`) | `adapters/@objectcore/dxp-umbraco` | `contracts/@objectcore/protocol-contracts` | `OC-WS-W4-007` |
| `S17` | `OC-ADAPTER-OPTIMIZELY` | `L3` (`348`) | `adapters/@objectcore/dxp-optimizely` | `contracts/@objectcore/protocol-contracts` | `OC-WS-W4-008` |
| `S18` | `OC-ADAPTER-GENERIC-DXP` | `L3` (`349`) | `adapters/@objectcore/dxp-generic-web` | `contracts/@objectcore/protocol-contracts` | `OC-WS-W4-009` |
| `S09` | `OC-MISSION-CONTROL` | `L4` (`450`) | `apps/@objectcore/mission-control` | `contracts/@objectcore/company-contracts` | `OC-WS-W5-001` |
| `S22` | `OC-BOOTSTRAP-DOGFOOD` | `L4` (`451`) | `apps/@objectcore/bootstrap-kernel`, `apps/@objectcore/objectcore-web` | `contracts/@objectcore/company-contracts` (consumes `OC-CTR-EXT-001` and `OC-CTR-PROOF-003` from `decision-contracts` for `OC-REG-PROTOCOL-TRANSPORT` genesis pre-seeding) | `OC-WS-W5-002`, `OC-WS-W5-003` |
| `S23` | `OC-TEAM-ENGINEERING` | `L4` (`452`) | `apps/@objectcore/company-engineering` | `contracts/@objectcore/company-contracts` | `OC-WS-W5-004` |
| `S24` | `OC-TEAM-EXPERIENCE` | `L4` (`453`) | `apps/@objectcore/company-growth` | `contracts/@objectcore/company-contracts` | `OC-WS-W5-005` |
| `S25` | `OC-TEAM-DELIVERY` | `L4` (`454`) | `apps/@objectcore/company-delivery`, `apps/@objectcore/migration-runner` | `contracts/@objectcore/company-contracts` | `OC-WS-W5-006`, `OC-WS-W5-007` |
| `S26` | `OC-SELF-IMPROVEMENT` | `L4` (`455`) | `apps/@objectcore/self-improvement` | `contracts/@objectcore/company-contracts` | `OC-WS-W5-008` |

---

## 4. `turbo boundaries` Tag Matrix, `S19` Micro-Adapters & Critical Non-Leakage Seams

### 4.1 Normative `turbo.json` `boundaries.tags` Policy Matrix

`turbo boundaries` enforces static import hygiene across all `46` workspace packages using strict tag allow-lists and deny-lists:

| Package Tag | Assigned Packages | Allowed `dependencies` Tags | Forbidden / `dependents` Constraints |
|---|---|---|---|
| `contracts` | `contracts/@objectcore/*` (incl. `harness/`) | `contracts`, `tooling` | Zero imports from `layer-0`..`layer-4` |
| `tooling` | `tooling/@objectcore/*` | `tooling`, `contracts` | Zero runtime coupling into product packages |
| `layer-0` | `S01` (`crypto-proofs`, `capability-tokens`, `tcb-kernel`) | `contracts` (`tcb-contracts`), `layer-0` (`tcb-kernel -> capability-tokens -> crypto-proofs`) | Zero external network/DXP/UI imports; write-denied to `layer-4` |
| `layer-1` | `S02`, `S03`, `S10`, `S11` | `contracts`, `layer-0`, `layer-1` (rank-descending) | `S10` (`canonical-ir`) has `dependencies: []`; `S11` imports `S10` only |
| `layer-2` | `S04`, `S05`, `S12`, `S13`, `S14` | `contracts`, `layer-0`, `layer-1`, `layer-2` (rank-descending) | Zero imports from `dxp-adapter` or `platform-adapter` |
| `layer-3` | `S06`, `S07`, `S08`, `S20`, `S21` | `contracts`, `layer-0`..`layer-3` (rank-descending) | Zero imports from `dxp-adapter` or `layer-4` |
| `dxp-adapter` | `S15`–`S18` (`dxp-{sitecore,umbraco,optimizely,generic-web}`) | `contracts`, `layer-1` (`canonical-ir`, `adapter-spi`), `layer-2` (`extension-registry`) | `dependents.deny`: `layer-0`..`layer-2`, `dxp-adapter`, `platform-adapter` (zero sibling cross-imports) |
| `platform-adapter` | `S19` (`runtime-vercel-edge`, `runtime-node`, `ui-react`, `ui-web-components`) | `contracts`, `layer-0` (`tcb-kernel` / `PreservedExtensionBag`), `layer-2` (`extension-registry`), `layer-3` (`dual-compiler`, `agent-*`) | `dependents.deny`: `layer-0`..`layer-2`, `dxp-adapter`, `platform-adapter` (zero sibling cross-imports) |
| `layer-4` | `S09`, `S22`–`S26` (`apps/@objectcore/*`) | `contracts`, `layer-0`..`layer-3` (declared in `S*.json`) | `dependents.deny: ["*"]` (zero sibling `L4` cross-imports) |

### 4.2 `S19` Platform Micro-Adapters (`OC-CTR-PLAT-001`–`OC-CTR-PLAT-004`)

Each of the four [`S19`](../registry/subsystems/S19-platform-adapters.json) micro-adapters is a minimal stateless binding (`deps: ["S01", "S06", "S07", "S14"]`) registered into `S14` with zero cross-imports among the four packages:
- **`adapters/@objectcore/runtime-vercel-edge` (`OC-CTR-PLAT-001`, `OC-WS-W4-010`):** Normalizes Web Fetch edge requests and streams dual-surface `HumanExperienceIR` / `AgentSurfaceIR` responses with PoP attestation headers.
- **`adapters/@objectcore/runtime-node` (`OC-CTR-PLAT-002`, `OC-WS-W4-011`):** Hosts long-running Node worker processes with backpressure watermarks and graceful epoch draining.
- **`adapters/@objectcore/ui-react` (`OC-CTR-PLAT-003`, `OC-WS-W4-012`):** Maps compiled `HumanExperienceIR` trees into React Server Components and selective client hydration islands without mutating core state.
- **`adapters/@objectcore/ui-web-components` (`OC-CTR-PLAT-004`, `OC-WS-W4-013`):** Renders framework-neutral Declarative Shadow DOM custom elements with `ElementInternals` ARIA verification snapshots.

### 4.3 Critical Non-Leakage Seams (`S20` Zero-`S02` Coupling & `S25` Capability Chain)

1. **`@objectcore/edge-strangler` (`S20`) Zero-`S02` Boundary (`INV-CUTOVER-004`):**
   `protocols/@objectcore/edge-strangler` (`S20`, `dependencies: ["S01", "S03", "S08", "S10", "S11", "S13"]`) intentionally omits `S02` from its package dependencies and MUST NEVER import `@objectcore/hypergraph-core` or `@objectcore/lattice-core`. Instead, `edge-strangler` constructs and exchanges `S03`/`S08` DTOs wrapping `[[S02::LatticeCoord]]` and `[[S02::ValidWindow]]` descriptors strictly via `@objectcore/fsm-engine` (`S03`) and `@objectcore/memory-ledger` (`S08`), preserving minimal coupling and acyclic boundaries.
2. **`@objectcore/migration-runner` (`S25`) Full Cutover Capability Chain:**
   `apps/@objectcore/migration-runner` (`S25`, `OC-WS-W5-007`) provisions the tenant execution `[[S01::CapabilityToken]]` via `[[S01::AttenuateCapability]]` for `[[S25::CertifyAndLaunchTenantCutover]]` carrying the four initialization/FSM capabilities `[OC-CAP-CUTOVER-INIT, OC-CAP-CUTOVER-ADVANCE, OC-CAP-FSM-INSTANCE-CREATE, OC-CAP-FSM-TRANSITION-EXECUTE]` **and** delegates the attenuated parent tenant capability chain covering `OC-CAP-CUTOVER-SHADOW`, `OC-CAP-CUTOVER-CDC-SYNC`, `OC-CAP-CUTOVER-ROLLBACK`, and `OC-CAP-CUTOVER-DECOMMISSION` across `[[S20::evaluateShadowTraffic]]`, `[[S20::syncCdcDelta]]`, `[[S20::triggerRollback]]`, and `[[S20::decommissionLegacy]]` (`C20`, `C25`).
