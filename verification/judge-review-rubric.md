# Independent Agent-as-Judge Review Rubric (`OC-JUDGE-RUBRIC-001`)

> **Status:** Normative Specification (`M5`)  
> **Scope:** `objectcore.ai` Acceptance Criteria (Independent Agent-as-Judge Review), `R1`–`R5`  
> **Companions:** [`automated-checks-spec.md`](automated-checks-spec.md), [`README.md`](../README.md)

---

## 1. Scoring Scale & Passing Thresholds (`100` Points + `7` Binary Gates)

An independent reviewer agent (separate from the authoring agents) evaluates the complete `objectcore.ai` specification repository against a total score of 100 points across five weighted dimensions (`D1`–`D5`) and seven mandatory binary pass/fail gates (`BG-01`–`BG-07`):

- **Total Score:** Scored out of 100 points across `D1`–`D5`.
- **Overall Passing Threshold:** Minimum overall total score >= 90 out of 100 points.
- **Per-Dimension Floor:** Every dimension must achieve a minimum floor >= 80% of its weight (`D1 >= 20/25`, `D2 >= 16/20`, `D3 >= 16/20`, `D4 >= 12/15`, `D5 >= 16/20`).
- **Critical Defects & Interfaces:** Maximum `0` unresolved critical defects and `0` hand-waved interfaces; all seven binary gates (`BG-01`–`BG-07`) must pass.

---

## 2. Five Weighted Evaluation Dimensions (`D1`–`D5`)

| ID | Dimension | Weight | Minimum Floor (`>= 80%`) | Requirements Covered |
|---|---|---|---|---|
| `D1` | First-Principles Completeness Across Meta-Experience OS (`S01`–`S09`) & Agentic Company (`S21`–`S26`) | `D1` weight 25 points | `20` points | `R1`, `R3` |
| `D2` | Unified Canonical Migration IR (`S10`) & Equal Pluggable DXP Adapters (`S11`–`S13`, `S15`–`S18`, `S20`) | `D2` weight 20 points | `16` points | `R2` |
| `D3` | Proven Multi-Agent Parallel Build Readiness (`WS-*.json`, `spec/12`, `spec/13`, `S19`) | `D3` weight 20 points | `16` points | `R4` |
| `D4` | Rapid Evolvability, Additive Schemas, Codecs & Epoch Hot-Swap (`S10`, `S14`, `spec/12`) | `D4` weight 15 points | `12` points | `R4` |
| `D5` | Category-Defining Polish, Originality & Non-Reference Compliance (`README.md`, `spec/00`–`13`, `verification/*`) | `D5` weight 20 points | `16` points | `R5`, `AC-1`–`AC-3` |

### 2.1 Detailed Sub-Criteria Checklist (`D1`–`D5`)

- **`D1` (`25` points):**
  - `D1.1` (`5` pts): `S02` bi-temporal hypergraph (`tx_time`, `valid_time`), 4D `BRLC` lattice, CoW `SpeculativeBranch`, and semantic conflict resolution ([`spec/02`](../spec/02-bitemporal-hypergraph-lattice.md)).
  - `D1.2` (`5` pts): `S03` formal executable hierarchical/orthogonal `StatechartSpec` (lifecycle, publishing, sign-off), static deadlock/reachability verification, and `S01` `ProofCarryingGuard`s ([`spec/03`](../spec/03-executable-state-machines.md)).
  - `D1.3` (`5` pts): `S05` neuro-symbolic Datalog/SMT symbolic veto dominance, causal counterfactual uplift (`StructuralCausalModel`), and `A0`–`A4` autonomy governor + `S06` single-source dual-surface compilation (`HumanExperienceIR` + `AgentSurfaceIR` + `CrossSurfaceParityProof`) ([`spec/05`](../spec/05-neuro-symbolic-decision-autonomy.md), [`spec/06`](../spec/06-dual-surface-compiler.md)).
  - `D1.4` (`5` pts): `S01` immutable TCB (`OC-TCB-KERNEL`: `PrincipalId`, `CapabilityToken`, `ConstitutionalAxiom`, `ProofReceipt`, `SelfImprovementAdmissionGate`), `S04` universal verification-as-proof (design/WCAG a11y, evidence-bound `ClaimNode` closure, PoP edge render attestation), `S07` native agent protocols (`OCAP`/`MCP`/`A2A` with dry-run/simulate), `S08` bounded episodic/procedural memory + crypto-erasure + quarantine, and `S09` Human Mission Control (`BlastRadiusGraphDiff`, `ApprovalDossier`, autonomy dial, circuit breaker) ([`spec/01`](../spec/01-tcb-kernel-and-trust-model.md), [`spec/04`](../spec/04-verification-as-proof-compiler.md), [`spec/07`](../spec/07-native-agent-protocols.md)–[`spec/09`](../spec/09-human-mission-control.md)).
  - `D1.5` (`5` pts): `S21`–`S26` Autonomous Agentic Company operating `objectcore.ai` on ObjectCore from Day 1 (`GenesisBootSequence`, `AgentActionEnvelope`, `M-of-N` human TCB custody, `AutonomyBudget`, Engineering/Experience-Growth/Delivery teams, and `OBSERVE -> BRANCH -> PROVE & REPLAY -> BOUNDED PROMOTE` closed-loop self-improvement) ([`spec/11`](../spec/11-autonomous-agentic-company.md)).
- **`D2` (`20` points):**
  - `D2.1` (`5` pts): `S10` `IRBundle` (`OC-CTR-IR-001`–`002`) covering all 8 canonical ingestion domains ([`spec/10`](../spec/10-unified-dxp-migration-engine.md)).
  - `D2.2` (`6` pts): `S11` zero-privilege 5-method `DXPAdapterContract` + `ConformanceHarness` + `S14` `OC-REG-DXP-ADAPTER` + equal-class `Sitecore` (`S15`), `Umbraco` (`S16`), `Optimizely` (`S17`), and Generic (`S18`) adapters.
  - `D2.3` (`4` pts): `S12` semantic lifting (`QuarantinedEffect`), deduplication, and lossless `LiftTraceMap` (`OC-CTR-LIFT-001`).
  - `D2.4` (`5` pts): `S13` TCB-signed `MigrationParityCertificate` (`Cert_Routing`, `Cert_Semantic`, `Cert_Behavior`) and `S20` `CutoverFSM` shadow-eval parity gating, CDC delta sync, and sub-second rollback (`OC-CTR-CUTOVER-001`).
- **`D3` (`20` points):**
  - `D3.1` (`5` pts): TanStack pure-core/micro-adapter + Vercel `pnpm`/Turborepo/`turbo boundaries` monorepo blueprint with `@objectcore/*` and `S19` `OC-CTR-PLAT-001`–`004` ([`spec/13`](../spec/13-target-monorepo-blueprint.md)).
  - `D3.2` (`5` pts): Formal `OC-CTR-*` and `OC-REG-*` contracts with unambiguous ownership seams ([`spec/12`](../spec/12-parallel-build-and-evolution.md)).
  - `D3.3` (`5` pts): Disjoint 1-package-1-stream ownership (`WS-*.json`) with zero same-wave collisions.
  - `D3.4` (`5` pts): Acyclic Wave 0–5 build DAG + 7 deterministic mock/stub contract harnesses.
- **`D4` (`15` points):**
  - `D4.1` (`4` pts): Additive-only wire/IR evolution + unknown-variant preservation (`_preservedExtensions` / `IRUnknownFieldBag`).
  - `D4.2` (`4` pts): Algebraic `(major, minor, cap_vec)` version/capability meet & Layer-0 attenuated `CapabilityToken` checks.
  - `D4.3` (`4` pts): Bidirectional automated migration `Codec<V_n, V_{n+1}>` with round-trip and invariant preservation laws.
  - `D4.4` (`3` pts): `S14` `OC-CTR-EXT-001`–`002` 4-phase epoch-draining hot-swap strictly isolated from immutable Layer-0 TCB (`S01`).
- **`D5` (`20` points):**
  - `D5.1` (`6` pts): First-principles originality for `objectcore.ai` beyond legacy CMS/DXP runtime foundations ([`spec/00`](../spec/00-system-axioms-and-topology.md)).
  - `D5.2` (`5` pts): Cross-document structural cohesion & complete `R1`–`R5` traceability matrix in [`README.md`](../README.md) + `spec/00`–`13`.
  - `D5.3` (`5` pts): Zero dangling symbols, zero banned markers, zero hand-waved interfaces verified via `verify_dag`, `verify_xref`, and `verify_naming` ([`automated-checks-spec.md`](automated-checks-spec.md)).
  - `D5.4` (`4` pts): Canonical `objectcore.ai` / `@objectcore/*` naming, non-reference compliance, and rubric alignment (`OC-JUDGE-RUBRIC-001`).

---

## 3. Seven Mandatory Binary Gates (`BG-01`–`BG-07`)

Failure of **any** single binary gate causes immediate rubric rejection regardless of numeric score:

- **`BG-01` — Zero Unresolved Critical Defects:** Independent judge review and automated readiness verification find zero unresolved critical defects.
- **`BG-02` — Zero Hand-Waved Interfaces:** Specification and registry files contain zero TBD, TODO, FIXME, or placeholder markers and zero stub specification files.
- **`BG-03` — Zero Forbidden References:** `verify_naming` exits `0` with zero forbidden codebase references, zero local workstation paths, and canonical `objectcore.ai` / `@objectcore/*` naming.
- **`BG-04` — Zero Circular Dependencies & Ownership Collisions:** `verify_dag` exits `0` with zero dependency cycles, zero layer/wave inversions, and zero same-wave path overlaps.
- **`BG-05` — Zero Dangling Symbols & Orphan Contracts:** `verify_xref` exits `0` with zero undefined `OC-*`/`INV-*`/`S01`–`S26` symbols, zero broken Markdown links/anchors, and zero orphan contracts.
- **`BG-06` — Rubric Score Thresholds:** Overall judge score reaches `>= 90` out of `100` points AND every dimension `D1`–`D5` achieves `>= 80%` of its weight.
- **`BG-07` — Zero Third-Party CMS/DXP Core Runtime:** No core subsystem (`S01`–`S14`) depends on any third-party CMS/DXP framework or runtime foundation.
