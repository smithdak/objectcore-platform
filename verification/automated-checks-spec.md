# Automated Structural, Cross-Reference & Naming Verification Specification (`objectcore.ai`)

> **Status:** Normative Specification (`M5`)  
> **Scope:** `objectcore.ai` Acceptance Criteria `AC-1`, `AC-2`, `AC-3`, Requirement `R5`, and Binary Gates `BG-02`–`BG-05`, `BG-07`  
> **Schemas Governed:** [`subsystem.schema.json`](../registry/schemas/subsystem.schema.json), [`contract.schema.json`](../registry/schemas/contract.schema.json), [`workstream.schema.json`](../registry/schemas/workstream.schema.json), [`glossary.schema.json`](../registry/schemas/glossary.schema.json)

---

## 1. CLI Execution Contract & Deterministic Output Format

All four automated verification checks (`verify_dag`, `verify_xref`, `verify_naming`, and `verify_judge_readiness`, orchestrated together by `run_e2e`) operate **strictly read-only** against the deliverable repository root and adhere to one uniform CLI and JSON output envelope:

| Flag / Field | Normative Specification |
|---|---|
| `--target <dir>` | Path to the `objectcore.ai` specification repository root under inspection |
| `--json` | Emit deterministic machine-readable JSON report to stdout |
| `-v` / `--verbose` | Emit detailed per-finding diagnostics in human-readable mode |
| `--patterns <path>` | Implemented CLI flag on `verify_naming` supplying the external JSON pattern configuration path (conceptually referred to as `--forbidden-patterns-file <path>` in normative architecture specs, with zero forbidden literals embedded in specification files) |
| Exit Code `0` | Verification passed (`passed: true`, `error_count: 0`) |
| Exit Code `1` | Verification failed with one or more structural, cross-reference, naming, or readiness errors |
| Exit Code `2` | Fatal invocation, missing schema, or unreadable target directory error |

---

## 2. Check 1 — `verify_dag` (Dependency Acyclicity & Work-Stream Seam Verifier)

`verify_dag` enforces `AC-1`, `R4.1`–`R4.4`, `INV-SYS-004`, and `BG-04` across `registry/subsystems/S*.json` and `registry/workstreams/WS-*.json`:

1. **Schema & Filename Parity:**
   - Validates every `registry/subsystems/S*.json` against [`subsystem.schema.json`](../registry/schemas/subsystem.schema.json) and verifies filename prefix matches `id`.
   - Validates every `registry/workstreams/WS-*.json` against [`workstream.schema.json`](../registry/schemas/workstream.schema.json) (requiring `workstream_id`, `wave` in `0..5`, single `owner_subsystem`, non-empty `owned_paths`, `depends_on`, `contracts_produced`, `contracts_consumed`, `mock_harness`, and `gate_id`).
2. **Graph Construction & Cycle Detection (Tarjan SCC + Kahn Topological Sort):**
   - Rejects unknown dependency targets (`DAG_UNKNOWN_DEP`), unknown `owner_subsystem` references (`WS_UNKNOWN_SUBSYSTEM`), and duplicate IDs (`DAG_DUPLICATE_ID`).
   - Runs iterative Tarjan Strongly Connected Components (SCC) and min-heap Kahn topological sort over **both** the subsystem graph (`S01`–`S26`) and the workstream graph (`OC-WS-*`), rejecting any self-loop (`DAG_SELF_LOOP`) or cycle (`DAG_CYCLE`).
3. **Topological & Layer Isolation Laws:**
   - Enforces `L0` empty dependencies (`S01` `L0_NON_EMPTY_DEPS`), layer monotonicity (`dep.layer <= node.layer`), wave monotonicity (`dep.wave <= ws.wave`), and `S15`–`S18` `L3` placement.
   - Forbids sibling `S15`–`S18` DXP adapter cross-imports, core-to-DXP-adapter dependencies, `S19` <-> `S15`–`S18` cross-family imports, `S19` sibling platform-adapter workstream cross-dependencies, and `L4` (`S09`, `S22`–`S26`) sibling application cross-imports.
4. **Disjoint Ownership & Requirement Coverage:**
   - Verifies zero overlap across all subsystems' `owned_target_packages` (`PACKAGE_OWNERSHIP_OVERLAP`) and zero overlap across workstreams' `owned_paths` within the same wave (`WAVE_PATH_OVERLAP`).
   - Confirms 100% coverage of `R1`–`R4` across both subsystems and workstreams (`MISSING_WORKSTREAM_REQ_COVERAGE`) with zero `ORPHAN_SUBSYSTEM` entries.

---

## 3. Check 2 — `verify_xref` (Cross-Reference, Schema, Link & Glossary Verifier)

`verify_xref` enforces `AC-2`, `R5.4`, and `BG-05` via a 7-stage deterministic pipeline:

1. **Stage 1–2 (Discovery & Schema Validation):** Loads `README.md`, `spec/**/*.md`, `verification/*.md`, `S*.json`, `C*.json`, `WS-*.json`, and [`registry/glossary/terms.json`](../registry/glossary/terms.json); validates all `C*.json` against [`contract.schema.json`](../registry/schemas/contract.schema.json) and `terms.json` against [`glossary.schema.json`](../registry/schemas/glossary.schema.json).
2. **Stage 3 (Canonical Definitions & Glossary Reconciliation):**
   - Registers primary definitions (`XREF_DUPLICATE_DEF` on collision) for `S01`–`S26`, subsystem `code`s, `extension_points[].point_id`, and `contracts[].contract_id`.
   - Requires every `S01`–`S26`, subsystem `OC-*` code, `OC-CTR-*`, and `OC-REG-*` to exist in `terms.json` (`XREF_MISSING_GLOSSARY_ENTRY`) with matching `owner_subsystem` (`XREF_GLOSSARY_MISMATCH`) and existing `defined_in` target path.
   - Loads glossary-defined `OC-CAP-*`, `OC-EVT-*`, `OC-FSM-*`, `OC-PROOF-*`, `OC-WS-*`, `OC-GATE-*`, `OC-HARNESS-*`, `OC-JUDGE-*`, and `INV-*` entries into the canonical symbol table.
3. **Stage 4 (Symbol Reference Scan):** Scans all Markdown specs and non-schema JSON strings for tokens matching `` `(?:OC|INV)-[A-Z0-9-]+` `` or `` `S[0-9]{2}` `` (masking URLs, digests, template tokens containing `*`/`{}`/`<>`/`..`/`NNN`, and backticked regex spans in `verification/automated-checks-spec.md`), rejecting any undefined reference (`XREF_DANGLING_SYMBOL`).
4. **Stage 5 (Markdown Links & Exact GitHub Heading Anchors):** Validates all relative Markdown links for containment inside the deliverable root (`XREF_BROKEN_LINK`) and exact heading slug anchor matching (`XREF_BROKEN_ANCHOR`).
5. **Stage 6 (Zero Orphan Contracts):** Verifies every `OC-CTR-*` contract has a valid `owner_subsystem`, appears in that subsystem's `exports`, is cited in `README.md` or `spec/*.md`, and exists in `terms.json` or a peer registry file (`XREF_ORPHAN_CONTRACT`).
6. **Stage 7 (Zero Completion Markers):** Enforces zero `TBD`, `TODO`, `FIXME`, or `placeholder` markers outside negative meta-rules and backticked/quoted pattern references (`XREF_BANNED_MARKER`).

---

## 4. Check 3 — `verify_naming` (Canonical Naming, Spec-Only & Externalized Forbidden-Pattern Verifier)

`verify_naming` enforces `AC-3`, `R5.1`–`R5.3`, and `BG-03` using an **externalized pattern configuration** supplied via its implemented CLI flag `--patterns <path>` (conceptually referred to as `--forbidden-patterns-file <path>` in normative architectural documentation, not as an implemented CLI flag on `verify_naming.py`), ensuring zero prohibited literal strings are embedded inside the specification repository:

1. **Specification-Only File Allowlist (`NAME_FORBIDDEN_FILE`):**
   - Permits only UTF-8 `.md` files and `.json` files under `registry/`.
   - Rejects all implementation source extensions and build/workspace manifest filenames on disk within the specification repo.
2. **Canonical `objectcore.ai` & `@objectcore/*` Naming (`NAME_MISSING_CANONICAL`, `NAME_BRAND_DRIFT`, `NAME_INVALID_PACKAGE_SCOPE`):**
   - Verifies `objectcore.ai` is present in `README.md` and [`spec/00-system-axioms-and-topology.md`](../spec/00-system-axioms-and-topology.md), and `@objectcore/` is used for all target monorepo package paths across `packages/`, `protocols/`, `adapters/`, `apps/`, `contracts/`, and `tooling/`.
   - Rejects brand-drift variants and unpermitted package scopes.
3. **Externalized `--patterns <path>` Schema (Normative Alias: `--forbidden-patterns-file`):**
   The external JSON configuration passed via `--patterns <path>` conforms to:
   - `canonical`: `{ required_platform_name, required_package_scope, required_in_files[], disallowed_brand_variants[] }`
   - `allowed_baselines`: permitted structural monorepo baseline identifiers (`["tanstack", "vercel"]`)
   - `file_policy`: `{ allowed_extensions[], json_allowed_path_prefixes[], forbidden_extensions[], forbidden_filenames[] }`
   - `rules[]`: array of externalized detection rules `{ id, category, severity, match_mode, normalized_tokens[], patterns[], allowed_path_globs[], disallowed_cooccurrence_patterns[] }` covering:
     - `FP-CODEBASE-001` (normalized & regex scan for prohibited external project identifiers)
     - `FP-LEGACY-*` (`legacy_objectcore_reference` case-insensitive scan against references to any prior codebase)
     - `FP-LOCAL-PATH-001` (rejection of workstation-local filesystem paths and `file` URI schemes)
     - `FP-DXP-RUNTIME-UNCONDITIONAL` (unconditional rejection of third-party CMS/DXP runtime dependencies and scopes)
     - `FP-DXP-MIGRATION-SCOPED` (scoped migration source platform names allowed strictly inside migration specs/adapters/registries and prohibited from co-occurring with runtime-dependency phrasing)

---

## 5. Check 4 — `verify_judge_readiness` & `schema_validator`

- **`schema_validator`:** Validates `S01`–`S26`, `C01`–`C26`, `WS-*.json`, and `registry/glossary/terms.json` offline against the four Draft 2020-12 schemas in `registry/schemas/`, enforcing strict `additionalProperties: false`, `uniqueItems`, integer/boolean separation, and `allOf` conditionals.
- **`verify_judge_readiness`:** Evaluates structural completeness (`17` required Markdown files, `5` required registry files, `26` subsystems, `26` contract groups, `46` pinned `OC-CTR-*` contracts, `5` `OC-REG-*` registries, all `0`–`5` waves and `S01`–`S26` workstream coverage), equal-class `S10`/`S11` vendor neutrality, `D1`–`D5` specification probes (`100` points total), and automated binary gates (`BG-02`, `BG-07`).
