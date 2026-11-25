# Spec 10 — Unified Autonomous DXP Migration Engine & Platform Micro-Adapters (`S10`–`S13`, `S15`–`S20`)

> **Status:** Normative Specification (`M3`)  
> **Scope:** `objectcore.ai` Requirement `R2` (`R2-F01`–`R2-F18`), `R4.1`, `R4.6`–`R4.8`  
> **Subsystems:** [`S10`](../registry/subsystems/S10-ingest-ir.json) (`L1`), [`S11`](../registry/subsystems/S11-adapter-spi.json) (`L1`), [`S12`](../registry/subsystems/S12-lifter-engine.json) (`L2`), [`S13`](../registry/subsystems/S13-parity-prover.json) (`L2`), [`S15`](../registry/subsystems/S15-adapter-sitecore.json)–[`S18`](../registry/subsystems/S18-adapter-generic-dxp.json) (`L3`), [`S19`](../registry/subsystems/S19-platform-adapters.json) (`L3`), [`S20`](../registry/subsystems/S20-cutover-orchestrator.json) (`L3`)  
> **Contracts:** [`C10`](../registry/contracts/C10-ir-contracts.json), [`C11`](../registry/contracts/C11-spi-contracts.json), [`C12`](../registry/contracts/C12-lifter-contracts.json), [`C13`](../registry/contracts/C13-parity-contracts.json), [`C15`](../registry/contracts/C15-sitecore-contracts.json)–[`C18`](../registry/contracts/C18-generic-dxp-contracts.json), [`C19`](../registry/contracts/C19-platform-contracts.json), [`C20`](../registry/contracts/C20-cutover-contracts.json)

---

## 1. Architectural Thesis, Equal-Class Mandate & Acyclic Topology

The `objectcore.ai` Autonomous DXP Migration Engine ingests legacy Digital Experience Platforms (DXPs) and arbitrary web/API sources through a **single, vendor-agnostic, content-addressed Intermediate Representation (`S10`)** and a **zero-privilege Service Provider Interface (`S11`)**, lifts them onto isolated [`S02`](02-bitemporal-hypergraph-lattice.md) speculative branches (`S12`), proves end-to-end equivalence across routing, semantics, and dual-surface behavior via cryptographic certificates (`S13`), and executes proof-gated zero-downtime strangler-fig edge cutover (`S20`)—paired with thin runtime and UI micro-adapters (`S19`) adhering to the TanStack pure-core + micro-adapter split established in [Spec 00](00-system-axioms-and-topology.md).

### 1.1 Equal-Class Adapter Mandate (`INV-SYS-009`)

1. **Zero Core Coupling:** `S10` (`OC-INGEST-IR`), `S11` (`OC-ADAPTER-SPI`), `S12` (`OC-LIFTER-ENGINE`), `S13` (`OC-PARITY-PROVER`), `S19` (`OC-PLATFORM-ADAPTERS`), and `S20` (`OC-CUTOVER-ORCHESTRATOR`) contain zero vendor-specific types, zero vendor-branching logic, and zero imports from [`S15`](../registry/subsystems/S15-adapter-sitecore.json)–[`S18`](../registry/subsystems/S18-adapter-generic-dxp.json).
2. **Equal-Class Symmetry:** Sitecore (`S15`), Umbraco (`S16`), Optimizely (`S17`), and Generic Protocol/Crawl (`S18`) adapters execute with identical Layer-3 isolation (`tcb_ring: "L3-adapter-ring"`), identical read-only capability bounds, and identical `OC-CTR-SPI-001` / `OC-CTR-SPI-002` conformance requirements. None is privileged or foundational to ObjectCore's runtime.
3. **Quarantine Boundary:** Vendor source identifiers, template/content GUIDs, and unliftable imperative code are structurally isolated inside `S10::SourceProvenance` (`source_system_kind`, `source_locator`) and `S10::OpaqueFragment` (`source_dialect_hint`, `raw_payload_ref`), verified by `S11::AuditZeroVendorLeakage`.

### 1.2 Strictly Acyclic Dependency & Potential Descent (`L1`–`L3`)

Every M3 subsystem satisfies the potential descent theorem $\Phi(v) < \Phi(u)$ from [Spec 00](00-system-axioms-and-topology.md#23-formal-proof-of-zero-cycle-guarantee) ($\Phi(u) = 100 \cdot L(u) + \rho(u)$):

| Subsystem | Code | Layer ($L, \rho, \Phi$) | Target `@objectcore/*` Packages | Dependencies | Exported Contracts |
|---|---|---|---|---|---|
| `S10` | `OC-INGEST-IR` | `L1` ($\rho=10, \Phi=110$) | `packages/@objectcore/canonical-ir` | `[]` | `OC-CTR-IR-001`, `OC-CTR-IR-002` |
| `S11` | `OC-ADAPTER-SPI` | `L1` ($\rho=11, \Phi=111$) | `packages/@objectcore/adapter-spi` | `S10` | `OC-CTR-SPI-001`, `OC-CTR-SPI-002` |
| `S12` | `OC-LIFTER-ENGINE` | `L2` ($\rho=33, \Phi=233$) | `packages/@objectcore/migration-lifter` | `S01`, `S02`, `S03`, `S05`, `S10` | `OC-CTR-LIFT-001` |
| `S13` | `OC-PARITY-PROVER` | `L2` ($\rho=34, \Phi=234$) | `packages/@objectcore/migration-parity` | `S01`, `S02`, `S04`, `S10`, `S12` | `OC-CTR-PARITY-001` |
| `S19` | `OC-PLATFORM-ADAPTERS` | `L3` ($\rho=42, \Phi=342$) | `adapters/@objectcore/{runtime-vercel-edge,runtime-node,ui-react,ui-web-components}` | `S01`, `S06`, `S07`, `S14` | `OC-CTR-PLAT-001`..`004` |
| `S20` | `OC-CUTOVER-ORCHESTRATOR` | `L3` ($\rho=44, \Phi=344$) | `protocols/@objectcore/edge-strangler` | `S01`, `S03`, `S08`, `S10`, `S11`, `S13` | `OC-CTR-CUTOVER-001` |
| `S15` | `OC-ADAPTER-SITECORE` | `L3` ($\rho=46, \Phi=346$) | `adapters/@objectcore/dxp-sitecore` | `S10`, `S11`, `S14` | `OC-CTR-DXP-001` |
| `S16` | `OC-ADAPTER-UMBRACO` | `L3` ($\rho=47, \Phi=347$) | `adapters/@objectcore/dxp-umbraco` | `S10`, `S11`, `S14` | `OC-CTR-DXP-002` |
| `S17` | `OC-ADAPTER-OPTIMIZELY` | `L3` ($\rho=48, \Phi=348$) | `adapters/@objectcore/dxp-optimizely` | `S10`, `S11`, `S14` | `OC-CTR-DXP-003` |
| `S18` | `OC-ADAPTER-GENERIC-DXP` | `L3` ($\rho=49, \Phi=349$) | `adapters/@objectcore/dxp-generic-web` | `S10`, `S11`, `S14` | `OC-CTR-DXP-004` |

**Two Critical Acyclic Seams:**
1. **`IRDomainKind` & `IRDeltaEvent` in `S10` (`OC-CTR-IR-002`):** Because `S12` depends on `S10` and does NOT depend on `S11`, `IRDomainKind` and `IRDeltaEvent` (carrying `checkpoint_cursor: string` and `checkpoint_digest: IRDigest` rather than `S11::Checkpoint`) are owned by `S10`. Consequently, `S11`, `S12`, and `S20` all import `IRDomainKind` and `IRDeltaEvent` cleanly from `S10` without introducing an `S12 -> S11` edge.
2. **`OC-REG-DXP-ADAPTER` Owned by `S14` (`OC-EXTENSION-REGISTRY`):** `S14` (`L2`, $\rho=32$, `spec/05-neuro-symbolic-decision-autonomy.md`) is the sole primary owner of the `OC-REG-*` extension registry family (`OC-CTR-EXT-001`, `OC-CTR-EXT-002`, `OC-REG-DXP-ADAPTER`). `S11` (`L1`) exports `OC-CTR-SPI-001` and `OC-CTR-SPI-002`, declares extension port `OC-EXT-SPI-ADAPTER`, and defines `DXPAdapterRegistrationDescriptor` (`target_registry_family: "OC-REG-DXP-ADAPTER"`). Layer-3 adapters (`S15`–`S18`) pass `S11::selfTestConformance` and register into `S14`'s `OC-REG-DXP-ADAPTER` via `OC-CTR-EXT-001`.

---

## 2. Unified Canonical Ingestion IR (`S10`: `OC-INGEST-IR`, `C10`)

`S10` is a zero-dependency (`dependencies: []`) Layer-1 leaf package (`packages/@objectcore/canonical-ir`) exporting [`OC-CTR-IR-001`](../registry/contracts/C10-ir-contracts.json) and `OC-CTR-IR-002`.

### 2.1 Self-Contained Cryptographic Alignment with `S01`

Although `S10` has `dependencies: []` and does not import [`S01`](01-tcb-kernel-and-trust-model.md), `S10`'s `IRHashAlg` (`"blake3-256" | "sha2-256"`), `IRDigestDomain` (`"ir-bundle" | "ir-trace" | "ir-blob"`), and `IRDigest` construct preimages identically to [`S01::ComputeCanonicalDigest`](../registry/contracts/C01-tcb-contracts.json):
$$\text{Preimage}(\text{domain}, B) = \text{UTF8}(\text{"oc:v1:"} \parallel \text{domain} \parallel \text{":"}) \parallel \text{u64be}(|B|) \parallel B$$
where $B$ is encoded using `OC-CANON-CBOR-v1` (with `OC-CANON-JSON-v1` parity). Because `"ir-bundle"` is a registered `[[S01::DomainKind]]`, `S12`, `S13`, and `S20` pass `IRBundle.bundle_hash` directly into `[[S01::ComputeCanonicalDigest]]` and `[[S01::ProofReceipt]]` with zero impedance mismatch. Conversely, `IRBehavioralTraceBundle.bundle_hash` (`[[S10::IRDigest]]` with `domain: "ir-trace"`) is preserved verbatim as `MigrationParityCertificate.baseline_hash` (`[[S10::IRDigest]]`), while `cert_digest` is computed via `[[S01::ComputeCanonicalDigest]]` under registered `[[S01::DomainKind]]` `"parity-cert"` committing to `(ir_bundle_hash, baseline_hash, r1_branch_commit_hash)`.

### 2.2 `OC-CTR-IR-001`: `IRBundle` & All 8 Algebraic Domains

`IRBundle` aggregates canonically sorted collections across all 8 domains plus `provenance_index: Map<IRNodeId, SourceProvenance>`, `dangling_refs: DanglingExternalRef[]`, and `unknown_extensions: IRUnknownFieldBag` (`Map<string, IRCanonicalValue>`):

| # | Domain | Primary Algebraic Types (`C10`) | Key Structure & Semantics | Normative Invariant |
|---|---|---|---|---|
| 1 | **Schemas & Content** (`R2-F01`) | `IRSchema`, `IRFieldSpec`, `IRFieldType`, `RefinementFieldType`, `IRRefinementPredicate`, `IREntity` | `IRFieldType` algebraic sum (`Primitive \| Product \| Sum \| Collection \| Refinement \| UnknownType`, with `RefinementFieldType` binding `base: IRFieldType` and `predicates: IRRefinementPredicate[]`); `IRSchema` supports `inheritance_parent_ids` and `composition_mixin_ids`; `IREntity` separates `shared_fields` from `localized_fields[LocaleTag]` with `is_fallback_shared`. | `INV-IR-003`: Every `IREntity.schema_id` resolves in `schemas` or `dangling_refs`; `Refinement` predicates are pure & decidable. |
| 2 | **Purity-Tagged Layout Composition AST** (`R2-F02`) | `IRCompositionTree`, `IRCompositionNode`, `ComponentSignature`, `IRTypedValue`, `IRDataBinding`, `OpaqueFragment`, `IRPurityTag` | `IRPurityTag ∈ {pure_data, hybrid, opaque_imperative}`. Nodes carry `slot_name`, `order_index`, `component_intent`, typed `props`, `data_bindings`, optional `residual_template_ast_or_markup: OpaqueFragment`, and `children`. `OpaqueFragment` isolates `extracted_free_variables`, `side_effect_markers`, and `raw_payload_ref: BlobRef`. | `INV-IR-004`: `purity == "pure_data" <=> residual_template_ast_or_markup == null`; `purity ∈ {"hybrid", "opaque_imperative"} => residual != null`. |
| 3 | **Total-Function Personalization AST** (`R2-F03`) | `IRExperiencePolicy`, `IRDecisionTree`, `BranchNode`, `LeafNode`, `IRPredicate`, `OpaquePredicate`, `ExperienceAction`, `PolicyScopeRef` | `IRDecisionTree` (`BranchNode \| LeafNode`) over bounded `IRPredicate` AST (`And`, `Or`, `Not`, `ContextCompare`, `AudienceSegmentRef`, `GeoFence`, `TemporalWindow`, `OpaquePredicate` with `fallback_result: boolean`) returning `ExperienceAction` (`RenderVariant \| HideNode \| RedirectAction \| SetContextAttribute \| CompositeAction \| NoOp`) plus mandatory `default_action`. | `INV-IR-005` (**Totality**): Every root-to-leaf path terminates at a `LeafNode`, `default_action` is non-null, and every `OpaquePredicate` supplies deterministic `fallback_result` evaluation. |
| 4 | **Workflows & In-Flight State** (`R2-F04`) | `IRWorkflow`, `IRWorkflowState`, `IRWorkflowTransition`, `IRInFlightWorkflowSnapshot` | Captures finite states (`is_terminal`, `is_published_equivalent`), guarded transitions (`allowed_role_ids`, `guard_predicates`, `side_effect_refs`), and active `in_flight_instances` (`target_entity_id`, `entity_revision`, `current_state_id`, `pending_approvals`, `payload_digest`). | `INV-IR-006`: `initial_state_id ∈ states`; every transition endpoint and in-flight `current_state_id` resolves in `states`. |
| 5 | **Routing, Redirects & Precedence Lattice** (`R2-F05`) | `IRRouteTable`, `IRHostBinding`, `IRRouteEntry`, `RouteSpecificityTuple`, `RouteDisposition` | Totally ordered route table with `host_bindings` and `entries` carrying `specificity_tuple { exact_literal_segs, param_segs, wildcard_segs }`, `disposition ∈ {Serve200, Redirect3xx, Gone410, CustomStatus}`, `canonical_url`, `hreflang_alternates`, and `preserve_query_string`. `host_specificity(host_pattern)` is defined as `(is_exact_host DESC, non_wildcard_label_count DESC, pattern_length DESC)`. | `INV-IR-007`: Strict total ordering `(host_specificity DESC, exact_literal_segs DESC, param_segs ASC, wildcard_segs ASC, precedence_rank ASC, route_id ASC)`; `E_IR_ROUTE_AMBIGUOUS` triggers on colliding `(host_pattern, path_pattern, query_matchers, locale, precedence_rank)` prior to deterministic `route_id ASC` tie-breaking; zero redirect cycles. |
| 6 | **Media & Assets** (`R2-F06`) | `IRAsset`, `FocalRect`, `AssetLocaleMeta`, `AssetUsageEdge` | Every asset binds `sha256_hex`, optional 64-bit DCT `phash_hex`, `byte_length`, `mime_type`, dimensions, normalized `FocalRect { x_norm, y_norm, width_norm, height_norm }`, `localized_metadata`, `content_blob_ref`, and `usage_edges`. | `INV-IR-008`: `sha256_hex` matches `content_blob_ref`; `FocalRect` satisfies $0 \le x\_norm, y\_norm \le 1$, $0 < width\_norm, height\_norm \le 1$, $x\_norm + width\_norm \le 1$, $y\_norm + height\_norm \le 1$; `usage_edges` close or declare `dangling_refs`. |
| 7 | **RBAC / ABAC Identity & OIDC** (`R2-F07`) | `IRIdentityPolicy`, `OIDCMappingDescriptor`, `IRABACRule`, `IRABACAction` | Maps roles, groups, and claim principals into explicit `allow`/`deny` `IRABACRule`s and secret-free `OIDCMappingDescriptor` (`issuer_hint`, `claim_key`, `claim_values`, `suggested_capability_class`). | `INV-IR-009`: Explicit `deny` overrides `allow`; zero raw passwords, private keys, or secrets permitted (`E_IR_SECRET_LEAK_DETECTED`). |
| 8 | **Behavioral Side-Effects** (`R2-F08`) | `IRSideEffect`, `IRSearchIndexSpec`, `IRFormSpec`, `EndpointDescriptor`, `PIIClassification`, `IdempotencyHint` | Captures `form_submission`, `search_index`, `webhook`, `external_api`, `scheduled_job`, and `auth_callback` contracts with `pii_classification`, `idempotency_hint` (`read_only_probe \| side_effecting_sandbox_only \| non_probing`), and optional `quarantined_opaque`. | `INV-IR-010`: Non-null `pii_classification` and `idempotency_hint`; `form_submission` populates `form_schema` and `search_index` populates `search_schema` unless tagged `quarantined_opaque`. |

**`OC-CTR-IR-001` Operations (`public-pure`):** `ComputeIRBundleHash`, `ValidateIRBundle`, `CheckReferentialClosure`.

### 2.3 `OC-CTR-IR-002`: `IRBehavioralTraceBundle`, `IRDeltaEvent` & `Codec<V_n, V_{n+1}>`

- **`IRBehavioralTraceBundle`:** Content-addressed map `traces: Map<RouteProbeKey, BehavioralTraceEntry>` keyed by `(method, normalized_path, query_canonical, persona_id, locale, viewport_profile)`. Each entry records HTTP status/headers/redirects, `rendered_dom_digest`, `rendered_dom_snapshot`, `StructuredContentDigest` (title, meta, canonical, `hreflang_links`, headings, JSON-LD, ARIA landmarks, internal links), `PersonaEvaluationTrace[]`, and non-mutating `SideEffectProbeOutcome[]`.
- **`IRDeltaEvent` & `IRDomainKind`:** Emitted by `S11::delta` and consumed directly by `S12::applyDelta` and `S20::syncCdcDelta`. Each event binds `event_id`, monotonic `sequence_num`, `event_kind ∈ {Upsert, Delete, RouteChange, WorkflowTransition, AssetMutation}`, `domain: IRDomainKind`, `target_node_id: IRNodeId`, `provenance: SourceProvenance`, `checkpoint_cursor: string`, and `checkpoint_digest: IRDigest`.
- **Additive Evolution & Bidirectional `Codec<V_n, V_{n+1}>` (`OC-EXT-IR-CODEC`, `INV-IR-002`):**
  - Minor versions ($V_{1.k} \to V_{1.k+1}$) are strictly additive with `unknown_preservation: true` via `IRUnknownFieldBag` and `UnknownType`.
  - Major bumps ($V_n \to V_{n+1}$) require registered bidirectional `Codec`s (`UpgradeIRBundle`, `DowngradeIRBundle`, `VerifyCodecRoundTrip`) preserving $\text{Downgrade}(\text{Upgrade}(x)) =_{\text{canon}} x$ by stashing newer fields deterministically in `unknown_extensions` under the reserved `"__oc_codec_v"` key prefix (with `ValidateIRBundle` rejecting unescaped user-supplied `"__oc_codec_v"` keys via `E_IR_CANONICAL_ENCODING_FAILED` to prevent round-trip collisions).
  - **Canonical Default-Elision & Unknown-Variant Stability:** Under `OC-CANON-JSON-v1` / `OC-CANON-CBOR-v1`, `required: false` fields equal to their schema-declared `"default"` (including empty `_preservedExtensions: {}`) are elided prior to hashing, OR `Codec` tracks upgrade-synthesized defaults under `"__oc_codec_v"` so `Downgrade(Upgrade(x))` yields bit-identical canonical bytes (`Law C1`). Open string-tagged discriminant fields outside `UnknownType` preserve unrecognized variant strings verbatim across relays and codecs (never normalizing to `"UNKNOWN"`).
- **`OC-CTR-IR-002` Operations (`public-pure`):** `ComputeBehavioralTraceHash`, `UpgradeIRBundle`, `DowngradeIRBundle`, `VerifyCodecRoundTrip`.

**`S10` Error Codes (`E_IR_*`), Events & Invariants:**  
`E_IR_CANONICAL_ENCODING_FAILED`, `E_IR_DIGEST_MISMATCH`, `E_IR_DANGLING_REF_UNDECLARED`, `E_IR_POLICY_NOT_TOTAL`, `E_IR_WORKFLOW_ORPHAN_STATE`, `E_IR_ROUTE_AMBIGUOUS`, `E_IR_ROUTE_REDIRECT_CYCLE`, `E_IR_PURITY_INVARIANT_VIOLATED`, `E_IR_ASSET_DIGEST_INVALID`, `E_IR_FOCAL_RECT_OUT_OF_BOUNDS`, `E_IR_SECRET_LEAK_DETECTED`, `E_IR_CODEC_UNREGISTERED`, `E_IR_CODEC_ROUNDTRIP_LOSS`.  
Events: `OC-EVT-IR-BUNDLE-VALIDATED`, `OC-EVT-IR-CODEC-TRANSFORMED`.  
Invariants: `INV-IR-001` (Zero-Vendor-Leakage Purity), `INV-IR-002` (Canonical Hash & Codec Round-Trip), `INV-IR-003` (Schemas/Content Closure), `INV-IR-004` (Layout Purity), `INV-IR-005` (Personalization Totality), `INV-IR-006` (Workflow Reachability), `INV-IR-007` (Route Total Order & Cycle-Freedom), `INV-IR-008` (Asset Digest & Focal Bounds), `INV-IR-009` (Secret-Free RBAC/ABAC), `INV-IR-010` (Side-Effect PII & Probe Safety).

---

## 3. Pluggable Source Adapter SPI & Conformance Harness (`S11`: `OC-ADAPTER-SPI`, `C11`)

`S11` (`packages/@objectcore/adapter-spi`, Layer `L1`, `dependencies: ["S10"]`) defines the zero-privilege `DXPAdapterContract` (`OC-CTR-SPI-001`) and black-box `ConformanceHarness` (`OC-CTR-SPI-002`).

### 3.1 `OC-CTR-SPI-001`: 5-Method `DXPAdapterContract`

Every source adapter (`S15`–`S18` and future third-party adapters) implements the exact same five operations accepting `ConnectionSpec` (`read_only_enforced: true`, vault-referenced `auth_secret_ref`):

1. **`probe(ProbeInput { conn }) -> AdapterCapabilityManifest`** (`OC-CAP-SPI-PROBE`, `idempotent`, `effectful-attested`): Discovers source version, supported `IRDomainKind[]`, `IRFidelityTier`, `supports_cdc`, `rate_limit_profile`, and `declared_degradation_modes` with zero mutations.
2. **`snapshot(SnapshotInput { conn, scope, checkpoint }) -> SnapshotChunkResult`** (`OC-CAP-SPI-SNAPSHOT`, `idempotent-with-key`, `effectful-attested`): Streams deterministic partitioned `IRChunk`s (`partial_bundle: IRBundle`, `checkpoint: Checkpoint`, `warnings: AdapterWarning[]`). Resuming from any `Checkpoint` produces disjoint chunks whose folded `IRBundle.bundle_hash` is bit-identical across retries (`INV-SPI-003`).
3. **`delta(DeltaInput { conn, since, max_events }) -> DeltaBatchResult`** (`OC-CAP-SPI-DELTA`, `idempotent-with-key`, `effectful-attested`): Returns strictly monotonic `S10::IRDeltaEvent[]` and `latest_checkpoint`, reporting `cdc_mode_used ∈ {"native_cdc", "polling_watermark", "degraded_unavailable"}`.
4. **`captureBehavioralBaseline(CaptureBaselineInput { conn, probes }) -> S10::IRBehavioralTraceBundle`** (`OC-CAP-SPI-BASELINE`, `idempotent`, `effectful-attested`): Evaluates `RouteProbeSet` across locales, personas, and viewports. Rejects any `SyntheticFormProbe` lacking `require_non_mutating_marker == true` and `probe_dry_run_headers` (`E_SPI_SOURCE_MUTATION_FORBIDDEN`, `INV-SPI-002`).
5. **`selfTestConformance(SelfTestInput { fixture }) -> AdapterConformanceReport`** (`OC-CAP-SPI-SELFTEST`, `pure`, `deterministic-pure`): Runs deterministic offline mock fixtures through `ConformanceHarness` with zero network I/O.

### 3.2 `OC-CTR-SPI-002`: `ConformanceHarness` & `S14` `OC-REG-DXP-ADAPTER` Registration Binding

- **`RunConformanceSuite` (`OC-CAP-SPI-CONFORMANCE`):** Verifies (1) deterministic replay (`snapshot_chunks_a` vs `snapshot_chunks_b`), (2) checkpoint resumption, (3) `S10::ValidateIRBundle` across all claimed domains, (4) `AuditZeroVendorLeakage`, (5) read-only probe enforcement, and (6) bounded graceful degradation across all 5 `FaultInjectionKind`s (`rate_limit_429`, `auth_expiry`, `partial_chunk`, `unliftable_fragment`, `cdc_gap`).
- **`AuditZeroVendorLeakage` (`public-pure`):** Walks the `IRBundle` and `IRBehavioralTraceBundle` ASTs *excluding* `provenance_index[*].{source_system_kind, source_locator, extraction_notes}` and `OpaqueFragment.{source_dialect_hint, raw_payload_ref}`, failing with `E_SPI_VENDOR_LEAKAGE_DETECTED` if any vendor-specific identifier leaks into core typed IR fields (`INV-SPI-001`).
- **Registration Handshake (`S15`–`S18` $\to$ `S14`):** After passing `selfTestConformance` (`INV-SPI-004`), an adapter's `RegisterWithExtensionRegistry` constructs and validates its `DXPAdapterRegistrationDescriptor` (`target_registry_family: "OC-REG-DXP-ADAPTER"`, binding `OC-EXT-SPI-ADAPTER`), passing `AdapterConformanceReport`, and `[[S14::ExtensionManifest]]` submission bundle for the L4/delivery caller, which pairs the bundle with `[[S04::ProofBundle]]` and TCB verification anchors (`trusted_verifiers`, `root_key_set`, `revocation_frontier`, `now_tx`, `now_utc_ms`, `cap_token_chain`) when invoking `S14` (`OC-EXTENSION-REGISTRY`) `[[S14::RegisterExtension]]` (`OC-CTR-EXT-001`). `S14` owns `OC-REG-DXP-ADAPTER` and coordinates 4-phase epoch-draining upgrades via `OC-CTR-EXT-002`.

**`S11` Error Codes (`E_SPI_*`), Events & Invariants:**  
`E_SPI_UNAUTHORIZED_CAPABILITY`, `E_SPI_AUTH_EXPIRED`, `E_SPI_AUTH_INSUFFICIENT_READONLY`, `E_SPI_RATE_LIMITED`, `E_SPI_SOURCE_UNREACHABLE`, `E_SPI_PARTIAL_EXPORT_CORRUPT`, `E_SPI_CHECKPOINT_INVALID`, `E_SPI_CDC_UNAVAILABLE`, `E_SPI_SOURCE_MUTATION_FORBIDDEN`, `E_SPI_VENDOR_LEAKAGE_DETECTED`, `E_SPI_CONFORMANCE_FAILED`, `E_SPI_UNSUPPORTED_DOMAIN`, `E_SPI_TIMEOUT`.  
Events: `OC-EVT-SPI-SNAPSHOT-CHUNK-EMITTED`, `OC-EVT-SPI-DELTA-BATCH-EMITTED`, `OC-EVT-SPI-CONFORMANCE-ATTESTED`, `OC-EVT-SPI-DEGRADATION-TRIGGERED`.  
Invariants: `INV-SPI-001`, `INV-SPI-002`, `INV-SPI-003`, `INV-SPI-004`, `INV-SPI-005`.

---

## 4. Equal-Class DXP Source Adapters (`S15`–`S18`: `C15`–`C18`)

All four adapters reside in Layer `L3` (`dependencies: ["S10", "S11", "S14"]`), declare zero sibling imports, implement the identical `OC-CTR-SPI-001` operations via uniform adapter entrypoints (`GetAdapterRegistrationDescriptor`, `ExecuteProbe`, `ExecuteSnapshot`, `ExecuteDelta`, `ExecuteBehavioralBaseline`, `ExecuteSelfTestConformance`), and prepare validated `DXPAdapterRegistrationDescriptor`, `AdapterConformanceReport`, and `[[S14::ExtensionManifest]]` submission bundles for `S14` `OC-REG-DXP-ADAPTER` admission via `RegisterWithExtensionRegistry` (which the L4/delivery caller pairs with `[[S04::ProofBundle]]` and TCB verification anchors when invoking `[[S14::RegisterExtension]]`). None introduces any runtime dependency on external CMS/DXP products; each translates source read-only exports into `S10` canonical IR.

### 4.1 `S15` (`OC-ADAPTER-SITECORE`, `OC-CTR-DXP-001`) — Sitecore XM / XP / XM Cloud

| `S10` Domain | Sitecore Source Construct | `S10` Canonical IR Mapping | Purity / Fidelity & Quarantine |
|---|---|---|---|
| 1. Schemas & Content | Data Templates, Base Templates, Sections/Fields, Standard Values; Items + Shared/Unversioned/Versioned fields | `IRSchema` (`inheritance_parent_ids`, `default_value`); `IREntity` (`shared_fields`, `localized_fields[lang]`, `is_fallback_shared`) | `full_ast`; Template/Item/Revision GUIDs quarantined in `SourceProvenance`. |
| 2. Layout Composition | Shared Layout XML (`__Renderings`) + Final Layout XML (`__Final Renderings`), `PlaceholderSettings` layout-slots, View/Controller/JSON Renderings, Rendering Parameters | `IRCompositionTree` (`root_slots` keyed by layout-slot key); `IRCompositionNode` (`component_intent`, `props`) | `pure_data` for JSON Layout Service; `hybrid` for pure declarative views; `opaque_imperative` for Controller Renderings/pipelines $\to$ `OpaqueFragment`. |
| 3. Personalization | Rule Set XML (`conditions` / `actions`), Set Datasource / Hide / Set Params, Geo/Profile rules | `IRExperiencePolicy` (`IRDecisionTree`, `IRPredicate`, `RenderVariant` / `HideNode`) | Mandatory `default_action` = unpersonalized baseline (`INV-IR-005`); custom imperative conditions $\to$ `OpaquePredicate`. |
| 4. Workflows | System Workflow definitions, States (`Final` = `is_published_equivalent`), Commands; item workflow state & locks | `IRWorkflow` (`IRWorkflowState`, `IRWorkflowTransition` with `allowed_role_ids`), `IRInFlightWorkflowSnapshot` | `full_ast`; preserves exact non-final item revision & lock metadata (`INV-IR-006`). |
| 5. Routing & URLs | Site Grouping hostnames, `virtualFolder`, `languageEmbedding`, Item paths, Aliases, Redirect Maps | `IRRouteTable` (`IRHostBinding`, `Serve200`, `Redirect3xx`, canonical & `hreflang_alternates`) | Aliases ranked above dynamic wildcard paths (`INV-IR-007`). |
| 6. Media & Assets | Media Library blobs, `Alt`, dimensions, MIME type, focal point fields, Link Database refs | `IRAsset` (`sha256_hex`, `phash_hex`, `FocalRect`, `localized_metadata`, `usage_edges`) | Broken media links recorded in `dangling_refs` (`INV-IR-008`). |
| 7. Identity & RBAC | Domains & Roles, item `__Security` serialized ACLs | `IRIdentityPolicy` (`IRABACRule` allow/deny ACEs, `OIDCMappingDescriptor`) | Deny ACEs override allow; credentials never extracted (`INV-IR-009`). |
| 8. Behavioral Side-Effects | Sitecore Forms, Submit Actions, Search index schemas & computed fields, EventQueue/Webhooks | `IRSideEffect` (`IRFormSpec`, `IRSearchIndexSpec`, `webhook`/`external_api`) | Custom Submit Actions & computed fields tagged `quarantined_opaque` and `non_probing`. |

**`S15` Bounded Degradation:** Honors `429` `Retry-After` backoff (`E_SPI_RATE_LIMITED` on budget exhaustion); refreshes OAuth2 Identity token once (`E_SPI_AUTH_EXPIRED`); logs broken template/media GUIDs into `dangling_refs` (`E_SPI_PARTIAL_EXPORT_CORRUPT` on checksum mismatch); isolates Controller Renderings into `OpaqueFragment` (`source_dialect_hint: "sitecore-mvc-pipeline"`); falls back to `__Updated` + revision watermark polling when webhooks/EventQueue are unavailable.

### 4.2 `S16` (`OC-ADAPTER-UMBRACO`, `OC-CTR-DXP-002`) — Umbraco CMS

| `S10` Domain | Umbraco Source Construct | `S10` Canonical IR Mapping | Purity / Fidelity & Quarantine |
|---|---|---|---|
| 1. Schemas & Content | Document Types, Element Types, Compositions, Data Types / Property Editors; Content Nodes, Culture & Segment Variants | `IRSchema` (`composition_mixin_ids`, `Refinement` from DataType constraints); `IREntity` (`shared_fields`, `localized_fields[culture]`) | `full_ast`; Document Type alias and Content UDI/GUID quarantined in `SourceProvenance`. |
| 2. Layout Composition | Block List JSON, Block Grid JSON (areas, spans, settings), Nested Content, Razor templates/partials | `IRCompositionTree` (Block Grid areas $\to$ `root_slots`); `IRCompositionNode` (`props` from block content + settings) | `pure_data` for Delivery API Block List/Grid JSON; `hybrid` for pure model-bound views; `opaque_imperative` for templates with SurfaceControllers $\to$ `OpaqueFragment`. |
| 3. Personalization | Segment variants and conditional Block settings | `IRExperiencePolicy` (`IRDecisionTree`, `RenderVariant`) | Mandatory `default_action` = unsegmented baseline (`INV-IR-005`). |
| 4. Workflows | Content lifecycle states (`Draft`, `Published`, `ScheduledPublish`), Content Flow approval steps | `IRWorkflow` (`Published` = `is_published_equivalent`), `IRInFlightWorkflowSnapshot` | `full_ast`; scheduled publish windows preserved (`INV-IR-006`). |
| 5. Routing & URLs | Culture & Hostnames (`umbracoDomains`), node URL segments, `umbracoUrlAlias`, `umbracoRedirectUrl` | `IRRouteTable` (`IRHostBinding`, `Serve200`, `Redirect3xx`, canonical + `hreflang_alternates`) | `umbracoUrlAlias` outranks historical `umbracoRedirectUrl` (`INV-IR-007`). |
| 6. Media & Assets | Media Library items, Image Cropper JSON (`focalPoint`, crops), binary blobs | `IRAsset` (`sha256_hex`, `phash_hex`, `FocalRect`, `usage_edges`) | Broken UDI media refs recorded in `dangling_refs` (`INV-IR-008`). |
| 7. Identity & RBAC | User Groups (Start Nodes, permissions), Member Groups, Public Access protection rules | `IRIdentityPolicy` (`IRABACRule`, `OIDCMappingDescriptor`) | Member-group rules emit explicit `allow` + `deny` fallback (`INV-IR-009`). |
| 8. Behavioral Side-Effects | Umbraco Forms (fields, conditions, workflows/webhooks), Examine/Lucene index configs, SurfaceControllers | `IRSideEffect` (`IRFormSpec`, `IRSearchIndexSpec`, `webhook`/`form_submission`) | Custom `SurfaceController` & form workflow types tagged `quarantined_opaque` and `non_probing`. |

**`S16` Bounded Degradation:** Jittered backoff on Management API `429` or read-replica saturation; single OAuth2/API-key refresh; broken UDI links logged to `dangling_refs`; inline controller views isolated into `OpaqueFragment` (`source_dialect_hint: "umbraco-razor-cshtml"`); falls back to `updateDate` + `key` cursor polling (`polling_watermark`).

### 4.3 `S17` (`OC-ADAPTER-OPTIMIZELY`, `OC-CTR-DXP-003`) — Optimizely Content Cloud / SaaS

| `S10` Domain | Optimizely Source Construct | `S10` Canonical IR Mapping | Purity / Fidelity & Quarantine |
|---|---|---|---|
| 1. Schemas & Content | Content Types (`PageData`, `BlockData`, `MediaData`, Commerce catalogs), Property Definitions, validation ranges/regex; Content Items, `MasterLanguage`, Language Branches | `IRSchema` (`Refinement` from validation attributes); `IREntity` (`shared_fields`, `localized_fields[lang]`) | `full_ast`; ContentType GUID and ContentLink (`id_workId`) quarantined in `SourceProvenance`. |
| 2. Layout Composition | `ContentArea` (`ContentAreaItem` list, `DisplayOption`, `AllowedRoles`), nested `BlockData`, SaaS Visual Builder / Razor views | `IRCompositionTree` (`root_slots` keyed by `ContentArea`); `IRCompositionNode` (`props` + `DisplayOption`) | `pure_data` for Delivery/Graph JSON & Visual Builder; `hybrid` for pure property helpers; `opaque_imperative` for custom ViewComponents $\to$ `OpaqueFragment`. |
| 3. Personalization | `ContentAreaItem.AllowedRoles`, `VisitorGroup` (`Criteria`, `MatchType: All\|Any`), experiment variants | `IRExperiencePolicy` (`And`/`Or` `IRPredicate`, `RenderVariant`) | Mandatory `default_action` = unpersonalized baseline (`INV-IR-005`); custom `IVisitorGroupCriterion` $\to$ `OpaquePredicate`. |
| 4. Workflows | `VersionStatus` (`CheckedOut`, `CheckedIn`, `AwaitingApproval`, `Rejected`, `Published`, `DelayedPublish`), Multi-Step Approval Sequences | `IRWorkflow` (Approval Sequence steps), `IRInFlightWorkflowSnapshot` | `full_ast`; preserves `WorkId` revision & pending reviewer step (`INV-IR-006`). |
| 5. Routing & URLs | `SiteDefinition` hosts/start pages, `URLSegment`s, Simple Addresses (`ExternalURL`), Commerce routes, redirects | `IRRouteTable` (`IRHostBinding`, `Serve200`, `Redirect3xx`, canonical + `hreflang_alternates`) | Simple Addresses rank above hierarchical URL segments (`INV-IR-007`). |
| 6. Media & Assets | `ImageData` / `VideoData` / `MediaData` blobs, focal/alt metadata, Commerce media | `IRAsset` (`sha256_hex`, `phash_hex`, `FocalRect`, `localized_metadata`, `usage_edges`) | Missing `ContentReference` logged in `dangling_refs` (`INV-IR-008`). |
| 7. Identity & RBAC | Virtual Roles, Content `AccessControlList` (`AccessLevel`, `IsInherited`), Commerce groups | `IRIdentityPolicy` (`IRABACRule` inherited vs explicit ACLs, `OIDCMappingDescriptor`) | Explicit child ACL overrides inherited; `deny` precedes `allow` (`INV-IR-009`). |
| 8. Behavioral Side-Effects | Optimizely Forms (`FormContainerBlock`, webhook/email actors), Search & Navigation (Find) index/synonyms, Commerce hooks | `IRSideEffect` (`IRFormSpec`, `IRSearchIndexSpec`, `external_api`/`webhook`) | Commerce pricing/checkout hooks tagged `high_regulated` PII and `non_probing`. |

**`S17` Bounded Degradation:** Honors `429` `Retry-After` from Delivery/Graph endpoints; single Bearer token refresh; missing `VisitorGroup` or unpublished `BlockData` refs logged in `dangling_refs`; custom ViewComponents/criteria isolated into `OpaqueFragment` (`source_dialect_hint: "optimizely-razor-viewcomponent"`); falls back to Graph `Saved` timestamp polling (`polling_watermark`).

### 4.4 `S18` (`OC-ADAPTER-GENERIC-DXP`, `OC-CTR-DXP-004`) — Generic Protocol & Crawl-Assisted Adapter

`S18` provides equal-class ingestion for arbitrary legacy web applications, headless APIs, and SQL-backed platforms strictly via standard protocol and structural inspection (never coupling to any external CMS brand):

| `S10` Domain | Protocol / Structural Source Construct | `S10` Canonical IR Mapping | Purity / Fidelity & Confidence |
|---|---|---|---|
| 1. Schemas & Content | OpenAPI / GraphQL introspection, REST / read-only SQL export, OR DOM JSON-LD / microdata / repeated region clustering | `IRSchema` (inferred `Product`/`Refinement` types); `IREntity` | `api_projection` (`confidence_score` `0.90`–`1.0`); `crawl_assisted` (`0.50`–`0.85`). |
| 2. Layout Composition | Headless rendered DOM ARIA landmark segmentation (`header`, `nav`, `main`, `aside`, `footer`, card grids) | `IRCompositionTree` (`root_slots` by ARIA landmark); `IRCompositionNode` | `pure_data` for static semantic HTML/JSON; `hybrid` for SSR widgets; `opaque_imperative` for SPA bundles / `<canvas>` $\to$ `OpaqueFragment`. |
| 3. Personalization | Multi-persona headless crawl differential matrix (GeoIP, `Accept-Language`, `User-Agent`, persona headers) | `IRExperiencePolicy` (`IRDecisionTree` over headers/geo, `RenderVariant`) | `crawl_assisted`; mandatory `default_action` = baseline anonymous crawl (`INV-IR-005`). |
| 4. Workflows | API/SQL status columns OR single-state `Published` fallback | `IRWorkflow` (`Published` = `is_published_equivalent`), `IRInFlightWorkflowSnapshot` (API/SQL only) | `api_projection` when exported; minimal state graph in `crawl_assisted` mode. |
| 5. Routing & URLs | `sitemap.xml`, `robots.txt`, access-log corpus URLs, HTTP `200`/`3xx`/`410` probes, `canonical`, `hreflang` | `IRRouteTable` (`IRHostBinding`, `IRRouteEntry`, canonical + `hreflang_alternates`) | Direct HTTP probing achieves `0.95`–`1.0` confidence even in `crawl_assisted` mode. |
| 6. Media & Assets | API/SQL media tables OR crawled image/video/CSS assets | `IRAsset` (`sha256_hex`, `phash_hex`, dimensions, `alt_text`, `usage_edges`) | Auth/CORS-blocked external assets logged in `dangling_refs` (`INV-IR-008`). |
| 7. Identity & RBAC | OpenAPI `securitySchemes` / OIDC discovery OR HTTP `401`/`403` route boundary detection | `IRIdentityPolicy` (`OIDCMappingDescriptor`, `IRABACRule` public vs auth-gated paths) | Zero credential brute-forcing (`INV-IR-009`). |
| 8. Behavioral Side-Effects | OpenAPI endpoints OR crawled `<form>` DOM trees, search URL parameter probing, script beacons | `IRSideEffect` (`IRFormSpec`, `IRSearchIndexSpec`, `webhook`/`external_api`) | Mutating `<form>` elements default to `non_probing` unless `probe_dry_run_headers` supplied. |

**`S18` Bounded Degradation:** Honors `robots.txt` `Crawl-delay` and `rate_limit_rps`; single token refresh (`E_SPI_AUTH_EXPIRED`); emits partial `IRChunk` at last valid URL `Checkpoint` on hydration timeouts; quarantines obfuscated SPAs/CAPTCHA forms into `OpaqueFragment` (`source_dialect_hint: "generic-dom-spa"`); declares `supports_cdc: false` in `probe()` and executes `ETag`/`Last-Modified`/sitemap `<lastmod>` polling in `delta()`.

**`C15`–`C18` Capabilities, Errors, Events & Invariants:**  
Capabilities: `OC-CAP-SPI-PROBE` (`ExecuteProbe`), `OC-CAP-SPI-SNAPSHOT` (`ExecuteSnapshot`), `OC-CAP-SPI-DELTA` (`ExecuteDelta`), `OC-CAP-SPI-BASELINE` (`ExecuteBehavioralBaseline`), `OC-CAP-SPI-SELFTEST` (`ExecuteSelfTestConformance`), `OC-CAP-EXT-REGISTER` (`RegisterWithExtensionRegistry`); `GetAdapterRegistrationDescriptor` is `public-pure`.  
Errors: `E_DXP_CONFIG_INVALID`, `E_DXP_ENDPOINT_UNSUPPORTED`, `E_SPI_UNAUTHORIZED_CAPABILITY`, `E_EXT_UNAUTHORIZED_CAPABILITY` (plus `E_SPI_*`).  
Events: `OC-EVT-DXP-SITECORE-REGISTERED`, `OC-EVT-DXP-UMBRACO-REGISTERED`, `OC-EVT-DXP-OPTIMIZELY-REGISTERED`, `OC-EVT-DXP-GENERIC-REGISTERED`.  
Invariants: `INV-DXP-001` (Equal-Class Zero-Privilege Conformance), `INV-DXP-002` (8-Domain Lossless Provenance Quarantine), `INV-DXP-003` (Bounded 5-Fault Degradation).

---

## 5. Semantic Lifting & Deduplication Engine (`S12`: `OC-LIFTER-ENGINE`, `C12`)

`S12` (`packages/@objectcore/migration-lifter`, Layer `L2`, `dependencies: ["S01", "S02", "S03", "S05", "S10"]`) exports [`OC-CTR-LIFT-001`](../registry/contracts/C12-lifter-contracts.json) (`liftBundle`, `applyDelta`, `resolveConflictTicket`, `verifyTraceCompleteness`). Because `S12` never imports `S11` or `S15`–`S18` and never inspects `source_system_kind` (`INV-LIFT-007`), lifting is 100% uniform across all source platforms.

### 5.1 Pre-Stage 0: Trunk Isolation & IR Normalization

1. **Speculative Branch Guard (`INV-LIFT-001`):** `liftBundle` and `applyDelta` immediately reject `target_branch_id == "trunk"` with `E_LIFT_TRUNK_WRITE_FORBIDDEN`. All lifted nodes and edges commit exclusively onto an `OPEN` `[[S02::SpeculativeBranch]]` allocated via `[[S02::ForkBranch]]`.
2. **Digest, Provenance & Version Normalization:** Recomputes `ir_bundle.bundle_hash` via `[[S01::ComputeCanonicalDigest]]` (`domain: "ir-bundle"`) and invokes `[[S10::UpgradeIRBundle]]` (`OC-CTR-IR-002`) deterministically if `ir_bundle.ir_version` precedes the lifter's active schema version. `QuarantinedEffect.opaque_fragment_digest` (`[[S10::IRDigest]]`) directly preserves `OpaqueFragment.fragment_hash` (`domain: "ir-blob"`), whereas `source_provenance_digest` (`[[S01::ContentDigest]]` in `QuarantinedEffect` and `LiftTraceForwardEntry`) is computed via `[[S01::ComputeCanonicalDigest]]` over the canonical `SourceProvenance` record under registered `[[S01::DomainKind]]` `"proof-node"`. All `S12` mutating operations accept explicit `(now_tx, now_utc_ms, eval_time_ns)` and `(root_key_set, revocation_frontier)` with zero ambient clock reads.

### 5.2 Four-Stage Lifting & Deduplication Pipeline

1. **Stage 1 — Presentation-to-Intent Decomposition (`R2-F11`, `INV-LIFT-003`):**
   - `pure_data` `IRCompositionNode`s lower deterministically into `[[S02::HyperNode]]` (`node_kind: "ExperienceFragment"`) + ordered `[[S02::HyperEdge]]` (`edge_kind: "CompositionEdge"`).
   - `hybrid` nodes extract declarative `IRDataBinding`s and conditional visibility predicates while isolating any unliftable imperative residual as a **`QuarantinedEffect`** (`reason: "HYBRID_IMPERATIVE_RESIDUAL"`).
   - `opaque_imperative` nodes and unliftable `IRSideEffect`s are never silently dropped: each emits a `QuarantinedEffect` artifact (`node_kind: "MigrationArtifact"`, carrying `opaque_fragment_digest`, `source_provenance_digest`, `inferred_io_contract`, `pii_classification`, and `remediation_path ∈ {EDGE_FUNCTION_SYNTHESIS, DECLARATIVE_REWRITE, HMC_WAIVER}`).
2. **Stage 2 — Schema Consolidation & 3-Tier Content/Media Deduplication (`R2-F12`, `INV-LIFT-004`):**
   - **Schema Consolidation:** Converts each `IRSchema` to a canonical typed field-DAG, partitions isomorphic schemas ignoring source names, and synthesizes the Least Upper Bound (LUB) refinement schema (`SchemaMergeReport`).
   - **3-Tier `DedupLedger`:**
     - *Tier 1 (`EXACT_SHA256`):* Cryptographic digest duplicates collapse to one canonical identity `HyperNode`.
     - *Tier 2 (`PERCEPTUAL_PHASH`):* Media assets within Hamming distance $d_H \le \text{dedup\_phash\_max\_hamming}$ and compatible aspect ratio collapse to one canonical asset node with rendition `DerivationEdge`s preserving per-variant focal rects.
     - *Tier 3 (`SEMANTIC_CLUSTER`):* Entities sharing a consolidated LUB schema with cosine similarity $\ge \text{dedup\_semantic\_min\_cosine}$ lift shared invariant fields to their Lowest Common Ancestor (LCA) BRLC coordinate while storing regional/locale differences as sparse delta overlay assertions (`lossless_reconstructible: true`).
3. **Stage 3 — 4D BRLC Coordinate Inference & Fail-Closed Conflict Escalation (`R2-F13`, `INV-LIFT-005`):**
   - Infers acyclic `B × R × L × C` posets from route grammars, locales, and `BRLCInferencePolicy` via `[[S02::RegisterAxisPoset]]` (`E_LIFT_LATTICE_CYCLE_DETECTED` on cycle).
   - Commits assertions via `[[S02::AppendAssertion]]` onto `target_branch_id` and executes `[[S02::ResolveEffectiveGraph]]` (`STRICT_FAIL_AMBIGUOUS`). Unresolved diamonds or temporal overlaps emit typed `ConflictTicket`s bound to `[[S02::ConflictBundle]]` and block merge until resolved via `resolveConflictTicket` (`[[S02::AddOverrideEdge]]` + `[[S02::ResolutionAttestation]]`).
4. **Stage 4 — Personalization & Workflow Lowering (`R2-F14`, `INV-LIFT-006`):**
   - `IRExperiencePolicy` totality is verified (`E_LIFT_POLICY_TOTALITY_VIOLATION` if partial). Hard eligibility/compliance predicates lower into `S05` `OC-CTR-DECIDE-001` (`SymbolicVetoInvariant` / `RegisterSymbolicInvariant`); contextual/experiment branches lower into `S05` `OC-CTR-DECIDE-002` (`StructuralCausalModel`) anchored to the BRLC lattice.
   - `IRWorkflow` lowers into `[[S03::StatechartSpec]]` with `ProofCarryingGuard`s mapping `IRIdentityPolicy` roles to `OC-CAP-*` and `[[S01::ProofKind]]`, passes `[[S03::VerifyStatechartModel]]` + `[[S03::RegisterStateMachine]]` (`E_LIFT_WORKFLOW_MODEL_CHECK_FAILED` on unrepairable deadlock/livelock), and snapshots active `in_flight_instances` via `[[S03::InstantiateMachine]]`.

### 5.3 Lossless Bidirectional `LiftTraceMap` (`INV-LIFT-002`)

Every `IRBundle` item receives an entry in `LiftTraceMap.forward_index` (`disposition ∈ {LIFTED, DEDUP_MERGED, QUARANTINED, DROPPED_BY_POLICY, SUPERSEDED}`), and every lifted `[[S02::NodeId]]` appears in `LiftTraceMap.reverse_index` linking back to its originating `[[S10::IRNodeId]]`s and `SourceProvenance` digest. `verifyTraceCompleteness` (`public-pure`) proves bijective accounting prior to parity certification. Incremental `applyDelta` deletes close bi-temporal windows via `[[S02::SupersedeAssertion]]` with zero physical erasure.

**`S12` Capabilities, Error Codes (`E_LIFT_*`), Events & Invariants:**  
Capabilities: `OC-CAP-LIFT-EXECUTE` (`liftBundle`, `applyDelta`), `OC-CAP-LIFT-CONFLICT-RESOLVE` (`resolveConflictTicket`); `verifyTraceCompleteness` is `public-pure`.  
Errors: `E_LIFT_UNAUTHORIZED_CAPABILITY`, `E_LIFT_TRUNK_WRITE_FORBIDDEN`, `E_LIFT_INVALID_IR_BUNDLE`, `E_LIFT_BRANCH_ISOLATION_VIOLATION`, `E_LIFT_SCHEMA_UNIFICATION_FAILED`, `E_LIFT_WORKFLOW_MODEL_CHECK_FAILED`, `E_LIFT_POLICY_TOTALITY_VIOLATION`, `E_LIFT_LATTICE_CYCLE_DETECTED`, `E_LIFT_TRACE_COMPLETENESS_FAILED`, `E_LIFT_CONFLICT_TICKET_NOT_FOUND`.  
Events: `OC-EVT-LIFT-BUNDLE-COMPLETED`, `OC-EVT-LIFT-DELTA-APPLIED`, `OC-EVT-LIFT-CONFLICT-ESCALATED`, `OC-EVT-LIFT-EFFECT-QUARANTINED`.  
Invariants: `INV-LIFT-001`, `INV-LIFT-002`, `INV-LIFT-003`, `INV-LIFT-004`, `INV-LIFT-005`, `INV-LIFT-006`, `INV-LIFT-007`.

---

## 6. Verifiable End-to-End Parity Certificates (`S13`: `OC-PARITY-PROVER`, `C13`)

`S13` (`packages/@objectcore/migration-parity`, Layer `L2`, `dependencies: ["S01", "S02", "S04", "S10", "S12"]`) exports [`OC-CTR-PARITY-001`](../registry/contracts/C13-parity-contracts.json) (`generateCertificate`, `verifyCertificateSignature`, `evaluateParityRulePlugin`).

### 6.1 Cryptographic Triple Binding & Separation of Duties

Every **`MigrationParityCertificate`** binds the immutable triple $(\text{ir\_bundle\_hash},\ \text{baseline\_hash},\ \text{r1\_branch\_commit\_hash})$—where `baseline_hash` (`[[S10::IRDigest]]`, `domain: "ir-trace"`) preserves `IRBehavioralTraceBundle.bundle_hash` verbatim—computes `cert_digest` under `[[S01::ComputeCanonicalDigest]]` (`[[S01::DomainKind]]` `"parity-cert"`) committing to `(ir_bundle_hash, baseline_hash, r1_branch_commit_hash)`, verifies waivers and capabilities against explicit `(root_key_set, revocation_frontier, now_tx, now_utc_ms, eval_time_ns)`, and attaches an `[[S01::ProofReceipt]]` (`proof_kind: "PARITY_CERT"`, `predicate_id: "OC-PROOF-MIGRATION-PARITY"`) satisfying `verifier_principal.id != proposer_principal_id` (`AXIOM-TCB-07`, `INV-PARITY-001`, `INV-PARITY-005`). Any mutation to the speculative branch invalidates `r1_branch_commit_hash` and blocks cutover admission.

### 6.2 Three-Plane Verification (`Cert_Routing`, `Cert_Semantic`, `Cert_Behavior`)

1. **`Cert_Routing` (`RoutingParityProof`):**
   - Verifies 100% coverage of `IRRouteTable ∪ TrafficCorpusProbeSet` on `r1_branch_commit_hash`.
   - Asserts HTTP status equivalence (`200`, `301/302/307/308` redirect chains, `410`), canonical URL parity, and symmetric bidirectional `hreflang` equivalence clusters across the locale poset.
   - Runs Tarjan's Strongly Connected Components (SCC) algorithm on the resolved redirect graph: asserts zero SCCs of size $\ge 2$, zero self-loops (`INV-PARITY-004`, `E_PARITY_ROUTING_CYCLE_DETECTED`), hop count $\le \text{max\_redirect\_hops}$, and zero unwaived `404`/`5xx` responses.
2. **`Cert_Semantic` (`SemanticParityProof`):**
   - Calls `[[S12::verifyTraceCompleteness]]` and audits `[[S12::DedupLedger]]` to prove surjective coverage of 100% of `IRBundle` nodes and injective reverse resolution with zero lost BRLC deltas (`E_PARITY_ACCOUNTING_INCOMPLETE`).
   - Invokes `S04` (`OC-CTR-PROOF-001` `VerifiableArtifactIR` for `DESIGN_A11Y` and `OC-CTR-PROOF-002` `ClaimNode`/`EvidenceHyperEdge` for `CLAIM_EVIDENCE`) across all lifted fragments and attaches their `ProofReceipt` digests.
   - Traverses lifted links and asset references asserting zero broken internal links.
3. **`Cert_Behavior` (`BehavioralParityProof`):**
   - Evaluates the `(Route × Persona × Locale × Viewport)` matrix on the isolated `SpeculativeBranch` strictly via `S04` `OC-CTR-PROOF-003` (`EdgeRenderEnvelope`, `EdgeAttestationProbe`, `ParityWitness`, `ProofBundle`)—preserving strict `L2` acyclicity without importing `L3` `S06` (`INV-PARITY-006`).
   - **Human Surface:** Verifies semantic DOM/ARIA landmark similarity ($\ge \text{min\_dom\_structural\_score}$), viewport perceptual diff ($\le \text{max\_perceptual\_diff\_ratio}$), non-mutating form validation/sink parity, and search recall/top-K overlap ($\ge \text{min\_search\_topk\_overlap}$).
   - **Deterministic Agent Surface:** Verifies that the compiled agent projection preserves 100% of `StructuredContentDigest` facts, typed schema contracts, claim evidence links, and side-effect schemas (`agent_surface_parity_passed == true`).
   - Exposes `evaluateParityRulePlugin` conforming to `S04`'s `OC-REG-PROOF-RULE` extension family (`OC-PROOF-MIGRATION-PARITY`).

### 6.3 Signed Waiver & Verdict Semantics (`PASS | PASS_WITH_WAIVERS | FAIL`)

- `PASS`: Zero discrepancies across `Cert_Routing`, `Cert_Semantic`, and `Cert_Behavior` and zero unresolved `QuarantinedEffect`s.
- `PASS_WITH_WAIVERS`: Every `ParityDiscrepancy` carries a valid, non-expired `ParityWaiver` signed by an authorized `HUMAN_ROOT` / Mission Control signer (`[[S01::VerifySignature]]` / `[[S01::VerifyQuorumAttestation]]`) bound to `discrepancy_digest` and respecting `max_waivable_severity` (`CRITICAL` discrepancies cannot be waived when `forbid_critical_waivers == true`, `E_PARITY_CRITICAL_WAIVER_FORBIDDEN`, `INV-PARITY-003`).
- `FAIL`: Any unwaived discrepancy, invalid waiver, or unwaivable `CRITICAL` fault emits deterministic `COUNTEREXAMPLE_WITNESS` digests (`[[S01::ProofKind]]`).

**`S13` Capabilities, Error Codes (`E_PARITY_*`), Events & Invariants:**  
Capabilities: `OC-CAP-PARITY-CERTIFY` (`generateCertificate`, `evaluateParityRulePlugin`), `OC-CAP-PARITY-VERIFY` (`verifyCertificateSignature`).  
Errors: `E_PARITY_UNAUTHORIZED_CAPABILITY`, `E_PARITY_HASH_BINDING_MISMATCH`, `E_PARITY_DIGEST_MISMATCH`, `E_PARITY_SIGNATURE_INVALID`, `E_PARITY_PROOF_RECEIPT_INVALID`, `E_PARITY_CERTIFICATE_EXPIRED`, `E_PARITY_WAIVER_INVALID_OR_EXPIRED`, `E_PARITY_CRITICAL_WAIVER_FORBIDDEN`, `E_PARITY_ROUTING_CYCLE_DETECTED`, `E_PARITY_ACCOUNTING_INCOMPLETE`, `E_PARITY_BRANCH_COMMIT_MISMATCH`, `E_PARITY_SELF_ATTESTATION_FORBIDDEN`.  
Events: `OC-EVT-PARITY-CERT-ISSUED`, `OC-EVT-PARITY-CERT-FAILED`, `OC-EVT-PARITY-WAIVER-APPLIED`.  
Invariants: `INV-PARITY-001` (Triple Hash Binding), `INV-PARITY-002` (Three-Plane Completeness across `Cert_Routing`, `Cert_Semantic`, and `Cert_Behavior`), `INV-PARITY-003` (Signed Waiver & Critical Non-Bypass), `INV-PARITY-004` (Redirect Cycle-Freedom), `INV-PARITY-005` (TCB Separation of Duties), `INV-PARITY-006` (Acyclic L2 Dual-Surface Probing via `S04`), `INV-PARITY-007` (Zero Vendor Branching).

---

## 7. Zero-Downtime Strangler-Fig Edge Cutover (`S20`: `OC-CUTOVER-ORCHESTRATOR`, `C20`)

`S20` (`protocols/@objectcore/edge-strangler`, Layer `L3`, `dependencies: ["S01", "S03", "S08", "S10", "S11", "S13"]`) exports [`OC-CTR-CUTOVER-001`](../registry/contracts/C20-cutover-contracts.json) (`initializeCutover`, `evaluateShadowTraffic`, `syncCdcDelta`, `advanceCohort`, `triggerRollback`, `decommissionLegacy`). Note that `S20` omits `S02` in `dependencies` and delegates statechart persistence to `[[S03::RequestTransition]]` while consuming CDC exclusively via `[[S11::delta]]` (`INV-CUTOVER-004`).

### 7.1 `CutoverFSM` (`OC-FSM-CUTOVER`, `S03` Certified)

Registered and statically verified via `[[S03::RegisterStateMachine]]` (`OC-CTR-FSM-001`) with `S01`-verified `ProofCarryingGuard`s (`INV-CUTOVER-006`):

| Transition | From State | Event | Mandatory `ProofCarryingGuard` (`OC-CAP-*`, `ProofKind`, `GuardAST`) | Priority | To State |
|---|---|---|---|---|---|
| `CO-T01` | `PREFLIGHT` | `ENTER_SHADOW_EVAL` | `OC-CAP-CUTOVER-ADVANCE`, `[PARITY_CERT:OC-PROOF-MIGRATION-PARITY]`, `verdict != "FAIL" && dual_origin_ready` | 10 | `SHADOW_EVAL` |
| `CO-T02` | `SHADOW_EVAL` | `PROMOTE_TO_CANARY` | `OC-CAP-CUTOVER-ADVANCE`, `[CANARY_TELEMETRY:OC-PROOF-CANARY-TELEMETRY, EDGE_RENDER:OC-PROOF-EDGE-RENDER]`, `shadow_parity_score >= min_shadow_parity_score && cdc_lag_ms <= max_cdc_lag_ms && critical_diff_faults == 0` | 10 | `CANARY_SLICE` |
| `CO-T03` | `CANARY_SLICE` | `STEP_CANARY_COHORT` | `OC-CAP-CUTOVER-ADVANCE`, `max_retry_bound: 32`, `[CANARY_TELEMETRY:OC-PROOF-CANARY-TELEMETRY]`, `cohort_index + 1 < total_cohorts && cohort_5xx_rate <= max_5xx_rate && cdc_lag_ms <= max_cdc_lag_ms` | 10 | `CANARY_SLICE` |
| `CO-T04` | `CANARY_SLICE` | `PROMOTE_FULL_CUTOVER` | `OC-CAP-CUTOVER-ADVANCE`, `[CANARY_TELEMETRY:OC-PROOF-CANARY-TELEMETRY, EDGE_RENDER:OC-PROOF-EDGE-RENDER, (SIGNOFF_ATTESTATION:OC-PROOF-SIGNOFF-APPROVED \| AUTONOMY_POLICY:OC-PROOF-AUTONOMY-POLICY)]`, `cohort_index + 1 == total_cohorts && all_cohorts_sla_green` | 20 | `FULL_CUTOVER` |
| `CO-T05` | `FULL_CUTOVER` | `ENTER_LEGACY_DRAIN` | `OC-CAP-CUTOVER-ADVANCE`, `[CANARY_TELEMETRY:OC-PROOF-CANARY-TELEMETRY]`, `edge_routing_pct == 100 && legacy_authoring_frozen && pending_cdc_events == 0` | 10 | `LEGACY_DRAIN_READONLY` |
| `CO-T06` | `LEGACY_DRAIN_READONLY` | `COMPLETE_DECOMMISSION` | `OC-CAP-CUTOVER-DECOMMISSION`, `min_quorum: 1`, `[MIGRATION_CODEC:OC-PROOF-RETENTION-POLICY, SIGNOFF_ATTESTATION:OC-PROOF-SIGNOFF-APPROVED]`, `s08_archive_receipt_verified && legacy_adapter_tokens_revoked && compensation_queue_empty` | 10 | `DECOMMISSIONED` |
| `CO-T07..09` | `SHADOW_EVAL \| CANARY_SLICE \| FULL_CUTOVER` | `TRIGGER_ROLLBACK` | `OC-CAP-CUTOVER-ROLLBACK`, `[ROLLBACK_TRIGGER:OC-PROOF-ROLLBACK-TRIGGER]` | 100 | `ROLLED_BACK` |
| `CO-T10` | `PREFLIGHT` | `ABORT_PREFLIGHT` | `OC-CAP-CUTOVER-ROLLBACK`, `[]` | 100 | `ROLLED_BACK` |

`CutoverCohortPlan.total_cohorts` is statically bounded to $1 \le \text{total\_cohorts} \le 33$ (matching `CO-T03` `max_retry_bound: 32` across initial canary entry plus at most 32 cohort increments).

### 7.2 Shadow Eval, CDC Sync, Split-Brain Prevention, `<1s` Rollback & Decommissioning

1. **Parity-Gated Admission (`INV-CUTOVER-001`):** `initializeCutover` verifies `MigrationParityCertificate` via `[[S13::verifyCertificateSignature]]` (`PASS | PASS_WITH_WAIVERS`) against independent caller-supplied `(expected_ir_bundle_hash, expected_baseline_hash, expected_r1_branch_commit_hash, now_tx, now_utc_ms)` (never echoing the certificate's own hash fields) and `[[S01::VerifyProofReceipt]]`, then commits `CO-T01` via `[[S03::RequestTransition]]` with explicit `eval_time_ns` before entering `SHADOW_EVAL`. Every `S20` operation receives explicit dual-clock timestamps `(now_tx, now_utc_ms, eval_time_ns)` with zero ambient clock reads.
2. **Live Shadow-Eval & CDC Sync (`evaluateShadowTraffic`, `syncCdcDelta`):** Samples live edge traffic asynchronously against the ObjectCore branch commit, verifies `shadow_parity_score >= min_shadow_parity_score`, and applies `[[S11::delta]]` `S10::IRDeltaEvent`s monotonically while tracking `cdc_lag_ms`.
3. **Split-Brain Prevention (`INV-CUTOVER-002`):** Each `CutoverCohortSlice` enforces `WriteAuthorityMode ∈ {LEGACY_MASTER_READONLY_EDGE, COHORT_WRITE_LOCK, DETERMINISTIC_PRECEDENCE}` (`OBJECTCORE_WINS_FOR_PROMOTED_COHORT | LEGACY_WINS_FOR_UNPROMOTED_COHORT | FAIL_ON_DIVERGENT_WRITE`), preventing uncoordinated dual writes (`E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT`).
4. **Sub-second (`<1s`) atomic rollback & write preservation (`triggerRollback`, `INV-CUTOVER-003`):** Both `legacy_origin_digest` and `objectcore_origin_digest` remain warm until `LEGACY_DRAIN_READONLY`. On circuit breaker, SLA drift, CDC breach, or human veto, `triggerRollback` executes sub-second (`<1s` / `< 1000 ms`) atomic rollback flipping `active_origin_pointer = "LEGACY"` (`E_CUTOVER_ROLLBACK_LATENCY_SLA_BREACH` if exceeded) via `S03` `POINTER_REVERT` and captures all post-cutover ObjectCore writes into an idempotency-keyed **`WriteCompensationQueue`** (`CompensationRecord[]`) for lossless replay or reconciliation.
5. **Legacy Decommissioning & `S08` Archival (`decommissionLegacy`, `INV-CUTOVER-005`):** Confirms `pending_cdc_events == 0`, empty compensation queue, and revoked legacy tokens, then archives the immutable `MigrationParityCertificate`, `[[S03::TransitionReceipt]]` chain head, and `DecommissionAttestation` into `S08` (`OC-CTR-MEM-002`, governed by `OC-CTR-MEM-001` retention/crypto-erasure quotas) prior to `DECOMMISSIONED`.

**`S20` Capabilities, Error Codes (`E_CUTOVER_*`), Events & Invariants:**  
Capabilities: `OC-CAP-CUTOVER-INIT` (`initializeCutover`), `OC-CAP-CUTOVER-SHADOW` (`evaluateShadowTraffic`), `OC-CAP-CUTOVER-CDC-SYNC` (`syncCdcDelta`), `OC-CAP-CUTOVER-ADVANCE` (`advanceCohort`), `OC-CAP-CUTOVER-ROLLBACK` (`triggerRollback`), `OC-CAP-CUTOVER-DECOMMISSION` (`decommissionLegacy`).  
Errors: `E_CUTOVER_UNAUTHORIZED_CAPABILITY`, `E_CUTOVER_INVALID_PARITY_CERT`, `E_CUTOVER_CERT_EXPIRED`, `E_CUTOVER_FSM_GUARD_REJECTED`, `E_CUTOVER_SHADOW_PARITY_BELOW_THRESHOLD`, `E_CUTOVER_CDC_LAG_EXCEEDED`, `E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT`, `E_CUTOVER_ROLLBACK_LATENCY_SLA_BREACH`, `E_CUTOVER_DRAIN_INCOMPLETE`, `E_CUTOVER_S08_ARCHIVE_FAILED`.  
Events: `OC-EVT-CUTOVER-INITIALIZED`, `OC-EVT-CUTOVER-STAGE-ADVANCED`, `OC-EVT-CUTOVER-CDC-BATCH-SYNCED`, `OC-EVT-CUTOVER-ROLLED-BACK`, `OC-EVT-CUTOVER-DECOMMISSIONED`.  
Invariants: `INV-CUTOVER-001`, `INV-CUTOVER-002`, `INV-CUTOVER-003`, `INV-CUTOVER-004`, `INV-CUTOVER-005`, `INV-CUTOVER-006`.

---

## 8. Runtime & UI Micro-Adapters (`S19`: `OC-PLATFORM-ADAPTERS`, `C19`)

[`S19`](../registry/subsystems/S19-platform-adapters.json) (`Layer L3`, $\rho=42, \Phi=342$, `dependencies: ["S01", "S06", "S07", "S14"]`) isolates all platform-specific runtime and UI bindings across four strictly disjoint adapter packages (`INV-PLAT-001`), importing `[[S01::PreservedExtensionBag]]` for forward-compatible wire envelopes while containing zero hypergraph mutation, zero causal/symbolic decisioning, and zero DXP source logic (`INV-PLAT-002`):

| Contract (`C19`) | Target Package | Imported Upstream Seams | Operations & Capabilities (`OC-CAP-PLAT-*`) | Errors & Events |
|---|---|---|---|---|
| `OC-CTR-PLAT-001` | `adapters/@objectcore/runtime-vercel-edge` | `[[S01::PreservedExtensionBag]]`, `[[S06::HumanExperienceIR]]`, `[[S06::AgentSurfaceIR]]`, `[[S06::CrossSurfaceParityProof]]`, `S07`, `S14` | `NormalizeEdgeRequest` (`public-pure`), `DispatchEdgeEnvelope` (`OC-CAP-PLAT-EDGE-DISPATCH`), `StreamEdgeSurface` (`OC-CAP-PLAT-EDGE-STREAM`): Web Fetch/Web Crypto normalization, proof header enforcement, epoch-drained streaming (`INV-PLAT-003`). | `E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY`, `E_PLAT_EDGE_MALFORMED_REQUEST`, `E_PLAT_EDGE_WEBCRYPTO_UNAVAILABLE`, `E_PLAT_EDGE_PROOF_HEADER_MISSING`, `E_PLAT_EDGE_STREAM_ABORTED`, `E_PLAT_EDGE_EPOCH_DRAINED`; `OC-EVT-PLAT-EDGE-DISPATCHED` |
| `OC-CTR-PLAT-002` | `adapters/@objectcore/runtime-node` | `[[S01::PreservedExtensionBag]]`, `S07`, `S14` (`OC-CTR-EXT-001`, `OC-CTR-EXT-002`) | `StartNodeWorkerHost` (`OC-CAP-PLAT-NODE-HOST`), `PumpBackpressuredStream` (`OC-CAP-PLAT-NODE-STREAM`), `DrainNodeWorkerGracefully` (`OC-CAP-PLAT-NODE-DRAIN`): hosts `S14`-registered worker tasks and `S07` streams under bounded byte/frame watermarks and 4-phase `SIGTERM` quiescence (`INV-PLAT-004`). | `E_PLAT_NODE_UNAUTHORIZED_CAPABILITY`, `E_PLAT_NODE_WORKER_BOOT_FAILED`, `E_PLAT_NODE_BACKPRESSURE_OVERFLOW`, `E_PLAT_NODE_DRAIN_TIMEOUT`, `E_PLAT_NODE_EPOCH_CONFLICT`, `E_PLAT_NODE_CHECKPOINT_FAILED`; `OC-EVT-PLAT-NODE-DRAINED` |
| `OC-CTR-PLAT-003` | `adapters/@objectcore/ui-react` | `[[S01::PreservedExtensionBag]]`, `[[S06::HumanExperienceIR]]` | `BindReactSurfaceRegistry` (`OC-CAP-PLAT-UI-REGISTER`), `RenderReactServerTree` (`public-pure`), `HydrateReactClientSlot` (`public-pure`): projects RSC/Client trees preserving 100% WCAG/ARIA attributes (`INV-PLAT-005`) and enforcing SSR/client hydration digest equality (`INV-PLAT-006`). | `E_PLAT_REACT_UNAUTHORIZED_CAPABILITY`, `E_PLAT_REACT_UNREGISTERED_SLOT`, `E_PLAT_REACT_HYDRATION_DIGEST_MISMATCH`, `E_PLAT_REACT_A11Y_ATTR_DROPPED`, `E_PLAT_REACT_IR_VERSION_UNSUPPORTED`; `OC-EVT-PLAT-REACT-HYDRATION-MISMATCH` |
| `OC-CTR-PLAT-004` | `adapters/@objectcore/ui-web-components` | `[[S01::PreservedExtensionBag]]`, `[[S06::HumanExperienceIR]]` | `DefineCustomElementSlot` (`OC-CAP-PLAT-WC-REGISTER`), `RenderDeclarativeShadowSurface` (`public-pure`), `EmitWebComponentTelemetryHook` (`OC-CAP-PLAT-WC-TELEMETRY`): projects Declarative Shadow DOM `oc-*` custom elements preserving `ElementInternals` a11y (`INV-PLAT-007`) and rejecting unredacted PII telemetry (`INV-PLAT-008`). | `E_PLAT_WC_UNAUTHORIZED_CAPABILITY`, `E_PLAT_WC_INVALID_ELEMENT_TAG`, `E_PLAT_WC_SHADOW_TREE_INVALID`, `E_PLAT_WC_A11Y_INTERNALS_VIOLATION`, `E_PLAT_WC_TELEMETRY_PII_REJECTED`; `OC-EVT-PLAT-WC-RENDERED` |

**`S19` Invariants (`INV-PLAT-001`–`INV-PLAT-008`):**  
`INV-PLAT-001` (4-Package Disjoint Isolation), `INV-PLAT-002` (Zero Core Business Logic), `INV-PLAT-003` (Edge Proof-Header Attestation), `INV-PLAT-004` (Bounded Backpressure & 4-Phase Epoch Drain), `INV-PLAT-005` (React ARIA Preservation), `INV-PLAT-006` (SSR/Client Hydration Digest Equality), `INV-PLAT-007` (Shadow DOM `ElementInternals` WCAG Preservation), `INV-PLAT-008` (Fail-Closed PII-Free Telemetry).

---

## 9. Cross-References & Related Specifications

- **Root Axioms & L0–L4 Topology:** [Spec 00](00-system-axioms-and-topology.md)
- **M1 Core Substrates:** [Spec 01 (`S01`)](01-tcb-kernel-and-trust-model.md), [Spec 02 (`S02`)](02-bitemporal-hypergraph-lattice.md), [Spec 03 (`S03`)](03-executable-state-machines.md)
- **M2 Seam Specifications (inline references):** `spec/04-verification-as-proof-compiler.md` (`S04`), `spec/05-neuro-symbolic-decision-autonomy.md` (`S05`, `S14` `OC-REG-DXP-ADAPTER`), `spec/06-dual-surface-compiler.md` (`S06`), `spec/07-native-agent-protocols.md` (`S07`), `spec/08-bounded-institutional-memory.md` (`S08`)
- **M4/M5 Downstream Specifications (inline references):** `spec/11-autonomous-agentic-company.md` (`S25` Delivery Team), `spec/12-parallel-build-and-evolution.md`, `spec/13-target-monorepo-blueprint.md`, `registry/glossary/terms.json`
