# Spec 02 — Bi-Temporal Hypergraph & 4D BRLC Product Lattice (`S02`: `OC-HYPERGRAPH`)

> **Status:** Normative Specification (`M1`)  
> **Subsystem:** [`S02`](../registry/subsystems/S02-hypergraph-lattice.json) (`OC-HYPERGRAPH`, Layer `L1`, `dependencies: ["S01"]`)  
> **Contracts:** [`C02`](../registry/contracts/C02-hypergraph-contracts.json) (`OC-CTR-GRAPH-001`, `OC-CTR-GRAPH-002`, `OC-CTR-GRAPH-003`)  
> **Owned Packages:** `packages/@objectcore/hypergraph-core`, `packages/@objectcore/lattice-core`  
> **Imported Symbols (`S01`):** `[[S01::PrincipalId]]`, `[[S01::CapabilityToken]]`, `[[S01::ContentDigest]]`, `[[S01::SignatureEnvelope]]`, `[[S01::LatticeScopeDescriptor]]`, `[[S01::ResourceScopeDescriptor]]`, `[[S01::VerifySignature]]`, `[[S01::VerifyCapability]]`, `[[S01::ComputeCanonicalDigest]]`

---

## 1. Bi-Temporal Append-Only N-ary Hypergraph Algebra (`OC-CTR-GRAPH-001`)

### 1.1 Formal Algebraic Structure

The `objectcore.ai` knowledge and state substrate is modeled as a 6-tuple:
$$H = (V, E, R, \tau_{\text{tx}}, \tau_{\text{valid}}, \mathcal{L})$$
where:
- $V$ is an append-only set of immutable **[[S02::HyperNode]]** assertions.
- $E$ is an append-only set of immutable, n-ary, role-bound **[[S02::HyperEdge]]** assertions.
- $R$ is a schema-registered vocabulary of typed role names (`RoleName`), each paired with cardinality bounds `[min_cardinality, max_cardinality]` per `edge_kind`.
- $\tau_{\text{tx}} : (V \cup E) \to \mathcal{T}_{\text{tx}}$ maps every assertion to a half-open system transaction window `TxWindow = [tx_from, tx_to)` over strictly monotonic transaction sequence $\mathbb{N}^+ \cup \{+\infty\}$.
- $\tau_{\text{valid}} : (V \cup E) \to \mathcal{T}_{\text{valid}}$ maps every assertion to a half-open domain validity window `ValidWindow = [valid_from_ns, valid_to_ns)` over UTC nanoseconds $\mathbb{Z} \cup \{+\infty\}$ with `valid_from_ns < valid_to_ns`.
- $\mathcal{L} = A_B \times A_R \times A_L \times A_C$ is the 4D `Brand × Region × Locale × Channel` product lattice mapping every assertion $a \in V \cup E$ to a coordinate `LatticeCoord` $\in \mathcal{L}$.

### 1.2 Canonical Entity Structures

1. **`[[S02::HyperNode]]`:**
   - `node_id: NodeId` — persistent logical identity anchor (UUIDv7 or canonical domain URN).
   - `assertion_id: [[S01::ContentDigest]]` — content-addressed digest (`domain: "node"`) computed via `[[S01::ComputeCanonicalDigest]]` over `(node_id, node_kind, payload_digest, lattice_coord, valid_window, tx_from, supersedes_assertion, author_principal)`.
   - `node_kind: string` — open discriminated tag (`"Concept" | "ExperienceFragment" | "Claim" | "Evidence" | "DesignToken" | "PolicyRule" | "MediaAsset" | "StatechartSpec" | "FSMInstance" | "TransitionRecord" | "MigrationArtifact" | string`).
   - `payload: CanonicalMap` & `payload_digest: [[S01::ContentDigest]]`.
   - `lattice_coord: [[S02::LatticeCoord]]`, `tx_window: [[S02::TxWindow]]`, `valid_window: [[S02::ValidWindow]]`.
   - `supersedes_assertion: [[S01::ContentDigest]] | null` — DAG pointer to prior superseded assertion (zero in-place byte modification).
   - `merkle_commit: [[S02::TxCommitHash]]` — alias of `[[S01::ContentDigest]]` identifying the Merkle-DAG commit root introducing `tx_from`.
   - `author_principal: [[S01::PrincipalId]]`, `cap_token_digest: [[S01::ContentDigest]]`, `_preservedExtensions: CanonicalMap`.

2. **`[[S02::HyperEdge]]`:**
   - `edge_id: EdgeId` — persistent logical edge anchor.
   - `assertion_id: [[S01::ContentDigest]]` — content-addressed digest (`domain: "edge"`).
   - `edge_kind: string` — open discriminated tag (`"ClaimEvidence" | "SemanticRelation" | "OverrideEdge" | "DerivationEdge" | "CompositionEdge" | "FSMTransitionBinding" | "ConflictRecord" | "NegatesEdge" | string`).
   - `participants: Map<RoleName, NodeRef[]>` — n-ary role binding ordered canonically by `RoleName ASC`, then `NodeRef.node_id ASC`. Each `[[S02::NodeRef]]` contains `{ node_id, pinned_assertion_id: [[S01::ContentDigest]] | null }`.
   - `attributes: CanonicalMap` & `attributes_digest: [[S01::ContentDigest]]`.
   - `lattice_coord`, `tx_window`, `valid_window`, `supersedes_assertion`, `merkle_commit`, `author_principal`, `cap_token_digest`, `_preservedExtensions`.

### 1.3 Orthogonal Bi-Temporal Semantics & Append-Only Supersession

- **Zero Destructive Overwrites (`INV-GRAPH-001`):** Existing `HyperNode` and `HyperEdge` bytes are never mutated or deleted. Closing an open assertion (`tx_to = null`) appends a supersession entry at `tx_new` closing `tx_to = tx_new`.
- **Visibility Predicate (`Visible`):** An assertion $a \in V \cup E$ is visible at query point $(t_{tx}, t_v)$ iff:
  $$\text{Visible}(a, t_{tx}, t_v) \iff (a.\text{tx\_from} \le t_{tx} < a.\text{tx\_to}) \land (a.\text{valid\_from\_ns} \le t_v < a.\text{valid\_to\_ns})$$
  (where `null` upper bound evaluates as $+\infty$).
- **Allen Interval Splitting (`INV-GRAPH-003`):** For a fixed `(branch_id, tx_time, entity_id, lattice_coord)`, active assertions MUST have pairwise disjoint `valid_window`s. When `AppendAssertion` introduces $B$ on $[t_2, t_3)$ overlapping one or more consecutive open assertions $A_1, \dots, A_k$ ($k \ge 1$, ordered by `valid_from_ns ASC` with $A_i = [s_i, e_i)$, $s_1 < t_3$, $t_2 < e_k$):
  - Under `STRICT_REJECT`: reject with `E_GRAPH_TEMPORAL_OVERLAP`.
  - Under `REPLACE_SLICE`: before closing any $A_i$, verify that no open `HyperEdge` holds a `NodeRef` with `pinned_assertion_id == A_i.assertion_id` unless that `HyperEdge` is atomically superseded/updated in the same `AppendAssertion` transaction; otherwise abort with `E_GRAPH_ROLE_INTEGRITY_VIOLATION` (`INV-GRAPH-007`). Otherwise, atomically at `tx_new`, close all intersecting open slices $A_1, \dots, A_k$ (`tx_to = tx_new`) and append disjoint segments: trimmed left remainder $A_L[s_1, t_2)$ on $A_1$ (if $s_1 < t_2$, `supersedes_assertion = A_1.assertion_id`), replacement $B[t_2, t_3)$ (`supersedes_assertion = A_1.assertion_id`), and trimmed right remainder $A_R[t_3, e_k)$ on $A_k$ (if $t_3 < e_k$, `supersedes_assertion = A_k.assertion_id`). Fully covered interior slices $A_2, \dots, A_{k-1}$ are closed with no remainder emitted. Historical queries at $t_{tx} < \text{tx\_new}$ continue observing unbroken $A_1, \dots, A_k$ bit-identically.

### 1.4 Time-Travel Query Determinism Proof (`INV-GRAPH-002`)

**Operation:** `OC-CTR-GRAPH-001::QueryAt(QueryAtRequest) -> QueryResult`

1. **Authorization:** `[[S01::VerifyCapability]](cap_token, "OC-CAP-GRAPH-READ", lattice_scope, ...)` authorizes deterministically.
2. **Immutable Commit Anchor:** `(branch_id, tx_time)` resolves uniquely to an immutable Merkle-DAG commit root $R_{tx}$, fixing the reachable assertion multiset forever.
3. **Pure Temporal & Pattern Filter:** Evaluating $\text{Visible}(a, t_{tx}, t_v)$ and `GraphQueryPattern` inspects only immutable fields with zero wall-clock calls or hash-map iteration randomization.
4. **Canonical Total Ordering:** Nodes sort by `(node_id ASC, valid_from_ns ASC, assertion_id ASC)`; edges sort by `(edge_id ASC, valid_from_ns ASC, assertion_id ASC)` with participants sorted by `(RoleName ASC, node_id ASC, pinned_assertion_id ASC)`.
5. **Canonical Digest:** `result_digest = [[S01::ComputeCanonicalDigest]]("blake3-256", "node", canonical_projection)`.
Therefore, any two invocations with identical `(branch_id, tx_time, valid_time_ns, lattice_coord, pattern)` produce bit-identical output and identical `result_digest`.

---

## 2. 4D `Brand × Region × Locale × Channel` Product Lattice (`OC-CTR-GRAPH-002`)

### 2.1 Axis Posets & Product Poset Definition (`INV-GRAPH-004`)

Define four finite bounded posets $(A_B, \le_B)$, $(A_R, \le_R)$, $(A_L, \le_L)$, $(A_C, \le_C)$, each containing universal wildcard top element $\top_k = \text{"*"}$ where $\forall x \in A_k,\; x \le_k \text{"*"}$.
- Specialization $x \le_k y$ denotes "$x$ is at least as specific as $y$" (e.g., `us-ca` $<_R$ `us` $<_R$ `amer` $<_R$ `*`; `agent-mcp` $<_C$ `agent` $<_C$ `*`).
- `RegisterAxisPoset` validates acyclicity and universal top reachability via Kahn topological sort (`E_GRAPH_AXIS_CYCLE` / `E_GRAPH_INVALID_TOP_ELEMENT`), defining longest-path depth from `"*"`:
  $$\text{axis\_depth}_k("*") = 0, \qquad \text{axis\_depth}_k(x) = 1 + \max_{p \in \text{parents}(x)} \text{axis\_depth}_k(p)$$
  Longest-path depth guarantees strict poset monotonicity ($x <_k y \implies \text{axis\_depth}_k(x) > \text{axis\_depth}_k(y)$) on arbitrary DAG posets.
- **4D Product Poset ($\mathcal{L}$):**
  $$\mathcal{L} = A_B \times A_R \times A_L \times A_C$$
  with componentwise specialization order:
  $$(b_1, r_1, l_1, c_1) \sqsubseteq (b_2, r_2, l_2, c_2) \iff (b_1 \le_B b_2) \land (r_1 \le_R r_2) \land (l_1 \le_L l_2) \land (c_1 \le_C c_2)$$
  Top element: $\top_{\mathcal{L}} = (*, *, *, *)$.

### 2.2 `LatticeMeetResolver`: Precedence & Diamond Conflict Detection (`INV-GRAPH-005`)

**Operation:** `OC-CTR-GRAPH-002::ResolveEffectiveGraph(ResolveEffectiveGraphRequest) -> ResolvedProjection`

Given `target_coord` and entity `entity_id` at `(branch_id, tx_time, valid_time_ns)`:
1. **Applicability Filter:** Collect $A_{\text{cand}} = \{a \mid \text{Visible}(a, t_{tx}, t_v) \land \text{target\_coord} \sqsubseteq a.\text{lattice\_coord}\}$.
2. **Specificity Vector:** `spec_vec(a) = (depth_B(b), depth_R(r), depth_L(l), depth_C(c))`, `total_spec(a) = sum(spec_vec(a))`.
3. **Explicit `OverrideEdge` Filtering ($\succ_{\text{ovr}}^+$):** Collect visible `OverrideEdge`s scoped above `target_coord` (`target_coord ⊑ scope_coord`). Dominance relation $\succ_{\text{ovr}}$ MUST be acyclic (`E_GRAPH_OVERRIDE_CYCLE` on `AddOverrideEdge`). Filter out all $\succ_{\text{ovr}}^+$-dominated candidates **FIRST**:
   $$A' = \{a \in A_{\text{cand}} \mid \nexists b \in A_{\text{cand}}.\; b \succ_{\text{ovr}}^+ a\}$$
   Since $\succ_{\text{ovr}}$ is verified acyclic (`INV-GRAPH-005`) over finite $A_{\text{cand}}$, $A' \ne \emptyset$ whenever $A_{\text{cand}} \ne \emptyset$.
4. **Precedence Partial Order ($\succ_{\text{prec}}$) & Per-Field / Entity Diamond Resolution:**
   Apply Rules 2 and 3 strictly over the un-overridden candidate set $A'$:
   - **Rule 2 (Poset Specialization):** For $a_1, a_2 \in A'$, $a_1.\text{coord} \sqsubset a_2.\text{coord} \implies a_1 \succ_{\text{prec}} a_2$.
   - **Rule 3 (Total Specificity Rank):** For incomparable coordinates under $\sqsubseteq$, strictly higher `total_spec` dominates ($\text{total\_spec}(a_1) > \text{total\_spec}(a_2) \implies a_1 \succ_{\text{prec}} a_2$).
   - **Acyclicity & Non-Emptiness Guarantee:** Under longest-path `axis_depth_k`, $a_1.\text{coord} \sqsubset a_2.\text{coord} \implies \text{total\_spec}(a_1) > \text{total\_spec}(a_2)$. Thus every pair $(a_1, a_2)$ with $a_1 \succ_{\text{prec}} a_2$ strictly decreases `total_spec`, proving $\succ_{\text{prec}}$ is strictly acyclic (a strict partial order) and maximal sets are non-empty whenever candidates exist.
   - **Strategy-Scoped Maximal Filtering & Diamond Detection (`INV-GRAPH-005`):**
     - **When `merge_strategy == "WHOLE_ENTITY_REPLACE"`:** Compute entity-level maximal set $M = \max_{\succ_{\text{prec}}}(A')$. If $|M| > 1$, handle collision per `resolution_mode`.
     - **When `merge_strategy == "FIELD_LEVEL_OVERLAY"`:** `fields(a.payload)` decomposes nested `CanonicalMap` objects recursively into canonical dot-escaped leaf paths (`field_path`, e.g., `"seo.subtitle"`, escaping literal `.` and `\` in segment keys as `\.` and `\\`; scalars, arrays, and empty maps `{}` are atomic leaf values). Maximal-rank filtering and diamond detection apply **per leaf `field_path` $f$** over the subset of un-overridden active assertions defining leaf $f$: for every leaf `field_path` $f \in \bigcup_{a \in A'} \text{fields}(a.\text{payload})$, let $A'_f = \{a \in A' \mid a.\text{payload defines leaf } f\}$ and compute $M[f] = \max_{\succ_{\text{prec}}}(A'_f)$. Even if an entity-level dominant assertion $a_1 \in \max_{\succ_{\text{prec}}}(A')$ exists (`|M| == 1`) that omits $f$ (or defines only sibling sub-keys such as `"seo.title"`), any secondary-rank collision $|M[f]| > 1$ (e.g., `a2` at `(*, *, en, *)` and `a3` at `(*, *, *, web)` both defining `"seo.subtitle"` with `total_spec == 1`) is detected deterministically.
     - **Deterministic Prefix-Dominance Resolution (`(p, p.*)` Overlap Elimination):** Before map reconstruction, whenever an atomic leaf path `p` (such as `{}` or a scalar/array) in `{f -> winner(M[f])}` overlaps any descendant leaf path `p.*` (e.g., `p = "seo"` `{}` vs `p.* = "seo.title"` `"Home"`), compare `winner(M[p])` and `winner(M[p.*])` under $\succ_{\text{prec}}$ for every overlapping `(p, p.*)` pair among surviving leaf winners `{f -> winner(M[f])}`:
       - If $\text{winner}(M[p]) \succ_{\text{prec}} \text{winner}(M[p.*])$, discard the dominated descendant `p.*` (so `{}` or scalar/array at `p` wins cleanly regardless of key iteration order).
       - If $\text{winner}(M[p.*]) \succ_{\text{prec}} \text{winner}(M[p])$, discard the dominated ancestor atomic leaf `p` (so `p.*` wins cleanly regardless of key iteration order).
       - If `winner(M[p])` and `winner(M[p.*])` are incomparable under $\succ_{\text{prec}}$, treat `(p, p.*)` as an ambiguous prefix diamond at `field_path = p` (under `STRICT_FAIL_AMBIGUOUS`, fail with `E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND`; under `DETERMINISTIC_AXIS_PRIORITY`, break the tie via `axis_priority` then `assertion_id ASC` and discard the losing path).
       Removing all dominated paths simultaneously prior to map reconstruction guarantees zero `(p, p.*)` overlap and 100% order-independent reconstruction.
     - **Collision Policy (`|M| > 1`, `∃f. |M[f]| > 1`, or incomparable `(p, p.*)` overlap):**
       - Under `STRICT_FAIL_AMBIGUOUS` (mandatory default for policies, claims, and governance): **FAIL** deterministically with `E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND` (`DiamondConflictDetail`). When multiple `field_path`s collide simultaneously (across per-leaf collisions and incomparable `(p, p.*)` prefix overlaps, where an incomparable `(p, p.*)` pair reports `field_path = p`), `DiamondConflictDetail.field_path` deterministically reports the **lexicographically smallest colliding path (`field_path ASC` by UTF-16 code unit sequence)** and its `competing_assertions` (`M[field_path]` or `[winner(M[p]), winner(M[p.*])]`).
       - Under `DETERMINISTIC_AXIS_PRIORITY`: break ties deterministically (entity-level, per-leaf `field_path` $f$, or incomparable `(p, p.*)` prefix overlap) via `axis_priority` permutation of `[B, R, L, C]` then `assertion_id ASC`, discarding any losing path in `(p, p.*)` and recording `diamond_resolved_by_policy: true` and `suppressed_competitors` in `ProvenanceTrace` (ordered by `field_path ASC`).
5. **Field-Level Overlay & `ProvenanceTrace`:** Materializes the winning entity (`WHOLE_ENTITY_REPLACE`) or recursively reconstructed per-leaf overlay map from the prefix-free surviving leaf winners (`{f -> winner(M[f])}` after deterministic `(p, p.*)` prefix-dominance resolution under `FIELD_LEVEL_OVERLAY`, yielding zero `(p, p.*)` overlap and 100% key-order independence), recording per-field `field_path`, `source_assertion_id`, `source_coord`, `inherited_axes`, `overridden_axes`, `resolution_rule`, and `trace_digest`.
6. **Hierarchical `AxisPoset` Integration with `[[S01::LatticeScopeDescriptor]]`:** Because `S01` (`L0`) has zero imports from `S02` (`L1`), `[[S01::VerifyCapability]]` evaluates flat `EXACT_SET` / `ALL` inclusion. Before invoking `S01::VerifyCapability` for `target_coord = (b, r, l, c)`, `S02` expands each axis element $x_k$ to its poset ancestor closure $\uparrow_k(x_k) = \{y \in A_k \mid x_k \le_k y\}$ and maps any admitted ancestor $y \in \uparrow_k(x_k) \cap \text{cap\_token.lattice\_scope}[k]$ into `required_lattice_scope` (falling back to `[x_k]` if empty so `S01` rejects). Consequently, a capability scoped to `EXACT_SET(["amer"])` validly authorizes `"us-ca"` whenever `us-ca <=_R amer`.

---

## 3. Copy-on-Write Merkle-DAG `SpeculativeBranch` & Semantic Merge (`OC-CTR-GRAPH-003`)

### 3.1 $O(1)$ CoW Merkle-DAG Branching (`INV-GRAPH-006`, `INV-GRAPH-010`)

- Every commit `TxCommitHash` points to an immutable persistent Radix-Merkle tree root over `(NodeAssertionIndex, EdgeAssertionIndex, OverrideIndex, AxisPosetIndex)`.
- `ForkBranch` authorizes `OC-CAP-GRAPH-BRANCH-FORK`, resolves `base_merkle_root`, and allocates a `SpeculativeBranch` header in **$O(1)$ time and space** without mutating trunk or copying data.
- Mutations inside a branch MUST satisfy `valid_window ⊆ branch.valid_window_scope` and `coord ⊑ branch.lattice_scope` (`E_GRAPH_OUT_OF_BRANCH_SCOPE`). Any mutation or merge referencing uncommitted/foreign-branch assertions outside the target branch's Merkle-DAG lineage or attempting cross-branch root leakage violates CoW isolation (`INV-GRAPH-006`) and fails with `E_GRAPH_BRANCH_ISOLATION_BREACH`.

### 3.2 `DiffBranch` & `SemanticDelta`

`DiffBranch` computes the symmetric structural and semantic diff relative to `lca_merkle_root = LCA(branch_a.head, branch_b.head)`, producing `added_nodes`, `superseded_nodes`, `added_edges`, `superseded_edges`, `attribute_overrides`, `lattice_coord_shifts`, `temporal_overlaps`, and canonical `delta_digest`.

### 3.3 `ResolveAndMerge` & Mandatory Unresolved-Conflict Prohibition (`INV-GRAPH-008`)

`ResolveAndMerge` compares `Diff(LCA, source)` against `Diff(LCA, target)` and checks four exhaustive conflict classes:
1. **`CONFLICT_STRUCTURAL`**: Both branches superseded the same `(entity_id, lattice_coord)` at overlapping `valid_window`s with differing assertions, or one branch added a `HyperEdge` referencing a node retracted in the other (`INV-GRAPH-007`).
2. **`CONFLICT_TEMPORAL_OVERLAP`**: Combined assertions have overlapping `valid_window`s without an explicit interval split resolution.
3. **`CONFLICT_AMBIGUOUS_DIAMOND`**: Merge introduces incomparable equal-rank assertions under `STRICT_FAIL_AMBIGUOUS` with no `OverrideEdge`.
4. **`CONFLICT_SEMANTIC_INVARIANT`**: Merge introduces an `AxisPoset` cycle, `OverrideEdge` cycle, role cardinality violation, or logical contradiction (e.g., active `Claim` paired with `NegatesEdge` at overlapping `(valid_window, lattice_coord)`).

**Fail-Closed Prohibition Rule (`INV-GRAPH-008`):** `ResolveAndMerge` accepts `source_branch.status ∈ {"OPEN", "CONFLICT_BLOCKED"}` (rejecting `"MERGED"` or `"ABANDONED"` with `E_GRAPH_BRANCH_ALREADY_CLOSED`, and cross-branch lineage tampering with `E_GRAPH_BRANCH_ISOLATION_BREACH`). If any conflict lacks a matching `OC-CAP-GRAPH-BRANCH-MERGE`-authorized, `[[S01::SignatureEnvelope]]`-signed `ResolutionAttestation` bound to its `conflict_hash` (and `CONFLICT_SEMANTIC_INVARIANT` contradictions are never auto-overridable), `ResolveAndMerge`:
1. **Aborts atomically** leaving `target_branch` byte-for-byte unchanged and transitioning `source_branch.status = "CONFLICT_BLOCKED"`.
2. **Returns `E_GRAPH_UNRESOLVED_CONFLICT`** carrying a canonical `ConflictBundle` directed to escalation targets `["S05", "S09"]`. Retries from `CONFLICT_BLOCKED` supplying valid `resolution_attestations` are accepted.

When zero unresolved conflicts remain, `ResolveAndMerge` commits a single atomic merge `TxCommitHash` on `target_branch` with `merkle_parents = [target_head, source_head]` and marks `source_branch.status = "MERGED"`.

---

## 4. Capabilities, Error Codes & Named Invariants (`S02`)

### 4.1 Capability Vocabulary (`OC-CAP-GRAPH-*`)
`OC-CAP-GRAPH-READ`, `OC-CAP-GRAPH-WRITE`, `OC-CAP-GRAPH-SCHEMA-WRITE`, `OC-CAP-GRAPH-LATTICE-WRITE`, `OC-CAP-GRAPH-BRANCH-FORK`, `OC-CAP-GRAPH-BRANCH-MERGE`.

### 4.2 Normative Error Codes (`E_GRAPH_*`)
`E_GRAPH_UNAUTHORIZED_CAPABILITY`, `E_GRAPH_TEMPORAL_OVERLAP`, `E_GRAPH_ROLE_INTEGRITY_VIOLATION`, `E_GRAPH_OUT_OF_BRANCH_SCOPE`, `E_GRAPH_OVERRIDE_CYCLE`, `E_GRAPH_IMMUTABILITY_VIOLATION`, `E_GRAPH_ASSERTION_NOT_FOUND`, `E_GRAPH_ALREADY_SUPERSEDED`, `E_GRAPH_BRANCH_NOT_FOUND`, `E_GRAPH_INVALID_TEMPORAL_COORD`, `E_GRAPH_NONDETERMINISTIC_QUERY`, `E_GRAPH_AXIS_CYCLE`, `E_GRAPH_INVALID_TOP_ELEMENT`, `E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND`, `E_GRAPH_UNRESOLVED_CONFLICT`, `E_GRAPH_BRANCH_ALREADY_CLOSED`, `E_GRAPH_BRANCH_ISOLATION_BREACH`.

### 4.3 Named Invariants (`INV-GRAPH-001`–`INV-GRAPH-010`)
- **`INV-GRAPH-001` (Append-Only Immutability):** Existing assertion bytes are never overwritten or deleted; commit history is strictly monotonic.
- **`INV-GRAPH-002` (Time-Travel Bit-Determinism):** Equal `(branch_id, tx_time, valid_time_ns, lattice_coord, pattern)` yields identical `result_digest`.
- **`INV-GRAPH-003` (Non-Overlapping Active Valid Windows):** Open assertions for the same `(branch, tx, entity_id, coord)` have pairwise disjoint `valid_window`s.
- **`INV-GRAPH-004` (Axis Poset Acyclicity & Top Reachability):** Every axis $(A_k, \le_k)$ is acyclic and every element reaches $\top_k = \text{"*"}$.
- **`INV-GRAPH-005` (Deterministic Lattice Meet & Diamond Safety):** $\succ_{\text{ovr}}$ is acyclic; equal-rank incomparable diamonds fail deterministically in `STRICT_FAIL_AMBIGUOUS`.
- **`INV-GRAPH-006` (Speculative Branch Isolation):** Non-trunk mutations never alter trunk `head_merkle_root` prior to `ResolveAndMerge`.
- **`INV-GRAPH-007` (N-ary Role & Referential Integrity):** Open `HyperEdge`s satisfy `R` cardinality bounds and reference open `HyperNode`s.
- **`INV-GRAPH-008` (Unresolved Conflict Merge Prohibition):** Any unresolved conflict aborts `ResolveAndMerge` atomically and emits `ConflictBundle`.
- **`INV-GRAPH-009` (Capability-Gated Graph Access):** Every operation verifies caller authority via `[[S01::VerifyCapability]]`.
- **`INV-GRAPH-010` (Branch Scope Containment):** Branch assertions fall strictly within `(branch.valid_window_scope, branch.lattice_scope)`.

### 4.4 Operations & Capability Summary (`OC-CTR-GRAPH-001`–`003`)

| Contract | Operation (`name`) | Required Capability | Input -> Output | Notes |
|---|---|---|---|---|
| `OC-CTR-GRAPH-001` | `AppendAssertion` | `OC-CAP-GRAPH-WRITE` | `AppendAssertionRequest -> AppendAssertionReceipt` | Append-only bi-temporal commit with Allen interval splitting |
| `OC-CTR-GRAPH-001` | `SupersedeAssertion` | `OC-CAP-GRAPH-WRITE` | `SupersedeAssertionRequest -> AppendAssertionReceipt` | Append-only supersession closing open `tx_to` at `tx_new` |
| `OC-CTR-GRAPH-001` | `QueryAt` | `OC-CAP-GRAPH-READ` | `QueryAtRequest -> QueryResult` | Pure bit-deterministic time-travel query at `(tx_time, valid_time_ns)` |
| `OC-CTR-GRAPH-001` | `RegisterRoleVocabulary` | `OC-CAP-GRAPH-SCHEMA-WRITE` | `RoleVocabularySpec -> TxCommitHash` | Registers n-ary `HyperEdge` role names & cardinality bounds |
| `OC-CTR-GRAPH-002` | `RegisterAxisPoset` | `OC-CAP-GRAPH-LATTICE-WRITE` | `AxisPosetSpec -> TxCommitHash` | Kahn-verified acyclic axis poset with universal top `*` |
| `OC-CTR-GRAPH-002` | `AddOverrideEdge` | `OC-CAP-GRAPH-LATTICE-WRITE` | `OverrideEdgeInput -> AppendAssertionReceipt` | Appends acyclic explicit `OverrideEdge` dominance |
| `OC-CTR-GRAPH-002` | `ResolveEffectiveGraph` | `OC-CAP-GRAPH-READ` | `ResolveEffectiveGraphRequest -> ResolvedProjection` | 4D BRLC meet + per-field/entity diamond check + `ProvenanceTrace` |
| `OC-CTR-GRAPH-003` | `ForkBranch` | `OC-CAP-GRAPH-BRANCH-FORK` | `ForkBranchRequest -> SpeculativeBranch` | $O(1)$ Copy-on-Write Merkle-DAG speculative branch allocation |
| `OC-CTR-GRAPH-003` | `DiffBranch` | `OC-CAP-GRAPH-READ` | `DiffBranchRequest -> SemanticDelta` | Symmetric structural & semantic diff relative to LCA Merkle root |
| `OC-CTR-GRAPH-003` | `ResolveAndMerge` | `OC-CAP-GRAPH-BRANCH-MERGE` | `ResolveAndMergeRequest -> MergeResult` | Fail-closed 3-way merge blocking unresolved conflicts with `ConflictBundle` |
| `OC-CTR-GRAPH-003` | `AbandonBranch` | `OC-CAP-GRAPH-BRANCH-MERGE` | `AbandonBranchRequest -> SpeculativeBranch` | Marks `OPEN` speculative branch `ABANDONED` preserving audit history |

### 4.5 Emitted Events (`OC-EVT-GRAPH-*`)

| Event ID | Contract | Event Name | Payload Type | Emission Guarantee | Trigger |
|---|---|---|---|---|---|
| `OC-EVT-GRAPH-ASSERTION-APPENDED` | `OC-CTR-GRAPH-001` | `GraphAssertionAppended` | `AppendAssertionReceipt` | `exactly-once-ledger` | `AppendAssertion` commits immutable nodes/edges |
| `OC-EVT-GRAPH-ASSERTION-SUPERSEDED` | `OC-CTR-GRAPH-001` | `GraphAssertionSuperseded` | `SupersessionEventPayload` | `exactly-once-ledger` | `SupersedeAssertion` closes an assertion `tx_to` window |
| `OC-EVT-GRAPH-AXIS-POSET-UPDATED` | `OC-CTR-GRAPH-002` | `AxisPosetUpdated` | `AxisPoset` | `exactly-once-ledger` | `RegisterAxisPoset` registers or extends an acyclic axis poset |
| `OC-EVT-GRAPH-LATTICE-DIAMOND-DETECTED` | `OC-CTR-GRAPH-002` | `LatticeDiamondDetected` | `DiamondConflictDetail` | `at-least-once` | `ResolveEffectiveGraph` detects incomparable equal-rank candidates |
| `OC-EVT-GRAPH-BRANCH-FORKED` | `OC-CTR-GRAPH-003` | `SpeculativeBranchForked` | `SpeculativeBranch` | `exactly-once-ledger` | `ForkBranch` allocates an isolated CoW branch |
| `OC-EVT-GRAPH-BRANCH-MERGED` | `OC-CTR-GRAPH-003` | `BranchMergeCommitted` | `MergeResult` | `exactly-once-ledger` | `ResolveAndMerge` commits a conflict-free merge onto `target_branch` |
| `OC-EVT-GRAPH-BRANCH-MERGE-BLOCKED` | `OC-CTR-GRAPH-003` | `BranchMergeBlockedWithConflictBundle` | `ConflictBundle` | `exactly-once-ledger` | `ResolveAndMerge` aborts atomically on unresolved conflicts |
