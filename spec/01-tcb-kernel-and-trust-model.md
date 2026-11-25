# Spec 01 — Immutable Trusted Computing Base & Trust Model (`S01`: `OC-TCB-KERNEL`)

> **Status:** Normative Specification (`M1`)  
> **Subsystem:** [`S01`](../registry/subsystems/S01-tcb-kernel.json) (`OC-TCB-KERNEL`, Layer `L0`, `dependencies: []`)  
> **Contracts:** [`C01`](../registry/contracts/C01-tcb-contracts.json) (`OC-CTR-TCB-001`, `OC-CTR-TCB-002`)  
> **Owned Packages:** `packages/@objectcore/tcb-kernel`, `packages/@objectcore/crypto-proofs`, `packages/@objectcore/capability-tokens`

---

## 1. Subsystem Identity, Topological Isolation & Package Ownership

`S01` (`OC-TCB-KERNEL`) is the immutable Layer-0 cryptographic and constitutional root of `objectcore.ai`. All upper layers (`L1`–`L4`) rely on `S01` to canonicalize and hash artifacts, verify `CapabilityToken` chains, validate `ProofReceipt` Merkle inclusions, verify `HUMAN_ROOT` quorums, and gate autonomous evolution via `SelfImprovementAdmissionGate`.

### 1.1 Owned Target Packages (Disjoint Ownership Seam)

1. **`packages/@objectcore/crypto-proofs`**: Deterministic canonical serialization (`OC-CANON-JSON-v1`, `OC-CANON-CBOR-v1`), length-delimited domain-separated `ContentDigest`, `SignatureEnvelope` verification, and `ProofReceipt` Merkle inclusion validation.
2. **`packages/@objectcore/capability-tokens`**: Disjoint `PrincipalClass` / `PrincipalId` identity binding, `M-of-N` `QuorumAttestation` verification, attenuated `CapabilityToken` semilattice evaluation (`VerifyCapability`, `AttenuateCapability`), and fail-closed `RevocationFrontier` enforcement.
3. **`packages/@objectcore/tcb-kernel`**: Pure bounded-execution `ConstitutionalAxiom` evaluator (`AXIOM-TCB-01`–`08`), `SelfImprovementAdmissionGate` (`AdmitSelfImprovement`), and append-only audit chain commitments.

### 1.2 TCB Isolation Rules (`INV-TCB-001`)

- **Zero Upward or Sibling Dependencies:** `S01` has `dependencies: []` and zero runtime imports from `L1`–`L4`. Pure structural descriptors (`LatticeScopeDescriptor`, `ResourceScopeDescriptor`, `SelfImprovementProposal`) allow `S01` to enforce 4D BRLC and resource boundaries without importing [`S02`](02-bitemporal-hypergraph-lattice.md) or [`S03`](03-executable-state-machines.md).
- **Zero Ambient I/O or Nondeterminism:** `S01` executes zero network I/O, zero filesystem mutation, zero wall-clock reads (dual-clock `(now_tx, now_utc_ms)` is passed explicitly as verified input), and zero dynamic code evaluation.
- **Immutable Ring (`L0-immutable-tcb`):** `S01` is non-hot-swappable (`hot_swappable: false`) and unconditionally `WRITE_DENY` to `AUTONOMOUS_AGENT` principals (`AXIOM-TCB-01`, `INV-TCB-006`).

---

## 2. Cryptographic Canonicalization & Content Addressing (`INV-TCB-003`)

### 2.1 Deterministic Canonical Serialization Profiles

`S01` defines two isomorphic canonical byte encodings over the ObjectCore Canonical Value AST (`CanonicalValueAST`):

1. **`OC-CANON-JSON-v1` (Normative Text Profile, RFC 8785-Compatible + Strict Guards)**:
   - **Encoding:** UTF-8 without BOM; all string keys and values MUST pass Unicode Normalization Form C (NFC) validation prior to serialization (`E_TCB_CANON_INVALID_ENCODING` on non-NFC strings or unpaired surrogates).
   - **Map Key Ordering & Uniqueness:** Object keys are sorted strictly ascending by UTF-16 code unit sequence (RFC 8785 §3.2.3). Duplicate keys at parse or serialization boundaries MUST fail immediately with `E_TCB_CANON_DUPLICATE_KEY` (last-write-wins is forbidden).
   - **Whitespace:** Zero insignificant whitespace outside quoted string literals.
   - **Numeric Determinism:** `NaN`, `+Infinity`, `-Infinity`, and subnormal floats are rejected (`E_TCB_CANON_NON_DETERMINISTIC`). Negative zero (`-0`) normalizes to `0`. Safe integers in $[-(2^{53}-1), 2^{53}-1]$ serialize without fractional point or exponent; 64-bit signed/unsigned integers (`tx`, `utc_ms`, `int64`) exceeding 53-bit magnitude—including negative pre-1970 `int64` nanosecond timestamps—serialize as canonical decimal strings (`^-?[0-9]+$`, strictly rejecting `"-0"` and leading zeros) in typed `int64`/`uint64` AST slots in JSON or native 64-bit integers in CBOR.
   - **Forbidden Values:** `undefined`, cyclic references, and unescaped control characters (`U+0000`–`U+001F`) outside standard JSON escapes are rejected.

2. **`OC-CANON-CBOR-v1` (Normative Binary Profile, RFC 8949 §4.2 Deterministic Encoding)**:
   - Shortest-length integer and floating-point encoding required.
   - Map keys sorted by bytewise lexicographical order of their deterministically encoded CBOR bytes; duplicate keys rejected (`E_TCB_CANON_DUPLICATE_KEY`).
   - Indefinite-length arrays, maps, byte strings, and text strings are strictly forbidden (`E_TCB_CANON_NON_DETERMINISTIC`).

3. **Canonical Default-Elision & Unknown-Variant Digest Stability (`INV-TCB-003`):**
   - **Canonical Default-Elision:** Prior to hashing via `ComputeCanonicalDigest`, `OC-CANON-JSON-v1` and `OC-CANON-CBOR-v1` omit `required: false` fields whose runtime value equals their schema-declared `"default"` (including empty `_preservedExtensions: {}`, `null` optional fields, or empty optional arrays `[]` where `"default": []`), ensuring older payloads omitting optional defaults and upgraded payloads carrying default values hash bit-identically (`Law C1`).
   - **Verbatim Unknown-Variant Preservation:** Open string-tagged discriminant fields (e.g., `node_kind`, `edge_kind`, `kind`) preserve unrecognized variant strings verbatim during canonicalization and relay—never normalizing them to a generic `"UNKNOWN"` token that would alter `ContentDigest`.

### 2.2 Algorithm Agility Envelope & Domain-Separated Hashing

All content digests conform to `ContentDigest` (canonical schema URN `OC-SCHEMA-TCB-ContentDigest@v1.0`):
$$\text{ContentDigest} ::= (\text{alg}: \text{HashAlg},\ \text{domain}: \text{DomainKind},\ \text{digest\_hex}: \text{Hex64})$$
where:
- `HashAlg ∈ {"blake3-256", "sha2-256"}` (`"blake3-256"` default primary; `"sha2-256"` FIPS/interoperability secondary), and `digest_hex` is exactly 64 lowercase hexadecimal characters (`^[0-9a-f]{64}$`).
- **Canonical URN Form:** `oc:digest:v1:<alg>:<domain>:<digest_hex>`.
- **Registered `DomainKind` Tags:** `"node" | "edge" | "branch" | "fsm-spec" | "fsm-tx" | "cap-token" | "proof-leaf" | "proof-node" | "axiom-eval" | "proposal" | "quorum" | "admission" | "ir-bundle" | "parity-cert" | "memory-trace" | "revocation" | "root-set"`.

**Domain-Separated Preimage Construction (`ComputeCanonicalDigest`):**
Given domain tag $k \in \text{DomainKind}$ and canonical payload bytes $B = \text{Encode}_{\text{canon}}(x)$:
$$\text{Preimage}(k, B) = \text{UTF8}(\text{"oc:v1:"} \parallel k \parallel \text{":"}) \parallel \text{u64be}(|B|) \parallel B$$
$$\text{ComputeCanonicalDigest}(\text{alg}, k, x) = \bigl(\text{alg},\ k,\ \text{hex}(\text{H}_{\text{alg}}(\text{Preimage}(k, \text{Encode}_{\text{canon}}(x))))\bigr)$$

**Merkle Tree Domain Separation:**
- Leaf hash: $H_{\text{leaf}}(x) = \text{H}_{\text{alg}}(\text{"oc:v1:proof-leaf:"} \parallel \text{u64be}(|B|) \parallel B)$
- Internal node hash: $H_{\text{node}}(L, R) = \text{H}_{\text{alg}}(\text{"oc:v1:proof-node:"} \parallel \text{u64be}(64) \parallel L_{\text{raw32}} \parallel R_{\text{raw32}})$
where $L_{\text{raw32}}, R_{\text{raw32}} \in \{0,1\}^{256}$ are raw 32-byte digests.

### 2.3 Formal Cryptographic Guarantees

1. **Injectivity on Canonical AST:** For fixed profile $P$ and `CanonicalValueAST`, $\text{Encode}_P(v_1) = \text{Encode}_P(v_2) \implies v_1 \equiv_{\text{AST}} v_2$.
2. **Prefix-Free Domain Non-Collision:** Because domain tags match `^[a-z0-9-]+$` (never containing `:`) and are terminated by `:` followed by an 8-byte big-endian byte length $\text{u64be}(|B|)$, $\text{Preimage}(k_1, B_1) = \text{Preimage}(k_2, B_2) \implies k_1 = k_2 \land B_1 = B_2$.
3. **Leaf/Node Separation:** Disjoint `proof-leaf` and `proof-node` domains eliminate second-preimage tree-forging attacks.

### 2.4 `SignatureEnvelope` (`OC-SCHEMA-TCB-SignatureEnvelope@v1.0`)

- **Supported Algorithms (`SignatureAlg`):** `"ed25519" | "ecdsa-p256-sha256" | "webauthn-es256"`.
- Signatures sign the canonical `ContentDigest` URN bytes bound to `(signer_principal_id, key_id, key_epoch)`, never uncanonicalized raw payloads.
- `webauthn-es256` carries `webauthn_authenticator_data_b64` and `webauthn_client_data_hash_hex` for FIDO2 hardware-key verification of `HUMAN_ROOT` principals.

---

## 3. Principal Identity & Quorum Model (`PrincipalId`, `QuorumAttestation`)

### 3.1 Three Disjoint Principal Classes (`INV-TCB-002`)

| `PrincipalClass` | Identity Binding | Key Custody | Permissible Authority | Hard Prohibition |
|---|---|---|---|---|
| `HUMAN_ROOT` | Registered in active `RootKeySet` (`root_set_digest`) | Hardware-backed (FIDO2/WebAuthn ES256, HSM, or air-gapped Ed25519) | Sign `QuorumAttestation`, issue root `CapabilityToken`s, update `RevocationFrontier`, rotate root keys via `M-of-N` quorum | Single root principal cannot bypass `M-of-N` threshold where $M > 1$ |
| `AUTONOMOUS_AGENT` | Ephemeral or bounded-lease identity tied to `parent_token_hash` | Ephemeral enclave/session Ed25519 key | Act strictly within attenuated `CapabilityToken` lattice, resource, and time bounds (`A0`–`A4`) | **NEVER** mint `HUMAN_ROOT`, **NEVER** vote in `QuorumAttestation`, **NEVER** write to `L0` |
| `SYSTEM_KERNEL` | Bound to deterministic `kernel_measurement_digest` | Kernel/enclave attestation Ed25519 key | Sign read-only attestations (`ProofReceipt`, `AxiomVerdict`, `AdmissionReceipt`, `AdmissionRejection`) | **NEVER** mutate domain hypergraph truth, **NEVER** mint capabilities, **NEVER** cast human quorum votes |

### 3.2 `PrincipalId` (`OC-SCHEMA-TCB-PrincipalId@v1.0`)

`PrincipalId` binds `{ principal_class, id (oc:principal:<class_slug>:<32hex>), key_id, key_epoch, public_key_alg, public_key_hex, trust_anchor_digest, kernel_measurement_digest? }`.

### 3.3 `QuorumAttestation` (`OC-SCHEMA-TCB-QuorumAttestation@v1.0`) & `VerifyQuorumAttestation`

- **Ceremony Kinds (`CeremonyKind`):** `"TCB_MUTATION" | "AUTONOMY_CEILING_ELEVATION" | "ROOT_KEY_ROTATION" | "EMERGENCY_CIRCUIT_BREAK_RESET" | "GENESIS_BOOT"`.
- **Deterministic Verification Algorithm (`VerifyQuorumAttestation`):**
  1. Assert `1 <= threshold_m <= eligible_root_count_n`, `signatures.length <= 64`, and `root_set_digest` matches active `RootKeySet`.
  2. Compute canonical challenge digest $D_Q = \text{ComputeCanonicalDigest}(\text{"blake3-256"}, \text{"quorum"}, \{\text{ceremony\_kind}, \text{target\_digest}, \text{policy\_id}, \text{threshold\_m}, \text{root\_set\_digest}, \text{nonce}, \text{expires\_at\_tx}, \text{expires\_at\_utc\_ms}\})$.
  3. For every signature entry:
     - Assert `principal_id.principal_class == "HUMAN_ROOT"` (`E_TCB_QUORUM_NON_ROOT_SIGNER`).
     - Assert `principal_id` and `key_id` are active in `RootKeySet` and unrevoked in fresh `RevocationFrontier` (`E_TCB_KEY_REVOKED`).
     - Verify `signature` over $D_Q$ (`E_TCB_SIGNATURE_INVALID`).
  4. Deduplicate by `principal_id.id`: reject duplicates (`E_TCB_QUORUM_DUPLICATE_PRINCIPAL`) and assert `distinct_signers >= threshold_m` (`E_TCB_QUORUM_INSUFFICIENT_SIGNERS`).
  5. Assert dual-clock validity (`issued_at_tx <= now_tx <= expires_at_tx` and `issued_at_utc_ms <= now_utc_ms <= expires_at_utc_ms`, else `E_TCB_QUORUM_EXPIRED`) and single-use nonce `(ceremony_kind, target_digest, nonce) ∉ consumed_nonces` (`E_TCB_QUORUM_NONCE_REUSED`).

---

## 4. Attenuated Capability Token Algebra (`CapabilityToken`, `OC-CAP-TCB-*`)

### 4.1 Capability Product Semilattice (`INV-TCB-005`)

Authority is modeled as a bounded product semilattice:
$$\mathcal{L}_{\text{cap}} = (\mathcal{P}(\text{ActionSet}),\ \subseteq) \times (\mathcal{B}_{\text{BRLC}},\ \sqsubseteq_{\text{BRLC}}) \times (\mathcal{R}_{\text{res}},\ \sqsubseteq_{\text{res}}) \times (\mathcal{T}_{\text{win}},\ \subseteq) \times (\mathbb{N}_{\le D_{\max}},\ \le)$$
where $T_{\text{child}} \sqsubseteq T_{\text{parent}}$ requires simultaneous narrowing across all five components:
1. **Actions (`actions`):** Non-empty subset of registered `OC-CAP-*` identifiers ($A_{\text{child}} \subseteq A_{\text{parent}}$).
2. **4D Lattice Scope (`LatticeScopeDescriptor`, `OC-SCHEMA-TCB-LatticeScopeDescriptor@v1.0`):** Each axis (`brand`, `region`, `locale`, `channel`) is `{ mode: "ALL" | "EXACT_SET", values: string[] }` (empty `EXACT_SET` is rejected). $S_1 \sqsubseteq_{\text{axis}} S_2 \iff S_2.\text{mode} = \text{"ALL"} \lor (S_1.\text{mode} = \text{"EXACT\_SET"} \land S_1.\text{values} \subseteq S_2.\text{values})$.
3. **Resource Scope (`ResourceScopeDescriptor`, `OC-SCHEMA-TCB-ResourceScopeDescriptor@v1.0`):** `{ tenant_ids, subsystem_ids, node_prefixes, max_blast_radius_tier }` with total tier order `LOW < MEDIUM < HIGH < CRITICAL`. Empty `node_prefixes: []` (like empty `EXACT_SET`) is invalid and MUST be rejected (`E_TCB_CAPABILITY_DENIED` / `E_TCB_AXIOM_INPUT_INVALID`; use `["*"]` for unrestricted prefix scope). Every prefix element `p` in `node_prefixes` MUST be either `"*"` or a normalized canonical path (`p.startswith("/")`, zero `""` elements, zero `"."` or `".."` path segments, zero `"//"` empty segments, and trailing slash stripped before path-segment boundary comparison); any malformed prefix is rejected fail-closed with `E_TCB_CAPABILITY_DENIED` / `E_TCB_ATTENUATION_VIOLATION`. Child must refine every axis/prefix using **path-segment boundary matching**: `∀p_c ∈ child.node_prefixes, ∃p_p ∈ parent.node_prefixes` such that `p_p == "*" || p_c == p_p || p_c.startswith(p_p.rstrip("/") + "/")` (strictly blocking empty-string global wildcard bypasses, dot-traversal `/tenants/acme/../acme_corp/secret` bypasses, and cross-tenant prefix collisions such as `/tenants/acme` matching `/tenants/acme_corp/secret`), and satisfy `child.max_blast_radius_tier <= parent.max_blast_radius_tier`.
4. **Dual-Clock Lease Window:** Both `[not_before_tx, not_after_tx]` and `[not_before_utc_ms, not_after_utc_ms]` must be contained inside parent bounds.
5. **Delegation Depth:** Bounded by `MAX_DELEGATION_DEPTH = 8` (`1 <= chain.length <= 9`); at root hop `i == 0`, `0 <= token_chain[0].max_delegation_depth <= 8` (`MAX_DELEGATION_DEPTH`), and every hop `i >= 1` (`0`-indexed) must satisfy $0 \le d_i \le \min(d_{i-1} - 1,\; 8 - i)$ (`E_TCB_DELEGATION_DEPTH_EXCEEDED`).

### 4.2 Root Issuance & Non-Delegable Capabilities

- **Root Token Rule:** `parent_token_hash == null` is valid iff `issuer.principal_class == "HUMAN_ROOT"` and `issuer` is active in `RootKeySet` (plus `root_quorum_hash != null` for quorum-gated capabilities).
- **Non-Delegable L0 Capabilities:** `OC-CAP-TCB-ADMIT-L0` and `OC-CAP-TCB-ROTATE-ROOT` MUST never be held by `AUTONOMOUS_AGENT` or `SYSTEM_KERNEL` principals (`E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN`).

### 4.3 `AttenuateCapability` Pre-Sign Canonical Binding, Depth & Chain-Linkage Invariants

- **Pre-Sign Input Completeness (`AttenuateCapabilityInput`):** `AttenuateCapabilityInput` explicitly supplies `token_id: string` and `revocation_epoch: uint64` alongside `child_subject`, `attenuated_actions`, `attenuated_lattice_scope`, `attenuated_resource_scope`, `child_not_before_*`, `child_not_after_*`, `child_max_delegation_depth`, and `nonce`. The caller's `issuer_signature` signs the pre-computed `child.token_digest = ComputeCanonicalDigest(alg, "cap-token", canonical_body)` over all canonical body fields (`token_id`, `issuer`, `subject`, `actions`, `lattice_scope`, `resource_scope`, `not_before_tx`, `not_after_tx`, `not_before_utc_ms`, `not_after_utc_ms`, `max_delegation_depth`, `parent_token_hash`, `root_quorum_hash`, `revocation_epoch`, `nonce`), where `issuer = parent.subject` and `parent_token_hash = parent.token_digest`.
- **Mandatory Attenuation Preconditions:**
  1. `1 <= parent_chain.length <= 8` (`MAX_DELEGATION_DEPTH = 8`, guaranteeing the returned chain of length `parent_chain.length + 1 <= 9` passes `VerifyCapability`), and `0 <= child_max_delegation_depth <= min(parent.max_delegation_depth - 1, 8 - parent_chain.length)`.
  2. If `child_subject.principal_class != "HUMAN_ROOT"`, `OC-CAP-TCB-ADMIT-L0` and `OC-CAP-TCB-ROTATE-ROOT` MUST be absent from `attenuated_actions` (`E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN`).
  3. **Canonical `node_prefixes` Sanitization:** Every prefix in `parent.resource_scope.node_prefixes` and `attenuated_resource_scope.node_prefixes` MUST be `"*"` or a normalized canonical path (`startswith("/")`, zero `""` elements, zero `"."` or `".."` segments, zero `"//"` empty segments, trailing slash stripped before path-segment boundary comparison; malformed prefixes fail with `E_TCB_CAPABILITY_DENIED` / `E_TCB_ATTENUATION_VIOLATION`).
  4. **Hop Linkage, Epoch Monotonicity & Quorum Inheritance:** `child.parent_token_hash == parent.token_digest`, `child.issuer.{id, key_id, public_key_hex, principal_class, key_epoch, public_key_alg, trust_anchor_digest} == parent.subject.*`, `child.revocation_epoch >= parent.revocation_epoch`, and `child.root_quorum_hash == parent.root_quorum_hash` (`E_TCB_ATTENUATION_VIOLATION`).
- **Registered Capabilities:** `OC-CAP-TCB-READ`, `OC-CAP-TCB-VERIFY`, `OC-CAP-TCB-ATTENUATE`, `OC-CAP-TCB-ATTEST-PROOF`, `OC-CAP-TCB-PROPOSE-UPGRADE`, `OC-CAP-TCB-ADMIT-L1L4`, `OC-CAP-TCB-ADMIT-L0`, `OC-CAP-TCB-ROTATE-ROOT`, `OC-CAP-TCB-REVOKE`.

### 4.4 Fail-Closed `RevocationFrontier` (`INV-TCB-004`)

`RevocationFrontier` (`OC-SCHEMA-TCB-RevocationFrontier@v1.0`) carries `frontier_epoch`, `issued_at_tx`, `issued_at_utc_ms`, `max_staleness_ms` (default `300_000` ms), `revoked_token_merkle_root`, `revoked_token_digests`, `revoked_principal_ids`, `revoked_key_ids`, and a `HUMAN_ROOT` signature:
1. Missing, signature-invalid, or Merkle-inconsistent frontier fails closed (`E_TCB_REVOCATION_UNAVAILABLE`). Specifically, `revoked_token_merkle_root` MUST equal the domain-separated Merkle root (`proof-leaf` / `proof-node`) over canonically sorted `revoked_token_digests` (or the all-zero `ContentDigest` when `revoked_token_digests == []`).
2. `now_utc_ms - issued_at_utc_ms > max_staleness_ms` OR `frontier_epoch < max_i(T_i.revocation_epoch)` fails closed (`E_TCB_REVOCATION_STALE`).
3. Root depth at `i == 0` satisfies `0 <= T_0.max_delegation_depth <= 8` (`E_TCB_DELEGATION_DEPTH_EXCEEDED`), every `node_prefixes` entry passes canonical path sanitization (`"*"` or `startswith("/")`, zero `""`/`"."`/`".."`/`"//"` segments, trailing slash stripped) (`E_TCB_CAPABILITY_DENIED` / `E_TCB_ATTENUATION_VIOLATION`), and every token hop `T_0, ..., T_k` (`k <= 8`) in `VerifyCapability` is verified for hop-linkage (`T_i.parent_token_hash == T_{i-1}.token_digest`, `T_i.issuer == T_{i-1}.subject`, `T_i.revocation_epoch >= T_{i-1}.revocation_epoch`, `T_i.root_quorum_hash == T_{i-1}.root_quorum_hash`), depth monotonicity (`0 <= T_i.max_delegation_depth <= min(T_{i-1}.max_delegation_depth - 1, 8 - i)`), revoked token digests/principals/keys (`E_TCB_TOKEN_REVOKED`), and dual-clock bounds (`E_TCB_TOKEN_EXPIRED`).

---

## 5. Immutable `ConstitutionalAxiom` Predicates (`AXIOM-TCB-01`–`08`)

Every `ConstitutionalAxiom` is a **pure, total, deterministic, side-effect-free, bounded-execution** predicate (`MAX_DELEGATION_DEPTH = 8`, `MAX_PROOF_CHAIN_LEN = 32`, `MAX_PROOF_RECEIPTS = 256`, `MAX_QUORUM_SIGNERS = 64`), returning an `AxiomVerdict` (`OC-SCHEMA-TCB-AxiomVerdict@v1.0`). `EvaluateConstitutionalAxioms` evaluates all 8 unconditionally (no short-circuit hiding multiple violations) (`INV-TCB-007`). Inside `AxiomEvalContext`, every `ProofVerificationResult` carries `artifact_digest`, `lattice_scope`, `verifier_principal_id`, and `proposer_principal_id`, and every `QuorumVerificationResult` carries `signer_ids`, enabling standalone enforcement of `AXIOM-TCB-05..07` without information loss:

1. **`AXIOM-TCB-01` (TCB Immutability to Agent Writes):** Let `is_l0_touch = (target_layer == 0) ∨ (affected_packages ∩ L0_PACKAGES ≠ ∅) ∨ ("S01" ∈ target_subsystems) ∨ touches_axioms ∨ touches_root_keys`. Any L0 touch without both an `M-of-N` `HUMAN_ROOT` `QuorumAttestation` AND a `TCB_FORMAL_SPEC` `ProofReceipt` emits `VETO (E_TCB_L0_WRITE_DENIED)`.
2. **`AXIOM-TCB-02` (Fail-Closed Capability Enforcement):** Every action or proposal requires a valid `CapabilityToken` chain verified by `VerifyCapability` against a fresh `RevocationFrontier` (`VETO: E_TCB_CAPABILITY_DENIED`).
3. **`AXIOM-TCB-03` (Monotonic Capability Attenuation):** Every delegation hop $(T_{i-1} \to T_i)$ satisfies $T_i \sqsubseteq T_{i-1}$ and $0 \le d_i \le d_{i-1} - 1$ (`VETO: E_TCB_ATTENUATION_VIOLATION`).
4. **`AXIOM-TCB-04` (Human Quorum for TCB & Autonomy Ceiling Elevation):** Mutating `L0`, rotating `RootKeySet`, or exceeding `current_capability_ceiling` / elevating `AutonomyTier` requires a verified `M-of-N` `HUMAN_ROOT` `QuorumAttestation` (`VETO: E_TCB_QUORUM_REQUIRED`).
5. **`AXIOM-TCB-05` (Proof-Carrying Transition Integrity):** Every promoted transition or `SelfImprovementProposal` requires 100% verified coverage of `required_proof_kinds[]` bound to `artifact_digest` (`VETO: E_TCB_PROOF_MISSING_OR_INVALID`).
6. **`AXIOM-TCB-06` (Evidence-Bound Normative Claims):** Whenever `has_normative_claims == true` (or `CLAIM_EVIDENCE` is required), a verified `CLAIM_EVIDENCE` `ProofReceipt` covering `target_lattice_scope` is mandatory (`VETO: E_TCB_UNSUBSTANTIATED_CLAIM`).
7. **`AXIOM-TCB-07` (Non-Self-Elevation & Separation of Duties):** Forbids non-`HUMAN_ROOT` minting `HUMAN_ROOT`, `verifier_principal.id == proposer_principal_id`, and proposer self-approval (`VETO: E_TCB_SELF_ELEVATION_FORBIDDEN`).
8. **`AXIOM-TCB-08` (Audit Log Append-Only Integrity):** Proposal `prev_audit_digest` must equal `expected_prev_audit_digest` and commit deterministically to `new_audit_digest` (`VETO: E_TCB_AUDIT_CHAIN_BROKEN`).

---

## 6. `ProofReceipt` Taxonomy & Merkle/Signature Verification (`INV-TCB-008`)

### 6.1 Canonical `ProofKind` Taxonomy (`C01`)

`S01` registers the canonical `ProofKind` enum consumed across [`S03`](03-executable-state-machines.md) and `L2`–`L4` verifiers:

| `ProofKind` | Governed Verification Domain | Canonical `predicate_id` Family (`OC-PROOF-*`) |
|---|---|---|
| `DESIGN_A11Y` | Design token compliance & WCAG structural/focus/contrast invariants | `OC-PROOF-DESIGN-A11Y` |
| `CLAIM_EVIDENCE` | Evidence-bound factual claim closure across valid window & BRLC lattice | `OC-PROOF-CLAIM-CLOSURE` |
| `EDGE_RENDER` | PoP edge render attestation & anomaly probe telemetry | `OC-PROOF-EDGE-RENDER`, `OC-PROOF-EDGE-ANOMALY` |
| `FSM_STATIC` | Static statechart reachability/deadlock/livelock & lifecycle proven state | `OC-PROOF-FSM-STATIC`, `OC-PROOF-LIFECYCLE-PROVEN` |
| `PARITY_CERT` | Dual-surface semantic parity & DXP migration parity certificates | `OC-PROOF-SURFACE-PARITY`, `OC-PROOF-MIGRATION-PARITY` |
| `MIGRATION_CODEC` | Bidirectional schema codec & data retention policy compliance | `OC-PROOF-MIGRATION-CODEC`, `OC-PROOF-RETENTION-POLICY` |
| `TCB_FORMAL_SPEC` | L0 formal specification proofs & constitutional violation receipts | `OC-PROOF-TCB-FORMAL`, `OC-PROOF-INVARIANT-VIOLATION` |
| `STRUCTURAL_SCHEMA` | Hypergraph/schema structural integrity & approval dossier bundle digest | `OC-PROOF-STRUCTURAL-SCHEMA`, `OC-PROOF-PROOF-BUNDLE` |
| `SIGNOFF_ATTESTATION` | Human principal approval, rejection, remediation, or quorum attestation | `OC-PROOF-SIGNOFF-APPROVED`, `OC-PROOF-HUMAN-APPROVAL`, `OC-PROOF-HUMAN-REJECTION`, `OC-PROOF-QUORUM-ATTESTATION`, `OC-PROOF-REMEDIATION` |
| `AUTONOMY_POLICY` | Calibrated `A0`–`A4` autonomy policy, calibration drift, and recovery proofs | `OC-PROOF-AUTONOMY-POLICY`, `OC-PROOF-CALIBRATION-DRIFT`, `OC-PROOF-CALIBRATION-RECOVERY` |
| `CANARY_TELEMETRY` | Canary cohort health and statistical progression gate | `OC-PROOF-CANARY-TELEMETRY` |
| `ROLLBACK_TRIGGER` | Authorized fast-path rollback trigger receipt | `OC-PROOF-ROLLBACK-TRIGGER` |
| `CIRCUIT_BREAKER` | Emergency circuit-breaker freeze receipt | `OC-PROOF-CIRCUIT-BREAKER` |
| `BLAST_RADIUS_DIGEST` | Transitive blast-radius graph diff digest attestation | `OC-PROOF-BLAST-RADIUS` |
| `COUNTEREXAMPLE_WITNESS` | Diagnostic counterexample witness for negative/failure transitions | `OC-PROOF-COUNTEREXAMPLE`, `OC-PROOF-EDGE-COUNTEREXAMPLE`, `OC-PROOF-DOSSIER-ERROR` |

### 6.2 `ProofReceipt` (`OC-SCHEMA-TCB-ProofReceipt@v1.0`) & `VerifyProofReceipt`

Each `ProofReceipt` binds `receipt_id`, `proof_kind`, `artifact_digest`, `predicate_id`, `lattice_scope`, `merkle_root`, `merkle_leaf_index`, `merkle_inclusion_path` (`<= 32` steps), `verifier_principal`, `proposer_principal_id`, dual-clock validity bounds (`issued_at_*`..`valid_until_*`), `counterexample_digest`, `receipt_digest`, and `signature`.

`VerifyProofReceipt` executes deterministically:
1. **Bounds & Counterexample Rule:** Assert `merkle_inclusion_path.length <= 32` (`E_TCB_AXIOM_BOUND_EXCEEDED`). Whenever `proof_kind != "COUNTEREXAMPLE_WITNESS"` (and unconditionally for `AdmitSelfImprovement`), assert `counterexample_digest == null` (`E_TCB_PROOF_BINDING_MISMATCH`).
2. **Artifact, Kind & Lattice Binding:** Assert `receipt.artifact_digest == expected_artifact_digest`, `receipt.proof_kind == expected_proof_kind`, and `expected_lattice_scope ⊑ receipt.lattice_scope` (`E_TCB_PROOF_BINDING_MISMATCH`).
3. **Canonical Leaf Digest:** Recompute `ComputeCanonicalDigest(alg, "proof-leaf", canonical_body_without_sig)` and assert equality with `receipt.receipt_digest` (`E_TCB_DIGEST_MISMATCH`).
4. **Separation of Duties & Verifier Trust:** Assert `verifier_principal.id != proposer_principal_id` (`E_TCB_SELF_ATTESTATION_FORBIDDEN`), verify `verifier_principal ∈ trusted_verifiers[proof_kind]`, and confirm unrevoked in `RevocationFrontier`.
5. **Signature & Merkle Inclusion Fold:** Verify `signature` over `receipt_digest`, fold `merkle_inclusion_path` with $H_{\text{node}}$ domain separation, and assert resulting root equals `receipt.merkle_root ∈ committed_merkle_roots` (`E_TCB_MERKLE_INCLUSION_FAILED`).
6. **Dual-Clock Freshness:** Assert `issued_at_tx <= now_tx <= valid_until_tx` and `issued_at_utc_ms <= now_utc_ms <= valid_until_utc_ms` (`E_TCB_PROOF_EXPIRED`).

---

## 7. `SelfImprovementAdmissionGate` (`OC-CTR-TCB-002`)

`AdmitSelfImprovement` is the single non-bypassable gate for all system upgrades (`SelfImprovementProposal`, `OC-SCHEMA-TCB-SelfImprovementProposal@v1.0`):

1. **Proposal Integrity:** Verify `proposal_digest` and `proposer_signature`.
2. **Capability Gate:** Verify `proposer_cap_token_chain` for `OC-CAP-TCB-PROPOSE-UPGRADE` (or `OC-CAP-TCB-ADMIT-L0` when L0) under fresh `RevocationFrontier`.
3. **L0 Boundary Gate (`INV-TCB-006`):** If `is_l0_touch` is true, require BOTH a verified `M-of-N` `HUMAN_ROOT` `QuorumAttestation` (`TCB_MUTATION` or `ROOT_KEY_ROTATION`) AND a verified `TCB_FORMAL_SPEC` `ProofReceipt` (`counterexample_digest == null`); otherwise emit `AdmissionRejection` (`E_TCB_L0_WRITE_DENIED` / `E_TCB_QUORUM_REQUIRED`).
4. **L1–L4 Proof & Ceiling Gate (`INV-TCB-009`):** Assert `"COUNTEREXAMPLE_WITNESS" ∉ proposal.required_proof_kinds` (`E_TCB_PROOF_BINDING_MISMATCH`). Verify 100% coverage of `required_proof_kinds` with `counterexample_digest == null`: replay/telemetry proof kinds (`AUTONOMY_POLICY`, `PARITY_CERT`, `CANARY_TELEMETRY`) bind `VerifyProofReceiptInput.expected_artifact_digest` to `proposal.replay_benchmark_digest` (when verifying replay/parity benchmarks) or `proposal.artifact_digest`, whereas all structural, design/a11y, claim, migration-codec, sign-off, blast-radius, and TCB proofs (`TCB_FORMAL_SPEC`, `STRUCTURAL_SCHEMA`, `DESIGN_A11Y`, `CLAIM_EVIDENCE`, `EDGE_RENDER`, `FSM_STATIC`, `MIGRATION_CODEC`, `SIGNOFF_ATTESTATION`, `BLAST_RADIUS_DIGEST`) bind strictly to `proposal.artifact_digest`. If `elevation_requested` or `requested_capabilities ⊈ current_capability_ceiling`, require verified `AUTONOMY_CEILING_ELEVATION` `QuorumAttestation` (`E_TCB_CAPABILITY_CEILING_EXCEEDED`).
5. **Conjunctive Axiom Gate (`INV-TCB-007`):** Run `EvaluateConstitutionalAxioms` over `AXIOM-TCB-01`–`08`. Any `VETO` produces `AdmissionRejection`.
6. **Audit Chain Commit (`INV-TCB-010`):** Verify `proposal.prev_audit_digest == expected_prev_audit_digest`, compute `new_audit_digest`, sign with `SYSTEM_KERNEL`, and return `AdmissionReceipt` or `AdmissionRejection`.

---

## 8. Error Codes & Named Invariant Catalog (`S01`)

### 8.1 Normative Error Codes (`E_TCB_*`)
`E_TCB_CANON_DUPLICATE_KEY`, `E_TCB_CANON_INVALID_ENCODING`, `E_TCB_CANON_NON_DETERMINISTIC`, `E_TCB_UNSUPPORTED_ALGORITHM`, `E_TCB_DIGEST_MISMATCH`, `E_TCB_SIGNATURE_INVALID`, `E_TCB_UNTRUSTED_KEY`, `E_TCB_KEY_REVOKED`, `E_TCB_CAPABILITY_DENIED`, `E_TCB_TOKEN_EXPIRED`, `E_TCB_TOKEN_REVOKED`, `E_TCB_REVOCATION_UNAVAILABLE`, `E_TCB_REVOCATION_STALE`, `E_TCB_DELEGATION_DEPTH_EXCEEDED`, `E_TCB_ATTENUATION_VIOLATION`, `E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN`, `E_TCB_QUORUM_INSUFFICIENT_SIGNERS`, `E_TCB_QUORUM_DUPLICATE_PRINCIPAL`, `E_TCB_QUORUM_NON_ROOT_SIGNER`, `E_TCB_QUORUM_EXPIRED`, `E_TCB_QUORUM_NONCE_REUSED`, `E_TCB_QUORUM_REQUIRED`, `E_TCB_PROOF_BINDING_MISMATCH`, `E_TCB_PROOF_MISSING_OR_INVALID`, `E_TCB_UNTRUSTED_VERIFIER`, `E_TCB_SELF_ATTESTATION_FORBIDDEN`, `E_TCB_MERKLE_INCLUSION_FAILED`, `E_TCB_PROOF_EXPIRED`, `E_TCB_L0_WRITE_DENIED`, `E_TCB_CAPABILITY_CEILING_EXCEEDED`, `E_TCB_UNSUBSTANTIATED_CLAIM`, `E_TCB_SELF_ELEVATION_FORBIDDEN`, `E_TCB_AUDIT_CHAIN_BROKEN`, `E_TCB_AXIOM_INPUT_INVALID`, `E_TCB_AXIOM_BOUND_EXCEEDED`.

### 8.2 Named Invariants (`INV-TCB-001`–`INV-TCB-010`)
- **`INV-TCB-001` (Acyclic L0 Root Isolation):** `S01` has `dependencies: []` and zero imports from `L1`–`L4`.
- **`INV-TCB-002` (Principal Class Non-Escalation):** Non-root principals never mint `HUMAN_ROOT`, join `RootKeySet`, or cast quorum votes.
- **`INV-TCB-003` (Canonical Hashing Injectivity & Zero Ambient Nondeterminism):** Identical `CanonicalValueAST` under fixed `(alg, domain)` always yields identical `ContentDigest`.
- **`INV-TCB-004` (Fail-Closed Revocation & Lease Freshness):** Absent, invalid, or stale `RevocationFrontier`, or expired dual-clock lease, denies verification.
- **`INV-TCB-005` (Monotonic Capability Attenuation):** Every delegation link satisfies $T_{\text{child}} \sqsubseteq T_{\text{parent}}$ and $0 \le d_{\text{child}} \le d_{\text{parent}} - 1$.
- **`INV-TCB-006` (L0 Immutability to Autonomous Writes):** Autonomous agents have unconditional `WRITE_DENY` on L0; L0 mutations require `M-of-N` human quorum + `TCB_FORMAL_SPEC` proof.
- **`INV-TCB-007` (Constitutional Axiom Purity & Bounded Completeness):** `AXIOM-TCB-01`–`08` are pure, bounded-time predicates evaluated conjunctively.
- **`INV-TCB-008` (Proof Binding & Non-Self-Attestation):** Every `ProofReceipt` binds `artifact_digest`, `proof_kind`, `LatticeScopeDescriptor`, and committed `merkle_root` with `verifier != proposer`.
- **`INV-TCB-009` (Capability Ceiling Non-Bypass):** No L1–L4 proposal exceeds `current_capability_ceiling` or elevates `AutonomyTier` without verified `HUMAN_ROOT` quorum.
- **`INV-TCB-010` (Append-Only Audit Hash Chain):** Every admission decision and quorum consumption advances `new_audit_digest` deterministically with single-use nonces.

### 8.3 Operations & Capability Summary (`OC-CTR-TCB-001`, `OC-CTR-TCB-002`)

| Contract | Operation (`name`) | Required Capability | Input -> Output | Notes |
|---|---|---|---|---|
| `OC-CTR-TCB-001` | `ComputeCanonicalDigest` | `public-pure` | `ComputeCanonicalDigestInput -> ContentDigest` | `OC-CANON-JSON-v1` / `OC-CANON-CBOR-v1` domain-separated hashing |
| `OC-CTR-TCB-001` | `VerifySignature` | `OC-CAP-TCB-VERIFY` | `VerifySignatureInput -> SignatureVerificationResult` | Verifies `SignatureEnvelope` against `RootKeySet` & fresh `RevocationFrontier` (denies with `E_TCB_CAPABILITY_DENIED` on unauthorized caller) |
| `OC-CTR-TCB-001` | `VerifyCapability` | `OC-CAP-TCB-VERIFY` | `VerifyCapabilityInput -> CapabilityVerificationResult` | Multi-hop semilattice, path-segment boundary, epoch & Merkle verification |
| `OC-CTR-TCB-001` | `AttenuateCapability` | `OC-CAP-TCB-ATTENUATE` | `AttenuateCapabilityInput -> CapabilityToken` | Monotonic child attenuation (`chain <= 8`, depth & non-root L0 guards) |
| `OC-CTR-TCB-001` | `VerifyProofReceipt` | `OC-CAP-TCB-VERIFY` | `VerifyProofReceiptInput -> ProofVerificationResult` | Merkle inclusion, `verifier != proposer`, dual-clock freshness (denies with `E_TCB_CAPABILITY_DENIED` on unauthorized caller) |
| `OC-CTR-TCB-002` | `VerifyQuorumAttestation` | `OC-CAP-TCB-VERIFY` | `VerifyQuorumInput -> QuorumVerificationResult` | `M-of-N` `HUMAN_ROOT` signature & single-use nonce verification (denies with `E_TCB_CAPABILITY_DENIED` on unauthorized caller) |
| `OC-CTR-TCB-002` | `EvaluateConstitutionalAxioms` | `OC-CAP-TCB-VERIFY` | `EvaluateAxiomsInput -> AxiomEvaluationBundle` | Conjunctive bounded `AXIOM-TCB-01`–`08` evaluation (`E_TCB_CAPABILITY_DENIED` on unauthorized caller) |
| `OC-CTR-TCB-002` | `AdmitSelfImprovement` | `OC-CAP-TCB-PROPOSE-UPGRADE` | `AdmitSelfImprovementInput -> AdmissionDecision` | Non-bypassable admission gate & audit hash chain commit |

### 8.4 Emitted Events (`OC-EVT-TCB-*`)

| Event ID | Contract | Event Name | Payload Type | Emission Guarantee | Trigger |
|---|---|---|---|---|---|
| `OC-EVT-TCB-CAP-VERIFIED` | `OC-CTR-TCB-001` | `CapabilityVerified` | `CapabilityVerificationResult` | `best-effort-telemetry` | `VerifyCapability` passes semilattice verification |
| `OC-EVT-TCB-CAP-ATTENUATED` | `OC-CTR-TCB-001` | `CapabilityAttenuated` | `CapabilityToken` | `exactly-once-ledger` | `AttenuateCapability` derives a valid child `CapabilityToken` |
| `OC-EVT-TCB-CAP-REJECTED` | `OC-CTR-TCB-001` | `CapabilityRejected` | `TCBRejectionEventPayload` | `exactly-once-ledger` | Fail-closed capability or `RevocationFrontier` denial |
| `OC-EVT-TCB-PROOF-VERIFIED` | `OC-CTR-TCB-001` | `ProofReceiptVerified` | `ProofVerificationResult` | `best-effort-telemetry` | `VerifyProofReceipt` confirms Merkle inclusion & verifier trust |
| `OC-EVT-TCB-QUORUM-VERIFIED` | `OC-CTR-TCB-002` | `QuorumVerified` | `QuorumVerificationResult` | `exactly-once-ledger` | `VerifyQuorumAttestation` verifies `M-of-N` quorum and consumes nonce |
| `OC-EVT-TCB-AXIOMS-EVALUATED` | `OC-CTR-TCB-002` | `ConstitutionalAxiomsEvaluated` | `AxiomEvaluationBundle` | `best-effort-telemetry` | `EvaluateConstitutionalAxioms` evaluates `AXIOM-TCB-01`–`08` |
| `OC-EVT-TCB-ADMISSION-ACCEPTED` | `OC-CTR-TCB-002` | `SelfImprovementAdmitted` | `AdmissionReceipt` | `exactly-once-ledger` | `AdmitSelfImprovement` admits proposal and advances audit chain |
| `OC-EVT-TCB-ADMISSION-REJECTED` | `OC-CTR-TCB-002` | `SelfImprovementRejected` | `AdmissionRejection` | `exactly-once-ledger` | `AdmitSelfImprovement` vetoes proposal and records rejection |
