import type { AxiomId, CeremonyKind, ProofKind } from '@objectcore/tcb-contracts';

/** Ordered 8-tuple of immutable ConstitutionalAxiom identifiers (AXIOM-TCB-01..08). */
export const AXIOM_IDS: readonly [
  AxiomId,
  AxiomId,
  AxiomId,
  AxiomId,
  AxiomId,
  AxiomId,
  AxiomId,
  AxiomId,
] = [
  'AXIOM-TCB-01',
  'AXIOM-TCB-02',
  'AXIOM-TCB-03',
  'AXIOM-TCB-04',
  'AXIOM-TCB-05',
  'AXIOM-TCB-06',
  'AXIOM-TCB-07',
  'AXIOM-TCB-08',
] as const;

/** Maximum Merkle inclusion path steps permitted per ProofReceipt (Spec 01 §5). */
export const MAX_PROOF_CHAIN_LEN = 32;

/** Maximum ProofReceipts evaluated per admission request (Spec 01 §5). */
export const MAX_PROOF_RECEIPTS = 256;

/** Built-in Layer-0 immutable TCB package names (normalized and scoped forms). */
export const BUILTIN_L0_PACKAGES: ReadonlySet<string> = new Set([
  'tcb-kernel',
  'crypto-proofs',
  'capability-tokens',
  '@objectcore/tcb-kernel',
  '@objectcore/crypto-proofs',
  '@objectcore/capability-tokens',
]);

/** Replay/telemetry proof kinds permitted to bind against replay_benchmark_digest or artifact_digest. */
export const REPLAY_BENCHMARK_PROOF_KINDS: ReadonlySet<ProofKind> = new Set<ProofKind>([
  'AUTONOMY_POLICY',
  'PARITY_CERT',
  'CANARY_TELEMETRY',
]);

/** Quorum ceremonies authorized for L0 mutations (Spec 01 §7). */
export const L0_QUORUM_CEREMONIES: ReadonlySet<CeremonyKind> = new Set<CeremonyKind>([
  'TCB_MUTATION',
  'ROOT_KEY_ROTATION',
]);
