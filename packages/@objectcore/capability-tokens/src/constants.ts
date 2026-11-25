import type {
  BlastRadiusTier,
  OcCtrTcb001ErrorCode,
  OcCtrTcb002ErrorCode,
} from '@objectcore/tcb-contracts';

/** Maximum number of delegations after the root CapabilityToken (chain length <= 9). */
export const MAX_DELEGATION_DEPTH = 8;

/** Maximum total CapabilityToken chain length (1 root + up to 8 delegations). */
export const MAX_CAPABILITY_CHAIN_LENGTH = MAX_DELEGATION_DEPTH + 1;

/** Maximum number of signature entries permitted in a QuorumAttestation. */
export const MAX_QUORUM_SIGNERS = 64;

/** Capabilities strictly restricted to HUMAN_ROOT subjects (never delegable to non-root principals). */
export const NON_DELEGABLE_L0_CAPABILITIES: ReadonlySet<string> = new Set([
  'OC-CAP-TCB-ADMIT-L0',
  'OC-CAP-TCB-ROTATE-ROOT',
]);

/** Normative capability action identifier grammar (^OC-CAP-[A-Z0-9-]+$). */
export const CAPABILITY_ACTION_REGEX = /^OC-CAP-[A-Z0-9-]+$/;

/** Total ordering over BlastRadiusTier (LOW < MEDIUM < HIGH < CRITICAL). */
export const BLAST_RADIUS_TIER_ORDER: Readonly<Record<BlastRadiusTier, number>> = {
  LOW: 0,
  MEDIUM: 1,
  HIGH: 2,
  CRITICAL: 3,
};

/** Union of normative S01 error codes across OC-CTR-TCB-001 and OC-CTR-TCB-002. */
export type TcbErrorCode = OcCtrTcb001ErrorCode | OcCtrTcb002ErrorCode;
