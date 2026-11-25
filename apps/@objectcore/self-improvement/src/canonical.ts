import type {
  ImprovementBranchProposal,
  TelemetryObservationBatch,
} from '@objectcore/company-contracts';
import { deepClone, toCanonicalAst } from '@objectcore/company-primitives';
import { ComputeCanonicalDigest } from '@objectcore/crypto-proofs';
import type { ContentDigest, HashAlg } from '@objectcore/tcb-contracts';

export type TelemetryObservationBatchBody = Omit<TelemetryObservationBatch, 'observation_digest'>;
export type ImprovementBranchProposalBody = Omit<ImprovementBranchProposal, 'proposal_digest'>;

/**
 * Computes canonical ContentDigest over a TelemetryObservationBatch body
 * using domain: 'memory-trace' under OC-CANON-JSON-v1.
 */
export function computeObservationBatchDigest(
  batch: TelemetryObservationBatchBody,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'memory-trace',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      batch_id: batch.batch_id,
      target_domain: batch.target_domain,
      telemetry_events: batch.telemetry_events,
      retrieved_memories: batch.retrieved_memories,
      autonomy_snapshot: batch.autonomy_snapshot,
    }),
  });
}

/**
 * Computes canonical ContentDigest over an ImprovementBranchProposal body
 * using domain: 'proposal' under OC-CANON-JSON-v1.
 */
export function computeBranchProposalDigest(
  proposal: ImprovementBranchProposalBody,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      proposal_id: proposal.proposal_id,
      batch_id: proposal.batch_id,
      target_domain: proposal.target_domain,
      speculative_branch: proposal.speculative_branch,
      candidate_actions: proposal.candidate_actions,
      simulation_envelope: proposal.simulation_envelope,
      semantic_delta: proposal.semantic_delta,
      predicted_conflicts: proposal.predicted_conflicts,
      fsm_simulations: proposal.fsm_simulations,
      would_commit_cleanly: proposal.would_commit_cleanly,
    }),
  });
}

export { deepClone, toCanonicalAst };
