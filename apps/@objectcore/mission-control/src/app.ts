import type {
  ApprovalDossier,
  AssembleApprovalDossierRequest,
  AutonomyDialPolicy,
  BlastRadiusGraphDiff,
  CalibrateAutonomyDialRequest,
  ComputeBlastRadiusDiffRequest,
  ContractExecutionContext,
  DossierExpirySweepResult,
  DossierStatusView,
  DualSurfacePreview,
  GetDossierStatusRequest,
  GlobalCircuitBreaker,
  InspectDualSurfacePreviewRequest,
  QuorumDecisionOutcome,
  ResetGlobalCircuitBreakerRequest,
  SubmitQuorumDecisionRequest,
  SweepExpiredDossiersRequest,
  TripGlobalCircuitBreakerRequest,
} from '@objectcore/company-contracts';
import { createDualCompiler, type DualCompiler } from '@objectcore/dual-compiler';
import { createFsmEngine, type FsmEngine } from '@objectcore/fsm-engine';
import { createHypergraphStore, type HypergraphStore } from '@objectcore/hypergraph-core';
import { createMemoryLedger, type MemoryLedger } from '@objectcore/memory-ledger';
import {
  createNeuroSymbolicEngine,
  type NeuroSymbolicEngine,
} from '@objectcore/neuro-symbolic-engine';
import { createProofVerifier, type ProofVerifier } from '@objectcore/proof-verifier';
import type { ContentDigest } from '@objectcore/tcb-contracts';
import {
  calibrateAutonomyDialImpl,
  resetGlobalCircuitBreakerImpl,
  tripGlobalCircuitBreakerImpl,
} from './autonomy-breaker.js';
import {
  computeBlastRadiusDiffImpl,
  inspectDualSurfacePreviewImpl,
} from './blast-radius.js';
import {
  resolveControlTrustAnchors,
  resolveVerifierSigningIdentity,
} from './auth.js';
import { deepClone, deepFreeze } from './canonical.js';
import {
  assembleApprovalDossierImpl,
  ensureSignOffSpecRegistered,
  getDossierStatusImpl,
  submitQuorumDecisionImpl,
  sweepExpiredDossiersImpl,
} from './signoff.js';
import type {
  MissionControlApp,
  MissionControlAppOptions,
  MissionControlEvent,
} from './types.js';

/**
 * Instantiates the S09 Human Mission Control Layer-4 application implementing
 * OC-CTR-CTRL-001 (BlastRadiusGraphDiff & DualSurfacePreview),
 * OC-CTR-CTRL-002 (ApprovalDossier & SignOffFSM Quorum Ceremony), and
 * OC-CTR-CTRL-003 (AutonomyDialPolicy & GlobalCircuitBreaker).
 */
export function createMissionControlApp(
  options?: MissionControlAppOptions
): MissionControlApp {
  const anchors = resolveControlTrustAnchors(options);
  const verifierIdentity = resolveVerifierSigningIdentity(
    options,
    anchors.rootKeySet?.root_set_digest
  );

  const hypergraphStore: HypergraphStore =
    options?.hypergraphStore ?? createHypergraphStore();
  const fsmEngine: FsmEngine =
    options?.fsmEngine ?? createFsmEngine({ hypergraphStore });
  const proofVerifier: ProofVerifier =
    options?.proofVerifier ??
    createProofVerifier({
      hypergraphStore,
      verifierPrincipal: verifierIdentity.principal,
      verifierPrivateKey: verifierIdentity.privateKeyHex,
      getCommittedMerkleRoots: options?.getCommittedMerkleRoots
        ? options.getCommittedMerkleRoots
        : options?.committedMerkleRoots
          ? () => options.committedMerkleRoots!
          : undefined,
    });
  const dualCompiler: DualCompiler =
    options?.dualCompiler ??
    createDualCompiler({
      hypergraphStore,
      proofVerifier,
      latticeRegistry: options?.latticeRegistry,
      verifierPrivateKey: verifierIdentity.privateKeyHex,
      compilerPrincipal: verifierIdentity.principal,
      compilerPrivateKey: verifierIdentity.privateKeyHex,
    });
  const neuroSymbolicEngine: NeuroSymbolicEngine =
    options?.neuroSymbolicEngine ??
    createNeuroSymbolicEngine({
      hypergraphStore,
      latticeRegistry: options?.latticeRegistry,
    });
  const memoryLedger: MemoryLedger =
    options?.memoryLedger ??
    createMemoryLedger({
      hypergraphStore,
      fsmEngine,
      neuroSymbolicEngine,
      latticeRegistry: options?.latticeRegistry,
    });

  const signOffSpecDigest = ensureSignOffSpecRegistered(fsmEngine, options);

  const diffsById = new Map<string, BlastRadiusGraphDiff>();
  const dossiersById = new Map<string, ApprovalDossier>();
  const dossierRequestDigests = new Map<string, ContentDigest>();
  const autonomyPolicies = new Map<string, AutonomyDialPolicy>();
  const circuitBreakers = new Map<string, GlobalCircuitBreaker>();
  const mintedMerkleRoots: ContentDigest[] = [];
  const consumedQuorumNonces: ContentDigest[] = [];
  const events: MissionControlEvent[] = [];

  function emitEvent(event: MissionControlEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    if (options?.onEvent) {
      options.onEvent(frozen);
    }
  }

  const blastRadiusDeps = {
    hypergraphStore,
    latticeResolver: options?.latticeResolver,
    dualCompiler,
    memoryLedger,
    options,
    diffsById,
    mintedMerkleRoots,
    emitEvent,
  };

  const signOffDeps = {
    hypergraphStore,
    fsmEngine,
    proofVerifier,
    options,
    dossiersById,
    dossierRequestDigests,
    mintedMerkleRoots,
    consumedQuorumNonces,
    emitEvent,
    getSignOffSpecDigest: () => deepClone(signOffSpecDigest),
  };

  const autonomyBreakerDeps = {
    fsmEngine,
    neuroSymbolicEngine,
    options,
    autonomyPolicies,
    circuitBreakers,
    mintedMerkleRoots,
    consumedQuorumNonces,
    emitEvent,
  };

  function ComputeBlastRadiusDiff(
    input: ComputeBlastRadiusDiffRequest,
    ctx?: ContractExecutionContext
  ): BlastRadiusGraphDiff {
    return computeBlastRadiusDiffImpl(input, blastRadiusDeps, ctx);
  }

  function InspectDualSurfacePreview(
    input: InspectDualSurfacePreviewRequest,
    ctx?: ContractExecutionContext
  ): DualSurfacePreview {
    return inspectDualSurfacePreviewImpl(input, blastRadiusDeps, ctx);
  }

  function AssembleApprovalDossier(
    input: AssembleApprovalDossierRequest,
    ctx?: ContractExecutionContext
  ): ApprovalDossier {
    return assembleApprovalDossierImpl(input, signOffDeps, ctx);
  }

  function SubmitQuorumDecision(
    input: SubmitQuorumDecisionRequest,
    ctx?: ContractExecutionContext
  ): QuorumDecisionOutcome {
    return submitQuorumDecisionImpl(input, signOffDeps, ctx);
  }

  function SweepExpiredDossiers(
    input: SweepExpiredDossiersRequest,
    ctx?: ContractExecutionContext
  ): DossierExpirySweepResult {
    return sweepExpiredDossiersImpl(input, signOffDeps, ctx);
  }

  function GetDossierStatus(
    input: GetDossierStatusRequest,
    ctx?: ContractExecutionContext
  ): DossierStatusView {
    return getDossierStatusImpl(input, signOffDeps, ctx);
  }

  function CalibrateAutonomyDial(
    input: CalibrateAutonomyDialRequest,
    ctx?: ContractExecutionContext
  ): AutonomyDialPolicy {
    return calibrateAutonomyDialImpl(input, autonomyBreakerDeps, ctx);
  }

  function TripGlobalCircuitBreaker(
    input: TripGlobalCircuitBreakerRequest,
    ctx?: ContractExecutionContext
  ): GlobalCircuitBreaker {
    return tripGlobalCircuitBreakerImpl(input, autonomyBreakerDeps, ctx);
  }

  function ResetGlobalCircuitBreaker(
    input: ResetGlobalCircuitBreakerRequest,
    ctx?: ContractExecutionContext
  ): GlobalCircuitBreaker {
    return resetGlobalCircuitBreakerImpl(input, autonomyBreakerDeps, ctx);
  }

  return {
    ComputeBlastRadiusDiff,
    InspectDualSurfacePreview,
    AssembleApprovalDossier,
    SubmitQuorumDecision,
    SweepExpiredDossiers,
    GetDossierStatus,
    CalibrateAutonomyDial,
    TripGlobalCircuitBreaker,
    ResetGlobalCircuitBreaker,
    getEvents: () => events.map((e) => deepClone(e)),
    getDossier: (dossierId: string) => {
      const d = dossiersById.get(dossierId);
      return d ? deepClone(d) : undefined;
    },
    getBlastRadiusDiff: (diffId: string) => {
      const diff = diffsById.get(diffId);
      return diff ? deepClone(diff) : undefined;
    },
    getAutonomyDialPolicy: (policyId: string) => {
      const policy = autonomyPolicies.get(policyId);
      return policy ? deepClone(policy) : undefined;
    },
    getCircuitBreaker: (breakerId: string) => {
      const breaker = circuitBreakers.get(breakerId);
      return breaker ? deepClone(breaker) : undefined;
    },
    getSignOffSpecDigest: () => deepClone(signOffSpecDigest),
    getHypergraphStore: () => hypergraphStore,
    getFsmEngine: () => fsmEngine,
    getProofVerifier: () => proofVerifier,
    getDualCompiler: () => dualCompiler,
    getNeuroSymbolicEngine: () => neuroSymbolicEngine,
    getMemoryLedger: () => memoryLedger,
  };
}
