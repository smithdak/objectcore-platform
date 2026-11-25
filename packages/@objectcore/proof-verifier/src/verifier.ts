import type {
  AssembleProofBundleInput,
  AuditClaimDAGInput,
  ClaimClosureProofResult,
  ClaimClosureReport,
  CompileDesignA11yInput,
  DesignA11yCheckReport,
  DesignA11yProofResult,
  EdgeVerificationResult,
  EvaluateProofRuleInput,
  ProofBundle,
  ProofBundleVerificationResult,
  ProofRuleEvalResult,
  ProofRuleRegistrationReceipt,
  RegisterProofRuleInput,
  VerifiableArtifactIR,
  VerifyClaimClosureInput,
  VerifyEdgeRenderInput,
  VerifyProofBundleInput,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext } from '@objectcore/graph-contracts';
import { createHypergraphStore, type HypergraphStore } from '@objectcore/hypergraph-core';
import type { CapabilityToken, PrincipalId } from '@objectcore/tcb-contracts';
import { computeCapabilityTokenDigest, type CapabilityTokenBody } from '@objectcore/tcb-kernel';
import { deepClone } from './canonical.js';
import { auditClaimDependencyDagImpl, verifyClaimClosureImpl } from './claim-closure.js';
import { compileDesignA11yProofImpl, validateDesignA11yPureImpl } from './design-a11y.js';
import {
  assembleProofBundleImpl,
  verifyEdgeRenderProbeImpl,
  verifyProofBundleImpl,
} from './edge-bundle.js';
import {
  evaluateProofRulePluginImpl,
  registerProofRulePluginImpl,
  type RegisteredProofRuleRecord,
} from './proof-rules.js';
import type { ProofVerifier, ProofVerifierEvent, ProofVerifierOptions } from './types.js';

const S04_SYSTEM_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:proof-verifier-s04-bridge',
  key_id: 'proof-verifier-s04-k1',
  key_epoch: 1,
  public_key_alg: 'ed25519',
  public_key_hex: '0'.repeat(64),
  trust_anchor_digest: {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  },
  kernel_measurement_digest: {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  },
};

function createInternalS02CapToken(): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: 'tok-s04-internal-s02-bridge',
    issuer: S04_SYSTEM_PRINCIPAL,
    subject: S04_SYSTEM_PRINCIPAL,
    actions: ['OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-WRITE'],
    lattice_scope: {
      brand: { mode: 'ALL', values: [] },
      region: { mode: 'ALL', values: [] },
      locale: { mode: 'ALL', values: [] },
      channel: { mode: 'ALL', values: [] },
    },
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: 0,
    not_after_tx: Number.MAX_SAFE_INTEGER,
    not_before_utc_ms: Number.MIN_SAFE_INTEGER,
    not_after_utc_ms: Number.MAX_SAFE_INTEGER,
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: 's04-internal-bridge-nonce',
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: S04_SYSTEM_PRINCIPAL.key_id,
      key_epoch: S04_SYSTEM_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

/**
 * Instantiates the S04 Verification-as-Proof Compiler implementing
 * OC-CTR-PROOF-001, OC-CTR-PROOF-002, OC-CTR-PROOF-003, and OC-REG-PROOF-RULE.
 */
export function createProofVerifier(options?: ProofVerifierOptions): ProofVerifier {
  const store: HypergraphStore =
    options?.hypergraphStore ??
    createHypergraphStore({
      isAxisRefinedBy: options?.latticeRegistry
        ? (axis, narrow, wide) =>
            options.latticeRegistry!.isAxisLessOrEqual(axis, narrow, wide)
        : undefined,
    });
  const s02CapToken = options?.s02CapToken ?? createInternalS02CapToken();
  const events: ProofVerifierEvent[] = [];
  const ruleRegistry = new Map<string, RegisteredProofRuleRecord>();

  const emitEvent = (event: ProofVerifierEvent): void => {
    events.push(event);
    options?.onEvent?.(event);
  };

  return {
    CompileDesignA11yProof(
      input: CompileDesignA11yInput,
      ctx?: ContractExecutionContext
    ): DesignA11yProofResult {
      return compileDesignA11yProofImpl(input, emitEvent, ctx, options);
    },

    ValidateDesignA11yPure(
      input: VerifiableArtifactIR,
      ctx?: ContractExecutionContext
    ): DesignA11yCheckReport {
      return validateDesignA11yPureImpl(input, ctx, options);
    },

    RegisterProofRulePlugin(
      input: RegisterProofRuleInput,
      ctx?: ContractExecutionContext
    ): ProofRuleRegistrationReceipt {
      return registerProofRulePluginImpl(
        input,
        store,
        s02CapToken,
        ruleRegistry,
        emitEvent,
        ctx,
        options
      );
    },

    EvaluateProofRulePlugin(
      input: EvaluateProofRuleInput,
      ctx?: ContractExecutionContext
    ): ProofRuleEvalResult {
      return evaluateProofRulePluginImpl(input, ruleRegistry, ctx, options);
    },

    VerifyClaimClosure(
      input: VerifyClaimClosureInput,
      ctx?: ContractExecutionContext
    ): ClaimClosureProofResult {
      return verifyClaimClosureImpl(input, store, s02CapToken, emitEvent, ctx, options);
    },

    AuditClaimDependencyDAG(
      input: AuditClaimDAGInput,
      ctx?: ContractExecutionContext
    ): ClaimClosureReport {
      return auditClaimDependencyDagImpl(input, store, s02CapToken, ctx, options);
    },

    VerifyEdgeRenderProbe(
      input: VerifyEdgeRenderInput,
      ctx?: ContractExecutionContext
    ): EdgeVerificationResult {
      return verifyEdgeRenderProbeImpl(input, emitEvent, ctx, options);
    },

    AssembleProofBundle(
      input: AssembleProofBundleInput,
      ctx?: ContractExecutionContext
    ): ProofBundle {
      return assembleProofBundleImpl(input, emitEvent, ctx, options);
    },

    VerifyProofBundle(
      input: VerifyProofBundleInput,
      ctx?: ContractExecutionContext
    ): ProofBundleVerificationResult {
      return verifyProofBundleImpl(input, ctx, options);
    },

    getEvents(): readonly ProofVerifierEvent[] {
      return [...events];
    },

    getHypergraphStore(): HypergraphStore {
      return store;
    },

    getRegisteredProofRules(): readonly ProofRuleRegistrationReceipt[] {
      return [...ruleRegistry.values()].map((entry) => deepClone(entry.receipt));
    },
  };
}
