import {
  isExactPrincipalMatch,
  VerifyQuorumAttestation,
} from '@objectcore/capability-tokens';
import {
  ActionClass_VARIANTS,
  ContractError,
  TeamId_VARIANTS,
  TelemetryOutcomeKind_VARIANTS,
  type ActionClass,
  type ApprovalRequest,
  type AutonomyBudget,
  type BudgetEvaluationInput,
  type BudgetEvaluationResult,
  type ConstitutionalPolicyContract,
  type ContractExecutionContext,
  type CreateApprovalRequestInput,
  type CustodyActionInput,
  type CustodyVerificationReceipt,
  type EmergencyFreezeInput,
  type EmergencyFreezeReceipt,
  type EmitOutcomeTelemetryInput,
  type OutcomeTelemetryEvent,
  type TeamId,
  type TelemetryOutcomeKind,
  type UpdateAutonomyBudgetInput,
} from '@objectcore/company-contracts';
import {
  assertValidContentDigest,
  ComputeCanonicalDigest,
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import { buildSignedProofReceipt } from '@objectcore/proof-verifier';
import {
  MemoryClass_VARIANTS,
  type MemoryClass,
  type QuotaUtilizationReport,
} from '@objectcore/protocol-contracts';
import {
  AutonomyTier_VARIANTS,
  BlastRadiusTier_VARIANTS,
  type AutonomyTier,
  type BlastRadiusTier,
  type CapabilityToken,
  type ContentDigest,
} from '@objectcore/tcb-contracts';
import { MAX_PROOF_RECEIPTS } from '@objectcore/tcb-kernel';
import {
  assertEligibleHumanRole,
  authorizeGovernanceCapability,
  getAllowedRolesForCeremony,
  resolveGovernanceTrustAnchors,
} from './auth.js';
import {
  computeApprovalRequestDigest,
  computeAutonomyBudgetDigest,
  computeBudgetEvaluationArtifactDigest,
  computeEmergencyFreezeActionDigest,
  computeEmergencyFreezeReceiptDigest,
  computeOutcomeTelemetryEventDigest,
  createDefaultGovernanceVerifierIdentity,
  deepClone,
  toCanonicalAst,
} from './canonical.js';
import {
  AUTONOMY_TIER_ORDER,
  BLAST_RADIUS_TIER_ORDER,
  DEFAULT_POLICY_PROOF_TTL_MS,
  DEFAULT_POLICY_PROOF_TTL_TX,
  GLOBAL_LATTICE_SCOPE,
  throwGovError,
  type CompanyGovernanceErrorCode,
  type CompanyGovernanceEvent,
  type CompanyGovernanceService,
  type CompanyGovernanceServiceOptions,
} from './types.js';

const TEAM_IDS = new Set<string>(TeamId_VARIANTS);
const ACTION_CLASSES = new Set<string>(ActionClass_VARIANTS);
const TELEMETRY_OUTCOME_KINDS = new Set<string>(TelemetryOutcomeKind_VARIANTS);
const AUTONOMY_TIERS = new Set<string>(AutonomyTier_VARIANTS);
const BLAST_RADIUS_TIERS = new Set<string>(BlastRadiusTier_VARIANTS);
const MEMORY_CLASSES = new Set<string>(MemoryClass_VARIANTS);

function assertNonNegativeInteger(
  value: unknown,
  label: string,
  errorCode: CompanyGovernanceErrorCode
): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throwGovError(
      errorCode,
      `${label} must be a non-negative safe integer, got ${String(value)}`
    );
  }
  return value;
}

function assertNonEmptyString(
  value: unknown,
  label: string,
  errorCode: CompanyGovernanceErrorCode
): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throwGovError(errorCode, `${label} must be a non-empty string`);
  }
  return value;
}

function validatePolicyContract(
  policy: ConstitutionalPolicyContract | null | undefined,
  errorCode: CompanyGovernanceErrorCode
): ConstitutionalPolicyContract {
  if (!policy || typeof policy !== 'object') {
    throwGovError(errorCode, 'Missing ConstitutionalPolicyContract');
  }
  assertNonEmptyString(policy.policy_id, 'policy.policy_id', errorCode);
  if (
    !Number.isSafeInteger(policy.m_of_n_threshold) ||
    !Number.isSafeInteger(policy.eligible_root_count_n) ||
    policy.m_of_n_threshold < 1 ||
    policy.m_of_n_threshold > policy.eligible_root_count_n
  ) {
    throwGovError(
      errorCode,
      `Invalid ConstitutionalPolicyContract quorum bounds (${policy.m_of_n_threshold}-of-${policy.eligible_root_count_n})`
    );
  }
  if (!policy.root_key_set || !Array.isArray(policy.root_key_set.active_principals)) {
    throwGovError(errorCode, 'ConstitutionalPolicyContract missing valid root_key_set');
  }
  try {
    assertValidContentDigest(policy.policy_digest, 'E_TCB_DIGEST_MISMATCH');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwGovError(errorCode, `Invalid policy.policy_digest: ${msg}`);
  }
  if (typeof policy.emergency_frozen !== 'boolean') {
    throwGovError(errorCode, 'ConstitutionalPolicyContract emergency_frozen must be a boolean');
  }
  return policy;
}

function validateAutonomyBudgetStructure(
  budget: AutonomyBudget | null | undefined,
  label: string,
  errorCode: CompanyGovernanceErrorCode
): AutonomyBudget {
  if (!budget || typeof budget !== 'object') {
    throwGovError(errorCode, `Missing ${label}`);
  }
  assertNonEmptyString(budget.budget_id, `${label}.budget_id`, errorCode);
  if (typeof budget.team_id !== 'string' || !TEAM_IDS.has(budget.team_id)) {
    throwGovError(errorCode, `${label} invalid team_id "${String(budget.team_id)}"`);
  }
  if (typeof budget.max_autonomy_tier !== 'string' || !AUTONOMY_TIERS.has(budget.max_autonomy_tier)) {
    throwGovError(errorCode, `${label} invalid max_autonomy_tier "${String(budget.max_autonomy_tier)}"`);
  }
  if (
    typeof budget.max_blast_radius_tier !== 'string' ||
    !BLAST_RADIUS_TIERS.has(budget.max_blast_radius_tier)
  ) {
    throwGovError(
      errorCode,
      `${label} invalid max_blast_radius_tier "${String(budget.max_blast_radius_tier)}"`
    );
  }
  assertNonNegativeInteger(budget.max_impact_score_bps, `${label}.max_impact_score_bps`, errorCode);
  assertNonNegativeInteger(
    budget.max_daily_compute_usd_cents,
    `${label}.max_daily_compute_usd_cents`,
    errorCode
  );
  assertNonNegativeInteger(
    budget.max_daily_external_spend_usd_cents,
    `${label}.max_daily_external_spend_usd_cents`,
    errorCode
  );
  assertNonNegativeInteger(
    budget.max_concurrent_speculative_branches,
    `${label}.max_concurrent_speculative_branches`,
    errorCode
  );
  assertNonNegativeInteger(
    budget.min_neurosymbolic_confidence_bps,
    `${label}.min_neurosymbolic_confidence_bps`,
    errorCode
  );
  assertNonNegativeInteger(budget.required_quorum_m, `${label}.required_quorum_m`, errorCode);
  if (!Array.isArray(budget.mandatory_hmc_actions)) {
    throwGovError(errorCode, `${label}.mandatory_hmc_actions must be an array`);
  }
  for (const act of budget.mandatory_hmc_actions) {
    if (typeof act !== 'string' || !ACTION_CLASSES.has(act)) {
      throwGovError(errorCode, `${label} contains invalid ActionClass "${String(act)}"`);
    }
  }
  assertNonNegativeInteger(budget.effective_tx, `${label}.effective_tx`, errorCode);
  try {
    assertValidContentDigest(budget.budget_digest, 'E_TCB_DIGEST_MISMATCH');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwGovError(errorCode, `Invalid ${label}.budget_digest: ${msg}`);
  }
  return budget;
}

/**
 * Returns true iff transitioning from currentBudget to proposedBudget elevates
 * any autonomy, blast-radius, impact, spend, branch, confidence, quorum, HMC,
 * team, or lattice-scope ceiling (INV-GOV-003 asymmetric upgrade rule).
 */
export function isBudgetCeilingElevation(
  currentBudget: AutonomyBudget,
  proposedBudget: AutonomyBudget
): boolean {
  if (proposedBudget.team_id !== currentBudget.team_id) {
    return true;
  }
  if (
    AUTONOMY_TIER_ORDER[proposedBudget.max_autonomy_tier] >
    AUTONOMY_TIER_ORDER[currentBudget.max_autonomy_tier]
  ) {
    return true;
  }
  if (
    BLAST_RADIUS_TIER_ORDER[proposedBudget.max_blast_radius_tier] >
    BLAST_RADIUS_TIER_ORDER[currentBudget.max_blast_radius_tier]
  ) {
    return true;
  }
  if (proposedBudget.max_impact_score_bps > currentBudget.max_impact_score_bps) {
    return true;
  }
  if (
    proposedBudget.max_daily_compute_usd_cents > currentBudget.max_daily_compute_usd_cents
  ) {
    return true;
  }
  if (
    proposedBudget.max_daily_external_spend_usd_cents >
    currentBudget.max_daily_external_spend_usd_cents
  ) {
    return true;
  }
  if (
    proposedBudget.max_concurrent_speculative_branches >
    currentBudget.max_concurrent_speculative_branches
  ) {
    return true;
  }
  // Lowering minimum required neurosymbolic confidence relaxes safety
  if (
    proposedBudget.min_neurosymbolic_confidence_bps <
    currentBudget.min_neurosymbolic_confidence_bps
  ) {
    return true;
  }
  // Lowering required HMC quorum relaxes governance
  if (proposedBudget.required_quorum_m < currentBudget.required_quorum_m) {
    return true;
  }
  // Removing any mandatory HMC action allows autonomous execution
  const proposedMandatory = new Set<ActionClass>(proposedBudget.mandatory_hmc_actions);
  for (const act of currentBudget.mandatory_hmc_actions) {
    if (!proposedMandatory.has(act)) {
      return true;
    }
  }
  // Expanding lattice scope beyond current budget scope
  if (!isLatticeScopeRefinedBy(proposedBudget.lattice_scope, currentBudget.lattice_scope)) {
    return true;
  }
  return false;
}

function resolveTelemetryTenantId(
  tokenChain: readonly CapabilityToken[],
  options?: CompanyGovernanceServiceOptions
): string {
  if (options?.telemetryTenantId && options.telemetryTenantId.trim().length > 0) {
    return options.telemetryTenantId;
  }
  const leaf = tokenChain[tokenChain.length - 1];
  const tenantAxis = leaf?.resource_scope?.tenant_ids;
  if (tenantAxis && tenantAxis.mode === 'EXACT_SET' && tenantAxis.values.length > 0) {
    return tenantAxis.values[0];
  }
  return 'default';
}

/**
 * Instantiate the S21 OC-TCB-GOVERNANCE service implementing OcCtrGov001Contract.
 */
export function createCompanyGovernanceService(
  options?: CompanyGovernanceServiceOptions
): CompanyGovernanceService {
  const events: CompanyGovernanceEvent[] = [];
  const telemetryEvents: OutcomeTelemetryEvent[] = [];
  const teamBudgets = new Map<TeamId, AutonomyBudget>();
  const policyFreezeState = new Map<string, boolean>();

  function emitEvent(event: CompanyGovernanceEvent): void {
    events.push(deepClone(event));
    if (options?.onEvent) {
      options.onEvent(deepClone(event));
    }
  }

  function VerifyRootCustodyAction(
    input: CustodyActionInput,
    ctx?: ContractExecutionContext
  ): CustodyVerificationReceipt {
    if (!input || typeof input !== 'object') {
      throwGovError('E_GOV_QUORUM_REQUIRED', 'Missing CustodyActionInput');
    }

    const policy = validatePolicyContract(input.policy, 'E_GOV_QUORUM_REQUIRED');

    const capResult = authorizeGovernanceCapability({
      tokenChain: input.cap_token_chain,
      requiredAction: 'OC-CAP-GOV-CUSTODY',
      requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
      rootKeySet: policy.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
      options,
    });

    const allowedRoles = getAllowedRolesForCeremony(input.ceremony_kind);

    assertEligibleHumanRole({
      policy,
      principal: capResult.leaf_subject,
      allowedRoles,
      contextLabel: `VerifyRootCustodyAction(${input.ceremony_kind})`,
      rejectAgentAsSelfEscalation: true,
    });

    const attestation = input.quorum_attestation;
    if (!attestation || typeof attestation !== 'object') {
      throwGovError('E_GOV_QUORUM_REQUIRED', 'Missing QuorumAttestation for root custody action');
    }

    if (!Array.isArray(attestation.signatures)) {
      throwGovError('E_GOV_QUORUM_REQUIRED', 'QuorumAttestation.signatures must be an array');
    }

    for (const entry of attestation.signatures) {
      if (!entry || typeof entry !== 'object' || !entry.principal_id) {
        throwGovError('E_GOV_QUORUM_REQUIRED', 'Malformed QuorumSignatureEntry');
      }
      assertEligibleHumanRole({
        policy,
        principal: entry.principal_id,
        allowedRoles,
        contextLabel: `QuorumAttestation signer for ${input.ceremony_kind}`,
        rejectAgentAsSelfEscalation: true,
      });
    }

    if (attestation.policy_id !== policy.policy_id) {
      throwGovError(
        'E_GOV_QUORUM_REQUIRED',
        `QuorumAttestation policy_id "${attestation.policy_id}" does not match "${policy.policy_id}"`
      );
    }
    if (
      attestation.threshold_m < policy.m_of_n_threshold ||
      attestation.eligible_root_count_n !== policy.eligible_root_count_n
    ) {
      throwGovError(
        'E_GOV_QUORUM_REQUIRED',
        `QuorumAttestation (${attestation.threshold_m}-of-${attestation.eligible_root_count_n}) does not satisfy policy (${policy.m_of_n_threshold}-of-${policy.eligible_root_count_n})`
      );
    }

    try {
      assertValidContentDigest(attestation.target_digest, 'E_TCB_DIGEST_MISMATCH');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwGovError('E_GOV_QUORUM_REQUIRED', `Invalid quorum target_digest: ${msg}`);
    }

    let quorumResult;
    try {
      quorumResult = VerifyQuorumAttestation(
        {
          attestation,
          expected_ceremony_kind: input.ceremony_kind,
          expected_target_digest: attestation.target_digest,
          root_key_set: policy.root_key_set,
          consumed_nonces: input.consumed_nonces,
          revocation_frontier: input.revocation_frontier,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_TCB_QUORUM_NON_ROOT_SIGNER') {
        throwGovError('E_GOV_INELIGIBLE_ROLE', err.message);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwGovError('E_GOV_QUORUM_REQUIRED', msg);
    }

    const receipt: CustodyVerificationReceipt = {
      policy_id: policy.policy_id,
      ceremony_kind: input.ceremony_kind,
      quorum_result: quorumResult,
      verified_at_tx: input.now_tx,
    };

    emitEvent({
      event_id: 'OC-EVT-GOV-CUSTODY-VERIFIED',
      emission_guarantee: 'exactly-once-ledger',
      payload: receipt,
    });

    return deepClone(receipt);
  }

  function UpdateAutonomyBudget(
    input: UpdateAutonomyBudgetInput,
    ctx?: ContractExecutionContext
  ): AutonomyBudget {
    if (!input || typeof input !== 'object') {
      throwGovError('E_GOV_QUORUM_REQUIRED', 'Missing UpdateAutonomyBudgetInput');
    }

    const policy = validatePolicyContract(input.policy, 'E_GOV_INELIGIBLE_ROLE');
    const currentBudget = validateAutonomyBudgetStructure(
      input.current_budget,
      'current_budget',
      'E_GOV_QUORUM_REQUIRED'
    );
    const proposedBudget = validateAutonomyBudgetStructure(
      input.proposed_budget,
      'proposed_budget',
      'E_GOV_QUORUM_REQUIRED'
    );

    const capResult = authorizeGovernanceCapability({
      tokenChain: input.cap_token_chain,
      requiredAction: 'OC-CAP-GOV-BUDGET-WRITE',
      requiredLatticeScope: proposedBudget.lattice_scope,
      rootKeySet: policy.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
      options,
    });

    assertEligibleHumanRole({
      policy,
      principal: capResult.leaf_subject,
      allowedRoles: ['CONSTITUTIONAL_SIGNER'],
      contextLabel: 'UpdateAutonomyBudget capability subject',
      rejectAgentAsSelfEscalation: true,
    });

    assertEligibleHumanRole({
      policy,
      principal: input.caller_principal,
      allowedRoles: ['CONSTITUTIONAL_SIGNER'],
      contextLabel: 'UpdateAutonomyBudget caller_principal',
      rejectAgentAsSelfEscalation: true,
    });

    // Verify canonical integrity of proposed_budget.budget_digest before signature/quorum check
    const expectedProposedDigest = computeAutonomyBudgetDigest(
      proposedBudget,
      proposedBudget.budget_digest.alg
    );
    if (!contentDigestEquals(expectedProposedDigest, proposedBudget.budget_digest)) {
      throwGovError(
        'E_GOV_QUORUM_REQUIRED',
        'proposed_budget.budget_digest does not match canonical AutonomyBudget body'
      );
    }

    try {
      VerifySignature(
        {
          digest: proposedBudget.budget_digest,
          signature: input.caller_signature,
          signer: input.caller_principal,
          root_key_set: policy.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwGovError('E_GOV_INELIGIBLE_ROLE', `Caller signature invalid: ${msg}`);
    }

    if (isBudgetCeilingElevation(currentBudget, proposedBudget)) {
      const attestation = input.quorum_attestation;
      if (!attestation || typeof attestation !== 'object') {
        throwGovError(
          'E_GOV_QUORUM_REQUIRED',
          'AutonomyBudget ceiling elevation requires M-of-N AUTONOMY_CEILING_ELEVATION QuorumAttestation'
        );
      }
      if (!Array.isArray(attestation.signatures)) {
        throwGovError('E_GOV_QUORUM_REQUIRED', 'QuorumAttestation.signatures must be an array');
      }
      for (const entry of attestation.signatures) {
        if (!entry || typeof entry !== 'object' || !entry.principal_id) {
          throwGovError('E_GOV_QUORUM_REQUIRED', 'Malformed QuorumSignatureEntry');
        }
        assertEligibleHumanRole({
          policy,
          principal: entry.principal_id,
          allowedRoles: ['CONSTITUTIONAL_SIGNER'],
          contextLabel: 'AUTONOMY_CEILING_ELEVATION quorum signer',
          rejectAgentAsSelfEscalation: true,
        });
      }
      if (attestation.policy_id !== policy.policy_id) {
        throwGovError(
          'E_GOV_QUORUM_REQUIRED',
          `QuorumAttestation policy_id "${attestation.policy_id}" does not match "${policy.policy_id}"`
        );
      }
      if (
        attestation.threshold_m < policy.m_of_n_threshold ||
        attestation.eligible_root_count_n !== policy.eligible_root_count_n
      ) {
        throwGovError(
          'E_GOV_QUORUM_REQUIRED',
          `QuorumAttestation (${attestation.threshold_m}-of-${attestation.eligible_root_count_n}) below policy threshold (${policy.m_of_n_threshold}-of-${policy.eligible_root_count_n})`
        );
      }

      try {
        VerifyQuorumAttestation(
          {
            attestation,
            expected_ceremony_kind: 'AUTONOMY_CEILING_ELEVATION',
            expected_target_digest: proposedBudget.budget_digest,
            root_key_set: policy.root_key_set,
            consumed_nonces: input.consumed_nonces,
            revocation_frontier: input.revocation_frontier,
            now_tx: input.now_tx,
            now_utc_ms: input.now_utc_ms,
          },
          ctx
        );
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_TCB_QUORUM_NON_ROOT_SIGNER') {
          throwGovError('E_GOV_INELIGIBLE_ROLE', err.message);
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwGovError('E_GOV_QUORUM_REQUIRED', msg);
      }
    }

    const updatedWithoutDigest: Omit<AutonomyBudget, 'budget_digest'> = {
      budget_id: proposedBudget.budget_id,
      team_id: proposedBudget.team_id,
      lattice_scope: deepClone(proposedBudget.lattice_scope),
      max_autonomy_tier: proposedBudget.max_autonomy_tier,
      max_blast_radius_tier: proposedBudget.max_blast_radius_tier,
      max_impact_score_bps: proposedBudget.max_impact_score_bps,
      max_daily_compute_usd_cents: proposedBudget.max_daily_compute_usd_cents,
      max_daily_external_spend_usd_cents: proposedBudget.max_daily_external_spend_usd_cents,
      max_concurrent_speculative_branches: proposedBudget.max_concurrent_speculative_branches,
      min_neurosymbolic_confidence_bps: proposedBudget.min_neurosymbolic_confidence_bps,
      required_quorum_m: proposedBudget.required_quorum_m,
      mandatory_hmc_actions: [...proposedBudget.mandatory_hmc_actions],
      effective_tx: input.now_tx,
      ...(proposedBudget._preservedExtensions !== undefined
        ? { _preservedExtensions: deepClone(proposedBudget._preservedExtensions) }
        : {}),
    };

    const updatedDigest = computeAutonomyBudgetDigest(
      updatedWithoutDigest,
      proposedBudget.budget_digest.alg
    );

    const updatedBudget: AutonomyBudget = {
      ...updatedWithoutDigest,
      budget_digest: updatedDigest,
    };

    teamBudgets.set(updatedBudget.team_id, deepClone(updatedBudget));

    emitEvent({
      event_id: 'OC-EVT-GOV-BUDGET-UPDATED',
      emission_guarantee: 'exactly-once-ledger',
      payload: updatedBudget,
    });

    return deepClone(updatedBudget);
  }

  function EvaluateAutonomyBudget(
    input: BudgetEvaluationInput,
    ctx?: ContractExecutionContext
  ): BudgetEvaluationResult {
    if (!input || typeof input !== 'object') {
      throwGovError('E_GOV_UNAUTHORIZED_CAPABILITY', 'Missing BudgetEvaluationInput');
    }

    const policy = validatePolicyContract(input.policy, 'E_GOV_UNAUTHORIZED_CAPABILITY');
    const budget = validateAutonomyBudgetStructure(
      input.autonomy_budget,
      'autonomy_budget',
      'E_GOV_BUDGET_EXCEEDED'
    );

    authorizeGovernanceCapability({
      tokenChain: input.cap_token_chain,
      requiredAction: 'OC-CAP-GOV-BUDGET-EVAL',
      requiredLatticeScope: budget.lattice_scope,
      rootKeySet: policy.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
      options,
    });

    if (typeof input.action_class !== 'string' || !ACTION_CLASSES.has(input.action_class)) {
      throwGovError(
        'E_GOV_INVALID_APPROVAL_REQUEST',
        `Unsupported action_class "${String(input.action_class)}"`
      );
    }
    if (
      typeof input.requested_autonomy_tier !== 'string' ||
      !AUTONOMY_TIERS.has(input.requested_autonomy_tier)
    ) {
      throwGovError(
        'E_GOV_BUDGET_EXCEEDED',
        `Unsupported requested_autonomy_tier "${String(input.requested_autonomy_tier)}"`
      );
    }
    if (
      typeof input.computed_blast_radius_tier !== 'string' ||
      !BLAST_RADIUS_TIERS.has(input.computed_blast_radius_tier)
    ) {
      throwGovError(
        'E_GOV_BUDGET_EXCEEDED',
        `Unsupported computed_blast_radius_tier "${String(input.computed_blast_radius_tier)}"`
      );
    }

    const confidenceBps = assertNonNegativeInteger(
      input.neurosymbolic_confidence_bps,
      'neurosymbolic_confidence_bps',
      'E_GOV_BUDGET_EXCEEDED'
    );
    const computeUsed = assertNonNegativeInteger(
      input.daily_compute_used_usd_cents,
      'daily_compute_used_usd_cents',
      'E_GOV_BUDGET_EXCEEDED'
    );
    const externalSpendUsed = assertNonNegativeInteger(
      input.daily_external_spend_used_usd_cents,
      'daily_external_spend_used_usd_cents',
      'E_GOV_BUDGET_EXCEEDED'
    );
    const currentBranches = assertNonNegativeInteger(
      input.current_speculative_branches,
      'current_speculative_branches',
      'E_GOV_BUDGET_EXCEEDED'
    );

    if (!input.budget_delta || typeof input.budget_delta !== 'object') {
      throwGovError('E_GOV_BUDGET_EXCEEDED', 'Missing budget_delta');
    }
    const deltaCompute = assertNonNegativeInteger(
      input.budget_delta.compute_usd_cents,
      'budget_delta.compute_usd_cents',
      'E_GOV_BUDGET_EXCEEDED'
    );
    const deltaExternalSpend = assertNonNegativeInteger(
      input.budget_delta.external_spend_usd_cents,
      'budget_delta.external_spend_usd_cents',
      'E_GOV_BUDGET_EXCEEDED'
    );
    const deltaBranches = assertNonNegativeInteger(
      input.budget_delta.active_speculative_branches,
      'budget_delta.active_speculative_branches',
      'E_GOV_BUDGET_EXCEEDED'
    );
    const deltaImpactBps = assertNonNegativeInteger(
      input.budget_delta.impact_score_bps,
      'budget_delta.impact_score_bps',
      'E_GOV_BUDGET_EXCEEDED'
    );

    let verdict: BudgetEvaluationResult['verdict'];
    let requiresHmcEscalation = false;
    let approvalRequest: ApprovalRequest | null = null;

    if (policy.emergency_frozen === true) {
      verdict = 'DENY_EMERGENCY_FROZEN';
    } else if (
      computeUsed + deltaCompute > budget.max_daily_compute_usd_cents ||
      externalSpendUsed + deltaExternalSpend > budget.max_daily_external_spend_usd_cents ||
      currentBranches + deltaBranches > budget.max_concurrent_speculative_branches
    ) {
      verdict = 'DENY_BUDGET_EXHAUSTED';
    } else if (
      budget.mandatory_hmc_actions.includes(input.action_class) ||
      BLAST_RADIUS_TIER_ORDER[input.computed_blast_radius_tier] >
        BLAST_RADIUS_TIER_ORDER[budget.max_blast_radius_tier] ||
      deltaImpactBps > budget.max_impact_score_bps ||
      AUTONOMY_TIER_ORDER[input.requested_autonomy_tier] >
        AUTONOMY_TIER_ORDER[budget.max_autonomy_tier] ||
      confidenceBps < budget.min_neurosymbolic_confidence_bps
    ) {
      verdict = 'ESCALATE_HMC';
      requiresHmcEscalation = true;

      assertNonEmptyString(
        input.proposer_principal_id,
        'proposer_principal_id',
        'E_GOV_INVALID_APPROVAL_REQUEST'
      );

      const reqBodyWithoutId = {
        team_id: budget.team_id,
        proposer_principal_id: input.proposer_principal_id,
        action_class: input.action_class,
        target_branch_id: input.target_branch_id,
        subject_entity_id: input.subject_entity_id,
        subject_digest: deepClone(input.subject_digest),
        transition_ref: deepClone(input.transition_ref),
        lattice_scope: deepClone(budget.lattice_scope),
        computed_blast_radius_tier: input.computed_blast_radius_tier,
        attached_proof_receipts: deepClone(input.attached_proof_receipts),
        proof_bundle_digest: deepClone(input.proof_bundle_digest),
        rollback_plan_hash: deepClone(input.rollback_plan_hash),
        budget_delta: deepClone(input.budget_delta),
        created_at_tx: input.now_tx,
        created_at_ns: input.eval_time_ns,
      };
      const reqDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'proposal',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst(reqBodyWithoutId),
      });

      approvalRequest = {
        request_id: `apr:${reqDigest.digest_hex.slice(0, 24)}`,
        ...reqBodyWithoutId,
      };
    } else {
      verdict = 'ADMIT_AUTONOMOUS';
    }

    if (options?.throwOnBudgetDeny === true) {
      if (verdict === 'DENY_EMERGENCY_FROZEN') {
        throwGovError(
          'E_GOV_EMERGENCY_FROZEN',
          `ConstitutionalPolicyContract "${policy.policy_id}" emergency_frozen is active`
        );
      }
      if (verdict === 'DENY_BUDGET_EXHAUSTED') {
        throwGovError(
          'E_GOV_BUDGET_EXCEEDED',
          `AutonomyBudget "${budget.budget_id}" daily compute, external spend, or speculative branch ceiling exceeded`
        );
      }
    }

    const artifactDigest = computeBudgetEvaluationArtifactDigest(
      input,
      verdict,
      requiresHmcEscalation
    );

    const defaultIdentity = createDefaultGovernanceVerifierIdentity(
      policy.root_key_set.root_set_digest
    );
    const verifierPrincipal = options?.policyVerifierPrincipal ?? defaultIdentity.principal;
    const verifierKey =
      options?.policyVerifierPrivateKey ??
      (options?.policyVerifierPrincipal ? undefined : defaultIdentity.privateKeyHex);

    const ttlTx = options?.policyProofTtlTx ?? DEFAULT_POLICY_PROOF_TTL_TX;
    const ttlMs = options?.policyProofTtlMs ?? DEFAULT_POLICY_PROOF_TTL_MS;

    const policyProof = buildSignedProofReceipt({
      proof_kind: 'AUTONOMY_POLICY',
      artifact_digest: artifactDigest,
      predicate_id: 'OC-PROOF-AUTONOMY-POLICY',
      lattice_scope: budget.lattice_scope,
      verifier_principal: verifierPrincipal,
      proposer_principal_id: input.proposer_principal_id,
      issued_at_tx: input.now_tx,
      valid_until_tx: input.now_tx + ttlTx,
      issued_at_utc_ms: input.now_utc_ms,
      valid_until_utc_ms: input.now_utc_ms + ttlMs,
      counterexample_digest: null,
      options: verifierKey ? { verifierPrivateKey: verifierKey } : undefined,
    });

    return {
      verdict,
      requires_hmc_escalation: requiresHmcEscalation,
      required_quorum_m: budget.required_quorum_m,
      approval_request: approvalRequest,
      policy_proof: policyProof,
    };
  }

  function CreateApprovalRequest(
    input: CreateApprovalRequestInput,
    ctx?: ContractExecutionContext
  ): ApprovalRequest {
    if (!input || typeof input !== 'object') {
      throwGovError('E_GOV_INVALID_APPROVAL_REQUEST', 'Missing CreateApprovalRequestInput');
    }

    const anchors = resolveGovernanceTrustAnchors(
      options,
      input.root_key_set,
      input.revocation_frontier,
      input.trusted_verifiers
    );
    const rootKeySet = anchors.rootKeySet ?? input.root_key_set;
    const revocationFrontier = anchors.revocationFrontier ?? input.revocation_frontier;
    const trustedVerifiers = anchors.trustedVerifiers ?? input.trusted_verifiers;

    const capResult = authorizeGovernanceCapability({
      tokenChain: input.cap_token_chain,
      requiredAction: 'OC-CAP-GOV-APPROVAL-CREATE',
      requiredLatticeScope: input.lattice_scope,
      rootKeySet,
      revocationFrontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
      options,
    });

    assertNonEmptyString(input.request_id, 'request_id', 'E_GOV_INVALID_APPROVAL_REQUEST');
    if (typeof input.team_id !== 'string' || !TEAM_IDS.has(input.team_id)) {
      throwGovError(
        'E_GOV_INVALID_APPROVAL_REQUEST',
        `Invalid team_id "${String(input.team_id)}"`
      );
    }
    if (typeof input.action_class !== 'string' || !ACTION_CLASSES.has(input.action_class)) {
      throwGovError(
        'E_GOV_INVALID_APPROVAL_REQUEST',
        `Invalid action_class "${String(input.action_class)}"`
      );
    }

    const proposerId = assertNonEmptyString(
      input.proposer_principal_id,
      'proposer_principal_id',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );
    if (capResult.leaf_subject.id !== proposerId) {
      throwGovError(
        'E_GOV_INVALID_APPROVAL_REQUEST',
        `proposer_principal_id "${proposerId}" does not match capability leaf subject "${capResult.leaf_subject.id}"`
      );
    }

    assertNonEmptyString(
      input.target_branch_id,
      'target_branch_id',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );
    assertNonEmptyString(
      input.subject_entity_id,
      'subject_entity_id',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );

    try {
      assertValidContentDigest(input.subject_digest, 'E_TCB_DIGEST_MISMATCH');
      assertValidContentDigest(input.proof_bundle_digest, 'E_TCB_DIGEST_MISMATCH');
      assertValidContentDigest(input.rollback_plan_hash, 'E_TCB_DIGEST_MISMATCH');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwGovError('E_GOV_INVALID_APPROVAL_REQUEST', `Invalid digest field: ${msg}`);
    }

    if (!input.transition_ref || typeof input.transition_ref !== 'object') {
      throwGovError('E_GOV_INVALID_APPROVAL_REQUEST', 'Missing transition_ref');
    }
    assertNonEmptyString(
      input.transition_ref.machine_id,
      'transition_ref.machine_id',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );
    assertNonEmptyString(
      input.transition_ref.instance_id,
      'transition_ref.instance_id',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );
    assertNonEmptyString(
      input.transition_ref.event_type,
      'transition_ref.event_type',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );
    assertNonNegativeInteger(
      input.transition_ref.expected_seq_num,
      'transition_ref.expected_seq_num',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );

    if (!input.budget_delta || typeof input.budget_delta !== 'object') {
      throwGovError('E_GOV_INVALID_APPROVAL_REQUEST', 'Missing budget_delta');
    }
    assertNonNegativeInteger(
      input.budget_delta.compute_usd_cents,
      'budget_delta.compute_usd_cents',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );
    assertNonNegativeInteger(
      input.budget_delta.external_spend_usd_cents,
      'budget_delta.external_spend_usd_cents',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );
    assertNonNegativeInteger(
      input.budget_delta.active_speculative_branches,
      'budget_delta.active_speculative_branches',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );
    assertNonNegativeInteger(
      input.budget_delta.impact_score_bps,
      'budget_delta.impact_score_bps',
      'E_GOV_INVALID_APPROVAL_REQUEST'
    );

    if (!Array.isArray(input.attached_proof_receipts)) {
      throwGovError(
        'E_GOV_INVALID_APPROVAL_REQUEST',
        'attached_proof_receipts must be an array'
      );
    }
    if (input.attached_proof_receipts.length > MAX_PROOF_RECEIPTS) {
      throwGovError(
        'E_GOV_INVALID_APPROVAL_REQUEST',
        `attached_proof_receipts count ${input.attached_proof_receipts.length} exceeds bound ${MAX_PROOF_RECEIPTS}`
      );
    }

    if (options?.requireCommittedMerkleRoots && !anchors.committedMerkleRoots) {
      throwGovError(
        'E_GOV_INVALID_APPROVAL_REQUEST',
        'committedMerkleRoots required for ProofReceipt verification'
      );
    }

    for (let i = 0; i < input.attached_proof_receipts.length; i++) {
      const receipt = input.attached_proof_receipts[i];
      if (!receipt || typeof receipt !== 'object') {
        throwGovError(
          'E_GOV_INVALID_APPROVAL_REQUEST',
          `Malformed ProofReceipt at index ${i}`
        );
      }
      if (receipt.verifier_principal?.id === proposerId) {
        throwGovError(
          'E_GOV_INVALID_APPROVAL_REQUEST',
          `Separation of Duties violation: verifier_principal "${receipt.verifier_principal.id}" matches proposer_principal_id "${proposerId}"`
        );
      }

      const expectedArtifactDigest = contentDigestEquals(
        receipt.artifact_digest,
        input.proof_bundle_digest
      )
        ? input.proof_bundle_digest
        : input.subject_digest;

      const committedRoots = anchors.committedMerkleRoots ?? [receipt.merkle_root];

      try {
        const res = VerifyProofReceipt(
          {
            receipt,
            expected_artifact_digest: expectedArtifactDigest,
            expected_proof_kind: receipt.proof_kind,
            expected_lattice_scope: input.lattice_scope,
            committed_merkle_roots: committedRoots,
            trusted_verifiers: trustedVerifiers,
            root_key_set: rootKeySet,
            revocation_frontier: revocationFrontier,
            now_tx: input.now_tx,
            now_utc_ms: input.now_utc_ms,
          },
          ctx
        );
        if (!res.verified) {
          throw new Error(`ProofReceipt "${receipt.receipt_id}" returned verified=false`);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwGovError(
          'E_GOV_INVALID_APPROVAL_REQUEST',
          `Attached ProofReceipt[${i}] failed S01 verification: ${msg}`
        );
      }
    }

    // Verify S03 transition chain on transition_ref
    if (options?.verifyTransitionChain) {
      try {
        const chainResult = options.verifyTransitionChain(input.transition_ref, input, ctx);
        if (!chainResult || chainResult.valid !== true) {
          throw new Error('VerifyTransitionChain returned valid=false');
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwGovError(
          'E_GOV_INVALID_APPROVAL_REQUEST',
          `S03 VerifyTransitionChain failed: ${msg}`
        );
      }
    } else if (options?.fsmEngine) {
      const s03Token =
        options.s03CapToken ?? input.cap_token_chain[input.cap_token_chain.length - 1];
      try {
        const chainResult = options.fsmEngine.VerifyTransitionChain(
          {
            instance_id: input.transition_ref.instance_id,
            tx_time: 'LATEST',
            eval_time_ns: input.eval_time_ns,
            cap_token: s03Token,
          },
          ctx
        );
        if (!chainResult || chainResult.valid !== true) {
          throw new Error('VerifyTransitionChain returned valid=false');
        }
        const instanceState = options.fsmEngine.GetInstanceState(
          {
            instance_id: input.transition_ref.instance_id,
            tx_time: 'LATEST',
            eval_time_ns: input.eval_time_ns,
            cap_token: s03Token,
          },
          ctx
        );
        if (instanceState.machine_id !== input.transition_ref.machine_id) {
          throw new Error(
            `FSM instance "${input.transition_ref.instance_id}" machine_id "${instanceState.machine_id}" does not match transition_ref.machine_id "${input.transition_ref.machine_id}"`
          );
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwGovError(
          'E_GOV_INVALID_APPROVAL_REQUEST',
          `S03 VerifyTransitionChain failed: ${msg}`
        );
      }
    } else if (options?.requireS03Verification) {
      throwGovError(
        'E_GOV_INVALID_APPROVAL_REQUEST',
        'S03 FsmEngine or verifyTransitionChain hook is required to verify transition_ref'
      );
    }

    const approvalRequest: ApprovalRequest = {
      request_id: input.request_id,
      team_id: input.team_id,
      proposer_principal_id: proposerId,
      action_class: input.action_class,
      target_branch_id: input.target_branch_id,
      subject_entity_id: input.subject_entity_id,
      subject_digest: deepClone(input.subject_digest),
      transition_ref: deepClone(input.transition_ref),
      lattice_scope: deepClone(input.lattice_scope),
      computed_blast_radius_tier: input.computed_blast_radius_tier,
      attached_proof_receipts: deepClone(input.attached_proof_receipts),
      proof_bundle_digest: deepClone(input.proof_bundle_digest),
      rollback_plan_hash: deepClone(input.rollback_plan_hash),
      budget_delta: deepClone(input.budget_delta),
      created_at_tx: input.now_tx,
      created_at_ns: input.eval_time_ns,
    };

    // Sanity-compute canonical digest to ensure request is canonically serializable
    computeApprovalRequestDigest(approvalRequest);

    emitEvent({
      event_id: 'OC-EVT-GOV-APPROVAL-REQUESTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: approvalRequest,
    });

    return deepClone(approvalRequest);
  }

  function TriggerEmergencyFreeze(
    input: EmergencyFreezeInput,
    ctx?: ContractExecutionContext
  ): EmergencyFreezeReceipt {
    if (!input || typeof input !== 'object') {
      throwGovError('E_GOV_INELIGIBLE_ROLE', 'Missing EmergencyFreezeInput');
    }

    const policy = validatePolicyContract(input.policy, 'E_GOV_INELIGIBLE_ROLE');

    const capResult = authorizeGovernanceCapability({
      tokenChain: input.cap_token_chain,
      requiredAction: 'OC-CAP-GOV-FREEZE',
      requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
      rootKeySet: policy.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
      options,
    });

    assertNonEmptyString(input.reason_code, 'reason_code', 'E_GOV_INELIGIBLE_ROLE');

    assertEligibleHumanRole({
      policy,
      principal: capResult.leaf_subject,
      allowedRoles: ['EMERGENCY_BREAKER'],
      contextLabel: 'TriggerEmergencyFreeze capability subject',
    });

    assertEligibleHumanRole({
      policy,
      principal: input.caller_principal,
      allowedRoles: ['EMERGENCY_BREAKER'],
      contextLabel: 'TriggerEmergencyFreeze caller_principal',
    });

    const actionDigest = computeEmergencyFreezeActionDigest({
      policy_id: policy.policy_id,
      target_frozen_state: input.target_frozen_state,
      reason_code: input.reason_code,
      now_tx: input.now_tx,
    });

    try {
      VerifySignature(
        {
          digest: actionDigest,
          signature: input.caller_signature,
          signer: input.caller_principal,
          root_key_set: policy.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwGovError('E_GOV_INELIGIBLE_ROLE', `Caller signature invalid: ${msg}`);
    }

    if (input.target_frozen_state === false) {
      const attestation = input.quorum_attestation;
      if (!attestation || typeof attestation !== 'object') {
        throwGovError(
          'E_GOV_QUORUM_REQUIRED',
          'Unfreezing emergency_frozen requires M-of-N EMERGENCY_CIRCUIT_BREAK_RESET QuorumAttestation'
        );
      }
      if (!Array.isArray(attestation.signatures)) {
        throwGovError('E_GOV_QUORUM_REQUIRED', 'QuorumAttestation.signatures must be an array');
      }
      for (const entry of attestation.signatures) {
        if (!entry || typeof entry !== 'object' || !entry.principal_id) {
          throwGovError('E_GOV_QUORUM_REQUIRED', 'Malformed QuorumSignatureEntry');
        }
        assertEligibleHumanRole({
          policy,
          principal: entry.principal_id,
          allowedRoles: ['EMERGENCY_BREAKER'],
          contextLabel: 'EMERGENCY_CIRCUIT_BREAK_RESET quorum signer',
        });
      }
      if (attestation.policy_id !== policy.policy_id) {
        throwGovError(
          'E_GOV_QUORUM_REQUIRED',
          `QuorumAttestation policy_id "${attestation.policy_id}" does not match "${policy.policy_id}"`
        );
      }
      if (
        attestation.threshold_m < policy.m_of_n_threshold ||
        attestation.eligible_root_count_n !== policy.eligible_root_count_n
      ) {
        throwGovError(
          'E_GOV_QUORUM_REQUIRED',
          `QuorumAttestation (${attestation.threshold_m}-of-${attestation.eligible_root_count_n}) below policy threshold (${policy.m_of_n_threshold}-of-${policy.eligible_root_count_n})`
        );
      }

      try {
        VerifyQuorumAttestation(
          {
            attestation,
            expected_ceremony_kind: 'EMERGENCY_CIRCUIT_BREAK_RESET',
            expected_target_digest: actionDigest,
            root_key_set: policy.root_key_set,
            consumed_nonces: input.consumed_nonces,
            revocation_frontier: input.revocation_frontier,
            now_tx: input.now_tx,
            now_utc_ms: input.now_utc_ms,
          },
          ctx
        );
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_TCB_QUORUM_NON_ROOT_SIGNER') {
          throwGovError('E_GOV_INELIGIBLE_ROLE', err.message);
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwGovError('E_GOV_QUORUM_REQUIRED', msg);
      }
    }

    policyFreezeState.set(policy.policy_id, input.target_frozen_state);

    const receiptBody = {
      policy_id: policy.policy_id,
      emergency_frozen: input.target_frozen_state,
      triggered_by_principal_id: input.caller_principal.id,
      updated_at_tx: input.now_tx,
      updated_at_ns: input.now_utc_ms * 1_000_000,
    };

    const receipt: EmergencyFreezeReceipt = {
      ...receiptBody,
      receipt_digest: computeEmergencyFreezeReceiptDigest(receiptBody),
    };

    emitEvent({
      event_id: 'OC-EVT-GOV-EMERGENCY-FROZEN',
      emission_guarantee: 'exactly-once-ledger',
      payload: receipt,
    });

    return deepClone(receipt);
  }

  function EmitOutcomeTelemetry(
    input: EmitOutcomeTelemetryInput,
    ctx?: ContractExecutionContext
  ): OutcomeTelemetryEvent {
    if (!input || typeof input !== 'object') {
      throwGovError('E_GOV_TELEMETRY_DIGEST_MISMATCH', 'Missing EmitOutcomeTelemetryInput');
    }

    const anchors = resolveGovernanceTrustAnchors(
      options,
      input.root_key_set,
      input.revocation_frontier
    );
    const rootKeySet = anchors.rootKeySet ?? input.root_key_set;
    const revocationFrontier = anchors.revocationFrontier ?? input.revocation_frontier;

    authorizeGovernanceCapability({
      tokenChain: input.cap_token_chain,
      requiredAction: 'OC-CAP-GOV-TELEMETRY-WRITE',
      requiredLatticeScope: input.lattice_scope,
      rootKeySet,
      revocationFrontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
      options,
    });

    assertNonEmptyString(input.event_id, 'event_id', 'E_GOV_TELEMETRY_DIGEST_MISMATCH');
    if (typeof input.team_id !== 'string' || !TEAM_IDS.has(input.team_id)) {
      throwGovError(
        'E_GOV_TELEMETRY_DIGEST_MISMATCH',
        `Invalid team_id "${String(input.team_id)}"`
      );
    }
    if (
      typeof input.outcome_kind !== 'string' ||
      !TELEMETRY_OUTCOME_KINDS.has(input.outcome_kind)
    ) {
      throwGovError(
        'E_GOV_TELEMETRY_DIGEST_MISMATCH',
        `Invalid outcome_kind "${String(input.outcome_kind)}"`
      );
    }
    assertNonEmptyString(
      input.target_branch_id,
      'target_branch_id',
      'E_GOV_TELEMETRY_DIGEST_MISMATCH'
    );
    if (typeof input.autonomy_tier !== 'string' || !AUTONOMY_TIERS.has(input.autonomy_tier)) {
      throwGovError(
        'E_GOV_TELEMETRY_DIGEST_MISMATCH',
        `Invalid autonomy_tier "${String(input.autonomy_tier)}"`
      );
    }
    if (
      typeof input.blast_radius_tier !== 'string' ||
      !BLAST_RADIUS_TIERS.has(input.blast_radius_tier)
    ) {
      throwGovError(
        'E_GOV_TELEMETRY_DIGEST_MISMATCH',
        `Invalid blast_radius_tier "${String(input.blast_radius_tier)}"`
      );
    }
    if (typeof input.memory_class !== 'string' || !MEMORY_CLASSES.has(input.memory_class)) {
      throwGovError(
        'E_GOV_TELEMETRY_DIGEST_MISMATCH',
        `Invalid memory_class "${String(input.memory_class)}"`
      );
    }
    assertNonEmptyString(input.memory_id, 'memory_id', 'E_GOV_TELEMETRY_DIGEST_MISMATCH');
    try {
      assertValidContentDigest(input.metrics_map_digest, 'E_TCB_DIGEST_MISMATCH');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwGovError(
        'E_GOV_TELEMETRY_DIGEST_MISMATCH',
        `Invalid metrics_map_digest: ${msg}`
      );
    }

    const eventBody = {
      event_id: input.event_id,
      team_id: input.team_id,
      outcome_kind: input.outcome_kind,
      target_branch_id: input.target_branch_id,
      lattice_scope: deepClone(input.lattice_scope),
      autonomy_tier: input.autonomy_tier,
      blast_radius_tier: input.blast_radius_tier,
      proof_bundle_verification: input.proof_bundle_verification
        ? deepClone(input.proof_bundle_verification)
        : null,
      memory_class: input.memory_class,
      memory_id: input.memory_id,
      metrics_map_digest: deepClone(input.metrics_map_digest),
      success: input.success,
      recorded_at_tx: input.now_tx,
      recorded_at_ns: input.now_ns,
      producer_principal: deepClone(input.producer_principal),
      ...(input._preservedExtensions !== undefined
        ? { _preservedExtensions: deepClone(input._preservedExtensions) }
        : {}),
    };

    const eventDigest = computeOutcomeTelemetryEventDigest(eventBody, 'blake3-256');

    try {
      VerifySignature(
        {
          digest: eventDigest,
          signature: input.producer_signature,
          signer: input.producer_principal,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwGovError(
        'E_GOV_TELEMETRY_DIGEST_MISMATCH',
        `OutcomeTelemetryEvent signature verification failed: ${msg}`
      );
    }

    // Check S08::GetQuotaTelemetry availability and quota headroom
    let quotaReport: QuotaUtilizationReport | null = null;
    if (options?.getQuotaTelemetry) {
      try {
        quotaReport = options.getQuotaTelemetry(input, ctx);
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_MEM_UNAUTHORIZED_CAPABILITY') {
          throwGovError('E_GOV_UNAUTHORIZED_CAPABILITY', err.message);
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwGovError('E_GOV_BUDGET_EXCEEDED', `S08 GetQuotaTelemetry failed: ${msg}`);
      }
    } else if (options?.memoryLedger) {
      const s08Token =
        options.s08CapToken ?? input.cap_token_chain[input.cap_token_chain.length - 1];
      const tenantId = resolveTelemetryTenantId(input.cap_token_chain, options);
      try {
        quotaReport = options.memoryLedger.GetQuotaTelemetry(
          {
            tenant_id: tenantId,
            memory_class: input.memory_class,
            lattice_scope: input.lattice_scope,
            eval_time_ns: input.now_ns,
            cap_token: s08Token,
          },
          ctx
        );
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_MEM_UNAUTHORIZED_CAPABILITY') {
          throwGovError('E_GOV_UNAUTHORIZED_CAPABILITY', err.message);
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwGovError('E_GOV_BUDGET_EXCEEDED', `S08 GetQuotaTelemetry failed: ${msg}`);
      }
    } else if (options?.requireS08TelemetryCheck) {
      throwGovError(
        'E_GOV_BUDGET_EXCEEDED',
        'S08 MemoryLedger or getQuotaTelemetry hook is required to verify quota headroom'
      );
    }

    if (quotaReport) {
      const totalEntries = quotaReport.active_entries + quotaReport.quarantined_entries;
      const totalBytes = quotaReport.active_bytes + quotaReport.quarantined_bytes;
      if (totalEntries >= quotaReport.max_entries || totalBytes >= quotaReport.max_bytes) {
        throwGovError(
          'E_GOV_BUDGET_EXCEEDED',
          `S08 memory quota exhausted for tenant "${quotaReport.tenant_id}" class "${quotaReport.memory_class}" (${totalEntries}/${quotaReport.max_entries} entries, ${totalBytes}/${quotaReport.max_bytes} bytes)`
        );
      }
    }

    const telemetryEvent: OutcomeTelemetryEvent = {
      ...eventBody,
      event_digest: eventDigest,
      producer_signature: deepClone(input.producer_signature),
    };

    telemetryEvents.push(deepClone(telemetryEvent));

    emitEvent({
      event_id: 'OC-EVT-GOV-TELEMETRY-EMITTED',
      emission_guarantee: 'at-least-once',
      payload: telemetryEvent,
    });

    return deepClone(telemetryEvent);
  }

  function applyFreezeReceipt(
    policy: ConstitutionalPolicyContract,
    receipt: EmergencyFreezeReceipt
  ): ConstitutionalPolicyContract {
    if (policy.policy_id !== receipt.policy_id) {
      throwGovError(
        'E_GOV_INELIGIBLE_ROLE',
        `Receipt policy_id "${receipt.policy_id}" does not match policy "${policy.policy_id}"`
      );
    }
    return {
      ...deepClone(policy),
      emergency_frozen: receipt.emergency_frozen,
    };
  }

  return {
    VerifyRootCustodyAction,
    UpdateAutonomyBudget,
    EvaluateAutonomyBudget,
    CreateApprovalRequest,
    TriggerEmergencyFreeze,
    EmitOutcomeTelemetry,
    getTeamBudget: (teamId: TeamId) => {
      const b = teamBudgets.get(teamId);
      return b ? deepClone(b) : undefined;
    },
    getPolicyFreezeState: (policyId: string) => policyFreezeState.get(policyId),
    getEvents: () => events.map((e) => deepClone(e)),
    getTelemetryEvents: () => telemetryEvents.map((e) => deepClone(e)),
    applyFreezeReceipt,
  };
}
