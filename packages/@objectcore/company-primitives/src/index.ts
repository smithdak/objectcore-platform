export {
  assertEligibleHumanRole,
  authorizeGovernanceCapability,
  findRoleBinding,
  getAllowedRolesForCeremony,
  hasAnyAllowedRole,
  resolveGovernanceTrustAnchors,
  type ResolvedGovernanceTrustAnchors,
} from './auth.js';

export {
  compareUtf16,
  computeApprovalRequestDigest,
  computeAutonomyBudgetDigest,
  computeBudgetEvaluationArtifactDigest,
  computeEmergencyFreezeActionDigest,
  computeEmergencyFreezeReceiptDigest,
  computeOutcomeTelemetryEventDigest,
  computePolicyContractDigest,
  createDefaultGovernanceVerifierIdentity,
  deepClone,
  toCanonicalAst,
  type AutonomyBudgetBody,
  type ConstitutionalPolicyBody,
  type EmergencyFreezeReceiptBody,
  type OutcomeTelemetryEventBody,
} from './canonical.js';

export {
  createCompanyGovernanceService,
  isBudgetCeilingElevation,
} from './service.js';

export {
  AUTONOMY_TIER_ORDER,
  BLAST_RADIUS_TIER_ORDER,
  CEREMONY_ALLOWED_ROLES,
  DEFAULT_POLICY_PROOF_TTL_MS,
  DEFAULT_POLICY_PROOF_TTL_TX,
  DEFAULT_S21_RESOURCE_SCOPE,
  GLOBAL_LATTICE_SCOPE,
  throwGovError,
  type CompanyGovernanceErrorCode,
  type CompanyGovernanceEvent,
  type CompanyGovernanceService,
  type CompanyGovernanceServiceOptions,
} from './types.js';
