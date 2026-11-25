export {
  authorizeExperienceCapability,
  buildExactLatticeScope,
  expandCoordToLatticeScope,
  resolveGrowthTrustAnchors,
  verifyExperienceProofReceipt,
  type ResolvedGrowthTrustAnchors,
} from './auth.js';

export {
  createExperiencePublishFsmSpec,
  ensureExperienceFsmRegistered,
  EXPERIENCE_PUBLISH_FSM_SPEC,
} from './fsm.js';

export { createGrowthTeamApp } from './service.js';

export {
  DEFAULT_S24_RESOURCE_SCOPE,
  EXPERIENCE_FSM_ID,
  EXPERIENCE_FSM_SEMVER,
  GLOBAL_LATTICE_SCOPE,
  throwExpError,
  type ArchiveExperienceInput,
  type GrowthTeamApp,
  type GrowthTeamAppOptions,
  type GrowthTeamErrorCode,
  type GrowthTeamEvent,
  type PromoteCanaryExperienceInput,
  type ReviseRolledBackExperienceInput,
  type SweepExpiredClaimsInput,
} from './types.js';
