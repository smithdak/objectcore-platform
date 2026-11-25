export { createA2aProtocolAdapter } from './adapter.js';
export { projectAgentCard } from './agent-card.js';
export {
  authorizeProtocolCapability,
  buildExactLatticeScope,
  expandCoordToLatticeScope,
  intersectAxisScopes,
  intersectStringArraysSorted,
  mapTcbErrorToProto,
  meetLatticeScopes,
  minBlastRadiusTier,
  resolveCapChain,
  resolveProtocolTrustAnchors,
  throwProtoError,
  verifyProtocolSignature,
  type ResolvedProtocolTrustAnchors
} from './auth.js';
export {
  buildSignedResponseEnvelope,
  canonicalizePlainMap,
  compareUtf16,
  computeAgentCardDigest,
  computeDelegatedCapabilityDigest,
  computeEnvelopePayloadDigest,
  computeHandshakeRequestDigest,
  computeHandshakeResponseDigest,
  computeResponseEnvelopeDigest,
  computeTaskReceiptDigest,
  createDefaultA2aResponderIdentity,
  deriveDeterministicSessionId,
  GENESIS_TX_SNAPSHOT_HASH,
  nsToUtcMsFloor,
  signA2aDigest,
  toCanonicalAst,
  verifyAgentCard,
  verifyDeterministicResponseEnvelope
} from './canonical.js';
export type {
  A2aAgentCard,
  A2aAgentCardVerificationResult,
  A2aAgentSkill,
  A2aProtocolAdapter,
  A2aProtocolAdapterOptions,
  A2aProtocolErrorCode,
  A2aProtocolEvent,
  A2aSessionRecord,
  A2aTaskDelegationRequest,
  A2aTaskReceipt,
  AgentAffordanceContract,
  BoundTransportRecord,
  ContractExecutionContext,
  DirectiveResolverParams,
  EnvelopeVerificationResult,
  ProjectAgentCardInput,
  VerifyEnvelopeOptions
} from './types.js';
