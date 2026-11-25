export {
  buildExactLatticeScope,
  DEFAULT_S07_RESOURCE_SCOPE,
  expandLatticeCoordToScope,
  GLOBAL_LATTICE_SCOPE,
  nsToUtcMsFloor,
  resolveOcapTrustAnchors,
  verifyActProofsAndQuorums,
  verifyFreshRevocationFrontier,
  verifyProtoCapability,
  verifyProtoSignature,
  type ResolvedOcapTrustAnchors,
} from './auth.js';

export {
  compareUtf16,
  computeDelegationTokenDigest,
  computeEnvelopePayloadDigest,
  computeResponseEnvelopeDigest,
  computeServerProofDigest,
  computeSessionHandshakeDigest,
  createDefaultOcapServerIdentity,
  createDefaultOcapVerifierIdentity,
  deepClone,
  deepFreeze,
  deriveDeterministicSessionId,
  signOcapDigest,
  toCanonicalAstStrict,
  toCanonicalMap,
} from './canonical.js';

export {
  createOcapTransportSpec,
  decodeOcapFrame,
  decodeOcapStreamFrames,
  encodeOcapFrame,
  encodeOcapStreamFrame,
  OCAP_CAPABILITY_VOCABULARY,
  OCAP_CODEC_PROFILE,
  OCAP_DEFAULT_MAX_FRAME_BYTES,
  OCAP_EXTENSION_POINT_ID,
  OCAP_PROTOCOL_FAMILY,
} from './codec.js';

export { createOcapProtocolServer } from './server.js';

export {
  isPlainObject,
  throwProtoError,
  type BoundTransportState,
  type OcapErrorCode,
  type OcapProtocolEvent,
  type OcapProtocolServer,
  type OcapProtocolServerOptions,
  type OcapSessionRecord,
  type OcapSigningIdentity,
  type OcapWireErrorBody,
  type OcapWireOperation,
  type OcapWireRequestFrame,
  type OcapWireResponseFrame,
} from './types.js';
