export {
  blake3_256,
  isValidHex64,
  assertValidIRHashAlg,
  assertValidIRDigestDomain,
  encodeU64BE,
  hashRawPreimage,
  computeDomainDigest,
  irDigestEquals,
} from './hash.js';

export {
  assertValidNfcString,
  normalizeCanonicalNumber,
  assertCanonicalEncoding,
  compareUtf16,
  canonicalizeJsonV1Text,
  canonicalizeJsonV1,
  canonicalizeCborV1,
  parseCanonicalJsonV1,
  computeHostSpecificity,
  compareRouteEntries,
  buildCanonicalIRBundleBody,
  buildCanonicalBehavioralTraceBody,
  ComputeIRBundleHash,
  ComputeBehavioralTraceHash,
} from './canonical.js';

export {
  CheckReferentialClosure,
  ValidateIRBundle,
} from './validate.js';

export {
  BUILTIN_CODEC_V1_TO_V2,
  CodecRegistry,
  createCodecRegistry,
  compareSemVer,
  UpgradeIRBundle,
  DowngradeIRBundle,
  VerifyCodecRoundTrip,
  type RegisteredCodec,
} from './codec.js';

export {
  createCanonicalIRService,
  type CanonicalIRService,
  type CanonicalIRServiceOptions,
} from './service.js';
