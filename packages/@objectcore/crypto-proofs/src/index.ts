export {
  assertValidNfcString,
  canonicalizeCborV1,
  canonicalizeJsonV1,
  canonicalizeJsonV1Text,
  decodeCanonicalCborV1,
  normalizeCanonicalNumber,
  parseCanonicalJsonV1,
} from './canonical.js';

export {
  assertValidContentDigest,
  assertValidDomainKind,
  assertValidHashAlg,
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeMerkleNodeDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeRawDomainHash,
  computeRevocationMerkleRoot,
  contentDigestEquals,
  encodeU64BE,
  formatContentDigestUrn,
  hashRawBytes,
  hexToBytesStrict,
  isValidHex64,
  type MerkleProof,
} from './digest.js';

export {
  assertValidSignatureAlg,
  buildSignatureSigningPayload,
  computeWebAuthnClientDataHash,
  generateEd25519Keypair,
  generateP256Keypair,
  isSamePrincipalIdentity,
  signDigestEd25519,
  signDigestP256,
  VerifySignature,
  verifyRevocationFrontier,
  type Ed25519Keypair,
  type P256Keypair,
  type SignerMetadata,
} from './signatures.js';

export {
  isAxisScopeRefinedBy,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
} from './proofs.js';
