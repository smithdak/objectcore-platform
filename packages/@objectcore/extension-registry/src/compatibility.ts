import {
  OC_CTR_EXT_001_METADATA,
  type CheckCompatibilityInput,
  type CodecDescriptor,
  type CompatibilityMeetResult,
} from '@objectcore/decision-contracts';
import { assertValidContentDigest } from '@objectcore/crypto-proofs';
import { compareUtf16, isL0Target } from './canonical.js';
import { throwExtensionError, type ParsedSemver } from './types.js';

const SEMVER_REGEX =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const ZERO_HEX_64 = '0'.repeat(64);

/** Parses a strict SemVer string (MAJOR.MINOR.PATCH[-prerelease][+build]). */
export function parseSemver(version: string): ParsedSemver {
  if (typeof version !== 'string') {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      `Invalid semver value: ${String(version)}`
    );
  }
  const match = SEMVER_REGEX.exec(version.trim());
  if (!match) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      `Malformed semver string "${version}"`
    );
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      `Semver numeric components exceed safe integer range: "${version}"`
    );
  }
  return {
    major,
    minor,
    patch,
    prerelease: match[4] ?? null,
    build: match[5] ?? null,
  };
}

/** Compares two ParsedSemver tuples (-1 if a < b, 0 if equal core+prerelease, +1 if a > b). */
export function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  if (a.prerelease === b.prerelease) return 0;
  if (a.prerelease === null) return 1;
  if (b.prerelease === null) return -1;
  return compareUtf16(a.prerelease, b.prerelease);
}

/** Validates a bidirectional roundtrip-proven CodecDescriptor for a major version transition. */
export function validateBidirectionalCodec(
  codec: CodecDescriptor | null | undefined,
  requiredBridges: ReadonlyArray<readonly [number, number]>
): void {
  if (!codec || typeof codec !== 'object') {
    throwExtensionError(
      'E_EXT_CODEC_REQUIRED_ON_MAJOR',
      'Major version transition requires a non-null bidirectional CodecDescriptor'
    );
  }
  if (typeof codec.codec_id !== 'string' || codec.codec_id.trim().length === 0) {
    throwExtensionError(
      'E_EXT_CODEC_REQUIRED_ON_MAJOR',
      'CodecDescriptor.codec_id must be a non-empty string'
    );
  }
  if (codec.bidirectional !== true) {
    throwExtensionError(
      'E_EXT_CODEC_REQUIRED_ON_MAJOR',
      `CodecDescriptor "${codec.codec_id}" must have bidirectional === true`
    );
  }
  if (
    !Number.isSafeInteger(codec.from_major) ||
    !Number.isSafeInteger(codec.to_major) ||
    codec.from_major < 0 ||
    codec.to_major < 0 ||
    codec.from_major === codec.to_major
  ) {
    throwExtensionError(
      'E_EXT_CODEC_REQUIRED_ON_MAJOR',
      `CodecDescriptor "${codec.codec_id}" has invalid major pair (${codec.from_major} -> ${codec.to_major})`
    );
  }
  try {
    assertValidContentDigest(codec.roundtrip_proof_digest, 'E_EXT_CODEC_REQUIRED_ON_MAJOR');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwExtensionError('E_EXT_CODEC_REQUIRED_ON_MAJOR', msg);
  }
  if (codec.roundtrip_proof_digest.digest_hex === ZERO_HEX_64) {
    throwExtensionError(
      'E_EXT_CODEC_REQUIRED_ON_MAJOR',
      `CodecDescriptor "${codec.codec_id}" roundtrip_proof_digest cannot be all-zero`
    );
  }

  const codecLow = Math.min(codec.from_major, codec.to_major);
  const codecHigh = Math.max(codec.from_major, codec.to_major);

  for (const [mA, mB] of requiredBridges) {
    const low = Math.min(mA, mB);
    const high = Math.max(mA, mB);
    if (codecLow > low || codecHigh < high) {
      throwExtensionError(
        'E_EXT_CODEC_REQUIRED_ON_MAJOR',
        `CodecDescriptor "${codec.codec_id}" (${codec.from_major} <-> ${codec.to_major}) does not bridge major versions ${low} <-> ${high}`
      );
    }
  }
}

/**
 * OC-CTR-EXT-001 CheckExtensionCompatibility:
 * Pure algebraic (major, minor, cap_vec) meet between an ExtensionManifest and host contract semver.
 */
export function checkExtensionCompatibilityImpl(
  input: CheckCompatibilityInput
): CompatibilityMeetResult {
  if (!input || typeof input !== 'object' || !input.manifest || typeof input.manifest !== 'object') {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      'CheckCompatibilityInput must include a valid ExtensionManifest'
    );
  }

  const { manifest } = input;
  if (isL0Target(manifest.target_layer, manifest.target_ring)) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      'Layer-0 targets are excluded from dynamic extension compatibility negotiation'
    );
  }

  if (manifest.additive_only_verified !== true) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      `Extension "${manifest.extension_id}" must satisfy additive_only_verified === true`
    );
  }
  if (manifest.unknown_preservation !== true) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      `Extension "${manifest.extension_id}" must satisfy unknown_preservation === true`
    );
  }

  const extSemver = parseSemver(manifest.semver);
  const minHostSemver = parseSemver(manifest.min_host_contract_semver);
  const hostSemver = parseSemver(input.host_contract_semver);

  if (extSemver.major < OC_CTR_EXT_001_METADATA.evolution_rules.min_compatible_major) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      `Extension semver "${manifest.semver}" is below min_compatible_major ${OC_CTR_EXT_001_METADATA.evolution_rules.min_compatible_major}`
    );
  }

  if (!Number.isSafeInteger(input.previous_major_version) || input.previous_major_version < 0) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      `Invalid previous_major_version: ${String(input.previous_major_version)}`
    );
  }

  if (extSemver.major < input.previous_major_version) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      `Extension major version ${extSemver.major} cannot regress below previous_major_version ${input.previous_major_version}`
    );
  }

  if (compareSemver(hostSemver, minHostSemver) < 0) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      `Host contract semver "${input.host_contract_semver}" is older than min_host_contract_semver "${manifest.min_host_contract_semver}"`
    );
  }

  const requiredBridges: Array<readonly [number, number]> = [];
  if (extSemver.major > input.previous_major_version) {
    requiredBridges.push([input.previous_major_version, extSemver.major]);
  }
  if (extSemver.major !== hostSemver.major) {
    requiredBridges.push([extSemver.major, hostSemver.major]);
  }

  const requiresCodec = requiredBridges.length > 0;
  if (requiresCodec) {
    validateBidirectionalCodec(manifest.codec_descriptor, requiredBridges);
  }

  if (!Array.isArray(manifest.declared_capabilities) || !Array.isArray(input.capability_ceiling)) {
    throwExtensionError(
      'E_EXT_COMPATIBILITY_INCOMPATIBLE',
      'declared_capabilities and capability_ceiling must be string arrays'
    );
  }

  const ceilingSet = new Set(input.capability_ceiling);
  const effectiveSet = new Set<string>();

  for (const cap of manifest.declared_capabilities) {
    if (typeof cap !== 'string' || cap.trim().length === 0) {
      throwExtensionError(
        'E_EXT_COMPATIBILITY_INCOMPATIBLE',
        'declared_capabilities entries must be non-empty strings'
      );
    }
    if (!ceilingSet.has(cap)) {
      throwExtensionError(
        'E_EXT_COMPATIBILITY_INCOMPATIBLE',
        `Declared capability "${cap}" exceeds host capability_ceiling`
      );
    }
    effectiveSet.add(cap);
  }

  const effective_capabilities = [...effectiveSet].sort(compareUtf16);

  return {
    compatible: true,
    effective_capabilities,
    requires_codec: requiresCodec,
    reason_code: null,
  };
}
