import {
  ContractError,
  type Codec,
  type CodecRoundTripReport,
  type CodecTransformResult,
  type ContractExecutionContext,
  type DowngradeIRBundleInput,
  type IRBundle,
  type IRCanonicalValue,
  type SemVer,
  type UpgradeIRBundleInput,
  type VerifyCodecRoundTripInput,
} from '@objectcore/ir-contracts';
import {
  buildCanonicalIRBundleBody,
  canonicalizeCborV1,
  canonicalizeJsonV1Text,
  ComputeIRBundleHash,
  parseCanonicalJsonV1,
} from './canonical.js';

/** Registered bidirectional codec implementation bridging two SemVer epochs. */
export interface RegisteredCodec extends Codec {
  upgrade(bundle: IRBundle): IRBundle;
  downgrade(bundle: IRBundle): IRBundle;
}

const V1_BUNDLE_KEYS = new Set<string>([
  'bundle_hash',
  'ir_version',
  'adapter_id',
  'snapshot_epoch',
  'fidelity_tier',
  'schemas',
  'entities',
  'compositions',
  'experience_policies',
  'workflows',
  'routes',
  'assets',
  'identity_policies',
  'side_effects',
  'provenance_index',
  'dangling_refs',
  'unknown_extensions',
]);

const CODEC_V2_STASH_KEY = '__oc_codec_v2_stash';

function deepClone<T>(value: T): T {
  return structuredClone(value);
}

function parseSemVer(version: SemVer): [number, number, number] {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
  if (!match) {
    throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', `Invalid SemVer "${version}"`);
  }
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

export function compareSemVer(a: SemVer, b: SemVer): number {
  const [aMaj, aMin, aPat] = parseSemVer(a);
  const [bMaj, bMin, bPat] = parseSemVer(b);
  if (aMaj !== bMaj) return aMaj - bMaj;
  if (aMin !== bMin) return aMin - bMin;
  return aPat - bPat;
}

function decodeIRBundleBytes(bundleBytes: string): IRBundle {
  const parsed = parseCanonicalJsonV1(bundleBytes);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      'Decoded bundle_bytes is not an IRBundle object'
    );
  }
  const obj = parsed as Record<string, unknown>;
  const requiredArrays = [
    'schemas',
    'entities',
    'compositions',
    'experience_policies',
    'workflows',
    'assets',
    'identity_policies',
    'side_effects',
    'dangling_refs',
  ];
  for (const field of requiredArrays) {
    if (!Array.isArray(obj[field])) {
      throw new ContractError(
        'E_IR_CANONICAL_ENCODING_FAILED',
        `Decoded IRBundle missing required array field "${field}"`
      );
    }
  }
  if (
    typeof obj.ir_version !== 'string' ||
    typeof obj.routes !== 'object' ||
    obj.routes === null ||
    typeof obj.unknown_extensions !== 'object' ||
    obj.unknown_extensions === null ||
    typeof obj.bundle_hash !== 'object' ||
    obj.bundle_hash === null
  ) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      'Decoded IRBundle missing required structural fields'
    );
  }
  return parsed as unknown as IRBundle;
}

/**
 * Built-in bidirectional Codec<1.0.0, 2.0.0> supporting lossless upgrade & downgrade
 * with __oc_codec_v2_stash preservation for V2-only fields.
 */
export const BUILTIN_CODEC_V1_TO_V2: RegisteredCodec = {
  codec_id: 'oc-ir-codec-v1-to-v2',
  from_version: '1.0.0',
  to_version: '2.0.0',
  bidirectional: true,
  lossy_downgrade_fields: [],
  upgrade(bundle: IRBundle): IRBundle {
    const out = deepClone(bundle) as IRBundle & Record<string, unknown>;
    const ext = { ...out.unknown_extensions };
    const stashed = ext[CODEC_V2_STASH_KEY];
    if (stashed && typeof stashed === 'object' && !Array.isArray(stashed)) {
      for (const [k, v] of Object.entries(stashed as Record<string, IRCanonicalValue>)) {
        if (!V1_BUNDLE_KEYS.has(k)) {
          out[k] = deepClone(v);
        }
      }
      delete ext[CODEC_V2_STASH_KEY];
    }
    out.unknown_extensions = ext;
    out.ir_version = '2.0.0';
    return out;
  },
  downgrade(bundle: IRBundle): IRBundle {
    const out = deepClone(bundle) as IRBundle & Record<string, unknown>;
    const ext = { ...out.unknown_extensions };
    const stash: Record<string, IRCanonicalValue> = {};
    let hasStash = false;

    for (const key of Object.keys(out)) {
      if (!V1_BUNDLE_KEYS.has(key)) {
        stash[key] = deepClone(out[key] as IRCanonicalValue);
        delete out[key];
        hasStash = true;
      }
    }

    if (hasStash) {
      ext[CODEC_V2_STASH_KEY] = stash;
    }
    out.unknown_extensions = ext;
    out.ir_version = '1.0.0';
    return out;
  },
};

interface HopStep {
  codec: RegisteredCodec;
  direction: 'upgrade' | 'downgrade';
}

/** Registry of bidirectional IR version codecs supporting single-hop and chained transformations. */
export class CodecRegistry {
  private readonly codecs: RegisteredCodec[] = [];

  constructor(initialCodecs: readonly RegisteredCodec[] = [BUILTIN_CODEC_V1_TO_V2]) {
    for (const codec of initialCodecs) {
      this.registerCodec(codec);
    }
  }

  /** Register or replace a bidirectional version codec. */
  registerCodec(codec: RegisteredCodec): void {
    parseSemVer(codec.from_version);
    parseSemVer(codec.to_version);
    const idx = this.codecs.findIndex(
      (c) =>
        c.codec_id === codec.codec_id ||
        (c.from_version === codec.from_version && c.to_version === codec.to_version)
    );
    if (idx >= 0) {
      this.codecs[idx] = codec;
    } else {
      this.codecs.push(codec);
    }
  }

  /** List all registered codecs. */
  listCodecs(): Codec[] {
    return this.codecs.map(({ codec_id, from_version, to_version, bidirectional, lossy_downgrade_fields }) => ({
      codec_id,
      from_version,
      to_version,
      bidirectional,
      lossy_downgrade_fields: [...lossy_downgrade_fields],
    }));
  }

  /** Find a direct codec bridging (fromVersion, toVersion). */
  getCodec(fromVersion: SemVer, toVersion: SemVer): RegisteredCodec | undefined {
    return this.codecs.find(
      (c) =>
        (c.from_version === fromVersion && c.to_version === toVersion) ||
        (c.bidirectional && c.to_version === fromVersion && c.from_version === toVersion)
    );
  }

  private findPath(
    fromVersion: SemVer,
    toVersion: SemVer,
    requiredDirection: 'upgrade' | 'downgrade'
  ): HopStep[] {
    if (fromVersion === toVersion) return [];

    // Prefer direct single-hop match
    for (const c of this.codecs) {
      if (requiredDirection === 'upgrade' && c.from_version === fromVersion && c.to_version === toVersion) {
        return [{ codec: c, direction: 'upgrade' }];
      }
      if (
        requiredDirection === 'downgrade' &&
        c.bidirectional &&
        c.to_version === fromVersion &&
        c.from_version === toVersion
      ) {
        return [{ codec: c, direction: 'downgrade' }];
      }
    }

    // BFS multi-hop path
    const visited = new Set<SemVer>([fromVersion]);
    const queue: { ver: SemVer; path: HopStep[] }[] = [{ ver: fromVersion, path: [] }];

    while (queue.length > 0) {
      const { ver, path } = queue.shift()!;
      for (const c of this.codecs) {
        if (requiredDirection === 'upgrade' && c.from_version === ver && !visited.has(c.to_version)) {
          const nextPath = [...path, { codec: c, direction: 'upgrade' as const }];
          if (c.to_version === toVersion) return nextPath;
          visited.add(c.to_version);
          queue.push({ ver: c.to_version, path: nextPath });
        }
        if (
          requiredDirection === 'downgrade' &&
          c.bidirectional &&
          c.to_version === ver &&
          !visited.has(c.from_version)
        ) {
          const nextPath = [...path, { codec: c, direction: 'downgrade' as const }];
          if (c.from_version === toVersion) return nextPath;
          visited.add(c.from_version);
          queue.push({ ver: c.from_version, path: nextPath });
        }
      }
    }

    throw new ContractError(
      'E_IR_CODEC_UNREGISTERED',
      `No registered ${requiredDirection} codec path covers ${fromVersion} -> ${toVersion}`
    );
  }

  /** Execute UpgradeIRBundle over an IRBundle object or canonical JSON bytes. */
  upgradeBundleObject(bundle: IRBundle, toVersion: SemVer): CodecTransformResult {
    const fromVersion = bundle.ir_version;
    if (compareSemVer(toVersion, fromVersion) < 0) {
      throw new ContractError(
        'E_IR_CODEC_UNREGISTERED',
        `UpgradeIRBundle requires to_version >= from_version (${fromVersion} -> ${toVersion})`
      );
    }
    const steps = this.findPath(fromVersion, toVersion, 'upgrade');
    let current = deepClone(bundle);
    const lossyFields = new Set<string>();

    for (const step of steps) {
      current = step.codec.upgrade(current);
      for (const f of step.codec.lossy_downgrade_fields) {
        lossyFields.add(f);
      }
    }

    current.ir_version = toVersion;
    const transformed_digest = ComputeIRBundleHash({
      alg: current.bundle_hash.alg,
      bundle: current,
    });
    current.bundle_hash = transformed_digest;

    return {
      transformed_bundle: current,
      from_version: fromVersion,
      to_version: toVersion,
      lossy_downgrade_fields: [...lossyFields].sort(),
      transformed_digest,
    };
  }

  /** Execute DowngradeIRBundle over an IRBundle object. */
  downgradeBundleObject(bundle: IRBundle, toVersion: SemVer): CodecTransformResult {
    const fromVersion = bundle.ir_version;
    if (compareSemVer(toVersion, fromVersion) > 0) {
      throw new ContractError(
        'E_IR_CODEC_UNREGISTERED',
        `DowngradeIRBundle requires to_version <= from_version (${fromVersion} -> ${toVersion})`
      );
    }
    const steps = this.findPath(fromVersion, toVersion, 'downgrade');
    let current = deepClone(bundle);
    const lossyFields = new Set<string>();

    for (const step of steps) {
      current = step.codec.downgrade(current);
      for (const f of step.codec.lossy_downgrade_fields) {
        lossyFields.add(f);
      }
    }

    current.ir_version = toVersion;
    const transformed_digest = ComputeIRBundleHash({
      alg: current.bundle_hash.alg,
      bundle: current,
    });
    current.bundle_hash = transformed_digest;

    return {
      transformed_bundle: current,
      from_version: fromVersion,
      to_version: toVersion,
      lossy_downgrade_fields: [...lossyFields].sort(),
      transformed_digest,
    };
  }

  /** OC-CTR-IR-002 UpgradeIRBundle */
  UpgradeIRBundle(
    input: UpgradeIRBundleInput,
    _ctx?: ContractExecutionContext
  ): CodecTransformResult {
    const bundle = decodeIRBundleBytes(input.bundle_bytes);
    if (bundle.ir_version !== input.from_version) {
      throw new ContractError(
        'E_IR_CANONICAL_ENCODING_FAILED',
        `Bundle ir_version "${bundle.ir_version}" does not match from_version "${input.from_version}"`
      );
    }
    return this.upgradeBundleObject(bundle, input.to_version);
  }

  /** OC-CTR-IR-002 DowngradeIRBundle */
  DowngradeIRBundle(
    input: DowngradeIRBundleInput,
    _ctx?: ContractExecutionContext
  ): CodecTransformResult {
    const bundle = decodeIRBundleBytes(input.bundle_bytes);
    if (bundle.ir_version !== input.from_version) {
      throw new ContractError(
        'E_IR_CANONICAL_ENCODING_FAILED',
        `Bundle ir_version "${bundle.ir_version}" does not match from_version "${input.from_version}"`
      );
    }
    return this.downgradeBundleObject(bundle, input.to_version);
  }

  /** OC-CTR-IR-002 VerifyCodecRoundTrip (Laws C1 & C2 bit-identical identity check) */
  VerifyCodecRoundTrip(
    input: VerifyCodecRoundTripInput,
    _ctx?: ContractExecutionContext
  ): CodecRoundTripReport {
    const { bundle, target_version } = input;
    const alg = bundle.bundle_hash.alg;
    const original_hash = ComputeIRBundleHash({ alg, bundle });

    const cmp = compareSemVer(target_version, bundle.ir_version);
    if (cmp === 0) {
      return {
        lossless: true,
        original_hash,
        roundtrip_hash: original_hash,
        lossy_downgrade_fields: [],
      };
    }

    let roundtripBundle: IRBundle;
    let lossyFields: string[];

    if (cmp > 0) {
      // Law C1: Downgrade(Upgrade(x)) == x
      const upgradedBytes = canonicalizeJsonV1Text(
        this.upgradeBundleObject(bundle, target_version).transformed_bundle
      );
      const downgraded = this.DowngradeIRBundle({
        bundle_bytes: upgradedBytes,
        from_version: target_version,
        to_version: bundle.ir_version,
      });
      roundtripBundle = downgraded.transformed_bundle;
      lossyFields = downgraded.lossy_downgrade_fields;
    } else {
      // Law C2: Upgrade(Downgrade(y)) == y
      const downgradedBytes = canonicalizeJsonV1Text(
        this.downgradeBundleObject(bundle, target_version).transformed_bundle
      );
      const upgraded = this.UpgradeIRBundle({
        bundle_bytes: downgradedBytes,
        from_version: target_version,
        to_version: bundle.ir_version,
      });
      roundtripBundle = upgraded.transformed_bundle;
      lossyFields = upgraded.lossy_downgrade_fields;
    }

    const roundtrip_hash = ComputeIRBundleHash({ alg, bundle: roundtripBundle });
    const origCbor = canonicalizeCborV1(buildCanonicalIRBundleBody(bundle));
    const rtCbor = canonicalizeCborV1(buildCanonicalIRBundleBody(roundtripBundle));
    const bitIdentical =
      original_hash.digest_hex === roundtrip_hash.digest_hex &&
      origCbor.length === rtCbor.length &&
      origCbor.every((b, i) => b === rtCbor[i]);

    if (bitIdentical) {
      return {
        lossless: true,
        original_hash,
        roundtrip_hash,
        lossy_downgrade_fields: lossyFields,
      };
    }

    // Check whether the difference is exclusively explained by declared lossy_downgrade_fields
    if (lossyFields.length > 0) {
      const origStripped = buildCanonicalIRBundleBody(bundle);
      const rtStripped = buildCanonicalIRBundleBody(roundtripBundle);
      for (const f of lossyFields) {
        delete origStripped[f];
        delete rtStripped[f];
      }
      const origStrippedBytes = canonicalizeCborV1(origStripped);
      const rtStrippedBytes = canonicalizeCborV1(rtStripped);
      const onlyDeclaredLoss =
        origStrippedBytes.length === rtStrippedBytes.length &&
        origStrippedBytes.every((b, i) => b === rtStrippedBytes[i]);

      if (onlyDeclaredLoss) {
        return {
          lossless: false,
          original_hash,
          roundtrip_hash,
          lossy_downgrade_fields: lossyFields,
        };
      }
    }

    throw new ContractError(
      'E_IR_CODEC_ROUNDTRIP_LOSS',
      `Round-trip transformation (${bundle.ir_version} <-> ${target_version}) altered canonical bundle_hash unexpectedly (${original_hash.digest_hex} != ${roundtrip_hash.digest_hex})`
    );
  }
}

export function createCodecRegistry(
  initialCodecs: readonly RegisteredCodec[] = [BUILTIN_CODEC_V1_TO_V2]
): CodecRegistry {
  return new CodecRegistry(initialCodecs);
}

const defaultCodecRegistry = createCodecRegistry();

export function UpgradeIRBundle(
  input: UpgradeIRBundleInput,
  ctx?: ContractExecutionContext
): CodecTransformResult {
  return defaultCodecRegistry.UpgradeIRBundle(input, ctx);
}

export function DowngradeIRBundle(
  input: DowngradeIRBundleInput,
  ctx?: ContractExecutionContext
): CodecTransformResult {
  return defaultCodecRegistry.DowngradeIRBundle(input, ctx);
}

export function VerifyCodecRoundTrip(
  input: VerifyCodecRoundTripInput,
  ctx?: ContractExecutionContext
): CodecRoundTripReport {
  return defaultCodecRegistry.VerifyCodecRoundTrip(input, ctx);
}
