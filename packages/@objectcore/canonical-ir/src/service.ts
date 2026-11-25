import type {
  ClosureAuditResult,
  Codec,
  CodecRoundTripReport,
  CodecTransformResult,
  ComputeIRBundleHashInput,
  ContractExecutionContext,
  DowngradeIRBundleInput,
  IRBehavioralTraceBundle,
  IRBundle,
  IRDigest,
  IRValidationReport,
  OcCtrIr001Contract,
  OcCtrIr002Contract,
  UpgradeIRBundleInput,
  ValidateIRBundleInput,
  VerifyCodecRoundTripInput,
} from '@objectcore/ir-contracts';
import { ComputeBehavioralTraceHash, ComputeIRBundleHash } from './canonical.js';
import {
  BUILTIN_CODEC_V1_TO_V2,
  CodecRegistry,
  createCodecRegistry,
  type RegisteredCodec,
} from './codec.js';
import { CheckReferentialClosure, ValidateIRBundle } from './validate.js';

export interface CanonicalIRServiceOptions {
  codecs?: readonly RegisteredCodec[];
}

export interface CanonicalIRService extends OcCtrIr001Contract, OcCtrIr002Contract {
  readonly codecRegistry: CodecRegistry;
  registerCodec(codec: RegisteredCodec): void;
  listCodecs(): Codec[];
  ComputeIRBundleHash(
    input: ComputeIRBundleHashInput,
    ctx?: ContractExecutionContext
  ): IRDigest;
  ValidateIRBundle(
    input: ValidateIRBundleInput,
    ctx?: ContractExecutionContext
  ): IRValidationReport;
  CheckReferentialClosure(
    input: IRBundle,
    ctx?: ContractExecutionContext
  ): ClosureAuditResult;
  ComputeBehavioralTraceHash(
    input: IRBehavioralTraceBundle,
    ctx?: ContractExecutionContext
  ): IRDigest;
  UpgradeIRBundle(
    input: UpgradeIRBundleInput,
    ctx?: ContractExecutionContext
  ): CodecTransformResult;
  DowngradeIRBundle(
    input: DowngradeIRBundleInput,
    ctx?: ContractExecutionContext
  ): CodecTransformResult;
  VerifyCodecRoundTrip(
    input: VerifyCodecRoundTripInput,
    ctx?: ContractExecutionContext
  ): CodecRoundTripReport;
}

/**
 * Create a pure Layer-1 Canonical IR service implementing OC-CTR-IR-001 and OC-CTR-IR-002.
 */
export function createCanonicalIRService(
  options?: CanonicalIRServiceOptions
): CanonicalIRService {
  const codecRegistry = createCodecRegistry(options?.codecs ?? [BUILTIN_CODEC_V1_TO_V2]);

  return {
    codecRegistry,
    registerCodec(codec: RegisteredCodec): void {
      codecRegistry.registerCodec(codec);
    },
    listCodecs(): Codec[] {
      return codecRegistry.listCodecs();
    },
    ComputeIRBundleHash(
      input: ComputeIRBundleHashInput,
      ctx?: ContractExecutionContext
    ): IRDigest {
      return ComputeIRBundleHash(input, ctx);
    },
    ValidateIRBundle(
      input: ValidateIRBundleInput,
      ctx?: ContractExecutionContext
    ): IRValidationReport {
      return ValidateIRBundle(input, ctx);
    },
    CheckReferentialClosure(
      input: IRBundle,
      ctx?: ContractExecutionContext
    ): ClosureAuditResult {
      return CheckReferentialClosure(input, ctx);
    },
    ComputeBehavioralTraceHash(
      input: IRBehavioralTraceBundle,
      ctx?: ContractExecutionContext
    ): IRDigest {
      return ComputeBehavioralTraceHash(input, ctx);
    },
    UpgradeIRBundle(
      input: UpgradeIRBundleInput,
      ctx?: ContractExecutionContext
    ): CodecTransformResult {
      return codecRegistry.UpgradeIRBundle(input, ctx);
    },
    DowngradeIRBundle(
      input: DowngradeIRBundleInput,
      ctx?: ContractExecutionContext
    ): CodecTransformResult {
      return codecRegistry.DowngradeIRBundle(input, ctx);
    },
    VerifyCodecRoundTrip(
      input: VerifyCodecRoundTripInput,
      ctx?: ContractExecutionContext
    ): CodecRoundTripReport {
      return codecRegistry.VerifyCodecRoundTrip(input, ctx);
    },
  };
}
