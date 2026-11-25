import {
  elideOcCtrExt001Defaults,
  type CodecDescriptor,
  type ExtensionFamily,
  type ExtensionManifest,
  type ExtensionRegistrationReceipt,
  type OcCtrExt001Contract,
  type RegisterExtensionInput,
} from '@objectcore/decision-contracts';
import { ContractError, type ContractExecutionContext } from '@objectcore/protocol-contracts';
import type {
  ContentDigest,
  LatticeScopeDescriptor,
  PreservedExtensionBag,
  PrincipalId,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import { computeContentDigest } from './canonical.js';

export const WEB_COMPONENTS_ADAPTER_ID = 'oc-plat-ui-web-components' as const;
export const WEB_COMPONENTS_CONTRACT_ID = 'OC-CTR-PLAT-004' as const;
export const WEB_COMPONENTS_EXTENSION_FAMILY: ExtensionFamily = 'OC-REG-SURFACE-COMPILER';
export const WEB_COMPONENTS_REQUIRED_CAPABILITIES = [
  'OC-CAP-PLAT-WC-REGISTER',
  'OC-CAP-PLAT-WC-TELEMETRY',
] as const;

export interface WebComponentsManifestParams {
  extension_id?: string;
  semver?: string;
  declared_capabilities?: string[];
  lattice_scope: LatticeScopeDescriptor;
  artifact_digest: ContentDigest;
  author_principal: PrincipalId;
  author_signature: SignatureEnvelope;
  codec_descriptor?: CodecDescriptor | null;
  _preservedExtensions?: PreservedExtensionBag;
}

/**
 * Builds an S14-compliant ExtensionManifest for the @objectcore/ui-web-components micro-adapter.
 */
export function createWebComponentsExtensionManifest(
  params: WebComponentsManifestParams
): ExtensionManifest {
  const baseBody = {
    extension_id: params.extension_id ?? WEB_COMPONENTS_ADAPTER_ID,
    family: WEB_COMPONENTS_EXTENSION_FAMILY,
    target_layer: 3,
    target_ring: 'L3-adapter-ring' as const,
    semver: params.semver ?? '1.0.0',
    host_contract_id: WEB_COMPONENTS_CONTRACT_ID,
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: params.codec_descriptor ?? null,
    declared_capabilities: params.declared_capabilities ?? [
      ...WEB_COMPONENTS_REQUIRED_CAPABILITIES,
    ],
    lattice_scope: params.lattice_scope,
    artifact_digest: params.artifact_digest,
    author_principal: params.author_principal,
    author_signature: params.author_signature,
    ...(params._preservedExtensions !== undefined
      ? { _preservedExtensions: params._preservedExtensions }
      : {}),
  };

  const elided = elideOcCtrExt001Defaults('ExtensionManifest', baseBody);
  const manifestDigest = computeContentDigest('ir-bundle', elided);

  return {
    ...baseBody,
    manifest_digest: manifestDigest,
  };
}

/**
 * Validates L3/S19 registration invariants and registers the Web Components UI adapter
 * with an S14 OC-CTR-EXT-001 extension registry implementation.
 */
export async function registerWebComponentsAdapterWithS14(
  registry: Pick<OcCtrExt001Contract, 'RegisterExtension'>,
  input: RegisterExtensionInput,
  ctx?: ContractExecutionContext
): Promise<ExtensionRegistrationReceipt> {
  if (
    input.manifest.target_layer === 0 ||
    input.manifest.target_ring === 'L0-immutable-tcb'
  ) {
    throw new ContractError(
      'E_EXT_L0_IMMUTABLE_REJECTED',
      'S19 ui-web-components adapter cannot target L0-immutable-tcb.'
    );
  }
  if (input.manifest.host_contract_id !== WEB_COMPONENTS_CONTRACT_ID) {
    throw new ContractError(
      'E_EXT_INVALID_MANIFEST',
      `Expected host_contract_id=${WEB_COMPONENTS_CONTRACT_ID}, got ${input.manifest.host_contract_id}.`
    );
  }
  if (input.manifest.family !== WEB_COMPONENTS_EXTENSION_FAMILY) {
    throw new ContractError(
      'E_EXT_UNKNOWN_FAMILY',
      `Expected family=${WEB_COMPONENTS_EXTENSION_FAMILY}, got ${input.manifest.family}.`
    );
  }
  return await registry.RegisterExtension(input, ctx);
}
