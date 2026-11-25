import {
  computeCapabilityTokenDigest,
  VerifyCapability,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import { VerifySignature } from '@objectcore/crypto-proofs';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import { throwLiftError, type MigrationLifterOptions } from './types.js';

export const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

export const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const DEFAULT_REQUIRED_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S12'] },
  node_prefixes: ['/subsystems/s12'],
  max_blast_radius_tier: 'LOW',
};

const S12_SYSTEM_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:migration-lifter-s12',
  key_id: 'migration-lifter-s12-k1',
  key_epoch: 1,
  public_key_alg: 'ed25519',
  public_key_hex: '0'.repeat(64),
  trust_anchor_digest: {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  },
  kernel_measurement_digest: {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  },
};

export function createInternalBridgeCapToken(
  tokenId: string,
  actions: string[]
): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: tokenId,
    issuer: S12_SYSTEM_PRINCIPAL,
    subject: S12_SYSTEM_PRINCIPAL,
    actions,
    lattice_scope: ALL_LATTICE_SCOPE,
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: 0,
    not_after_tx: Number.MAX_SAFE_INTEGER,
    not_before_utc_ms: Number.MIN_SAFE_INTEGER,
    not_after_utc_ms: Number.MAX_SAFE_INTEGER,
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: `${tokenId}-nonce`,
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: S12_SYSTEM_PRINCIPAL.key_id,
      key_epoch: S12_SYSTEM_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

export function buildRequiredLatticeScopeFromCoord(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null
): LatticeScopeDescriptor {
  const pickAxis = (
    axis: keyof LatticeCoord,
    val: string
  ): { mode: 'ALL' | 'EXACT_SET'; values: string[] } => {
    const tokenAxis = capToken?.lattice_scope?.[axis];
    if (val === '*') {
      if (tokenAxis && tokenAxis.mode === 'EXACT_SET') {
        return { mode: 'EXACT_SET', values: [...tokenAxis.values] };
      }
      return { mode: 'ALL', values: [] };
    }
    if (tokenAxis && tokenAxis.mode === 'EXACT_SET' && tokenAxis.values.includes('*')) {
      return { mode: 'EXACT_SET', values: ['*'] };
    }
    return { mode: 'EXACT_SET', values: [val] };
  };

  return {
    brand: pickAxis('brand', coord.brand),
    region: pickAxis('region', coord.region),
    locale: pickAxis('locale', coord.locale),
    channel: pickAxis('channel', coord.channel),
  };
}

export function authorizeLiftCapability(params: {
  capToken: CapabilityToken;
  requiredAction: 'OC-CAP-LIFT-EXECUTE' | 'OC-CAP-LIFT-CONFLICT-RESOLVE';
  requiredCoord: LatticeCoord;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  options?: MigrationLifterOptions;
  ctx?: ContractExecutionContext;
}): PrincipalId {
  const {
    capToken,
    requiredAction,
    requiredCoord,
    rootKeySet,
    revocationFrontier,
    nowTx,
    nowUtcMs,
    options,
    ctx,
  } = params;

  if (!capToken || typeof capToken !== 'object' || !capToken.token_digest) {
    throwLiftError(
      'E_LIFT_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for "${requiredAction}"`
    );
  }
  if (!rootKeySet || !revocationFrontier) {
    throwLiftError(
      'E_LIFT_UNAUTHORIZED_CAPABILITY',
      'RootKeySet and RevocationFrontier are required for S01::VerifyCapability'
    );
  }

  const tokenChain = options?.resolveTokenChain
    ? options.resolveTokenChain(capToken)
    : [capToken];
  const requiredLatticeScope = buildRequiredLatticeScopeFromCoord(requiredCoord, capToken);
  const requiredResourceScope =
    options?.requiredResourceScope ?? DEFAULT_REQUIRED_RESOURCE_SCOPE;

  try {
    const result = VerifyCapability(
      {
        token_chain: tokenChain,
        required_action: requiredAction,
        required_lattice_scope: requiredLatticeScope,
        required_resource_scope: requiredResourceScope,
        root_key_set: rootKeySet,
        revocation_frontier: revocationFrontier,
        now_tx: nowTx,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );
    return result.leaf_subject;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throwLiftError(
      'E_LIFT_UNAUTHORIZED_CAPABILITY',
      `Capability verification failed for "${requiredAction}": ${message}`
    );
  }
}

export function verifyAttestationSignature(params: {
  digest: ContentDigest;
  signature: SignatureEnvelope;
  signer: PrincipalId;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
}): void {
  const { digest, signature, signer, rootKeySet, revocationFrontier, nowUtcMs, ctx } = params;
  try {
    const result = VerifySignature(
      {
        digest,
        signature,
        signer,
        root_key_set: rootKeySet,
        revocation_frontier: revocationFrontier,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );
    if (!result.valid) {
      throwLiftError(
        'E_LIFT_UNAUTHORIZED_CAPABILITY',
        'ResolutionAttestation signature verification returned valid=false'
      );
    }
  } catch (err) {
    if (err instanceof Error && 'code' in err && (err as { code: unknown }).code === 'E_LIFT_UNAUTHORIZED_CAPABILITY') {
      throw err;
    }
    const message = err instanceof Error ? err.message : String(err);
    throwLiftError(
      'E_LIFT_UNAUTHORIZED_CAPABILITY',
      `ResolutionAttestation signature verification failed: ${message}`
    );
  }
}
