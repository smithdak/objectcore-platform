import { createCipheriv, createDecipheriv } from 'node:crypto';
import { canonicalizeJsonV1Text } from '@objectcore/crypto-proofs';
import type { CanonicalMap } from '@objectcore/graph-contracts';
import type { ErasureAttestation, ErasureReason, MemoryId } from '@objectcore/protocol-contracts';
import type { ContentDigest, PrincipalId } from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  createDefaultKernelIdentity,
  signKernelDigest,
  type KernelSigningOptions,
} from '@objectcore/tcb-kernel';
import { computeErasureAttestationDigest, deepClone, toCanonicalAst } from './canonical.js';

export interface EncryptedMemorySlab {
  keySlotId: string;
  iv: Buffer;
  authTag: Buffer;
  ciphertext: Buffer;
  byteSize: number;
  ciphertextDigest: ContentDigest;
}

/**
 * Isolated envelope-encrypted slab store holding per-entry AES-256-GCM DEKs
 * and ciphertext slabs separately from S02 append-only MemoryEnvelopeRef nodes.
 * Shredding a DEK makes ciphertext permanently unrecoverable (INV-MEM-002).
 */
export class CryptoSlabStore {
  private readonly dekStore = new Map<string, Buffer>();
  private readonly slabStore = new Map<string, EncryptedMemorySlab>();

  /** Encrypt canonicalized payload under a unique per-entry DEK[key_slot_id]. */
  encryptPayload(params: {
    memoryId: MemoryId;
    tenantId: string;
    payload: CanonicalMap;
    sourceTxCommit: ContentDigest;
    evalTimeNs: number;
  }): { keySlotId: string; byteSize: number; ciphertextDigest: ContentDigest } {
    const canonicalAst = toCanonicalAst(params.payload);
    const plaintextText = canonicalizeJsonV1Text(canonicalAst);
    const plaintextBytes = Buffer.from(plaintextText, 'utf8');

    const slotSeed = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: {
        memory_id: params.memoryId,
        tenant_id: params.tenantId,
        source_tx_commit: toCanonicalAst(params.sourceTxCommit),
        eval_time_ns: params.evalTimeNs,
      },
    });
    const keySlotId = `dek-slot-${slotSeed.digest_hex.slice(0, 24)}`;

    // Derive deterministic 32-byte DEK + 12-byte GCM IV for deterministic replay
    const dekDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: {
        purpose: 'aes-256-gcm-dek',
        key_slot_id: keySlotId,
        plaintext_text: plaintextText,
      },
    });
    const ivDigest = ComputeCanonicalDigest({
      alg: 'sha2-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: {
        purpose: 'aes-256-gcm-iv',
        key_slot_id: keySlotId,
      },
    });

    const dek = Buffer.from(dekDigest.digest_hex, 'hex');
    const iv = Buffer.from(ivDigest.digest_hex.slice(0, 24), 'hex');
    const cipher = createCipheriv('aes-256-gcm', dek, iv);
    cipher.setAAD(Buffer.from(`${params.tenantId}:${params.memoryId}:${keySlotId}`, 'utf8'));
    const ciphertext = Buffer.concat([cipher.update(plaintextBytes), cipher.final()]);
    const authTag = cipher.getAuthTag();

    const byteSize = Math.max(1, ciphertext.length);
    const ciphertextDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: {
        key_slot_id: keySlotId,
        iv_hex: iv.toString('hex'),
        auth_tag_hex: authTag.toString('hex'),
        ciphertext_hex: ciphertext.toString('hex'),
      },
    });

    this.dekStore.set(keySlotId, dek);
    this.slabStore.set(keySlotId, {
      keySlotId,
      iv,
      authTag,
      ciphertext,
      byteSize,
      ciphertextDigest,
    });

    return {
      keySlotId,
      byteSize,
      ciphertextDigest,
    };
  }

  /** Decrypt an active entry's payload using DEK[key_slot_id]. */
  decryptPayload(params: {
    memoryId: MemoryId;
    tenantId: string;
    keySlotId: string;
  }): CanonicalMap {
    const dek = this.dekStore.get(params.keySlotId);
    const slab = this.slabStore.get(params.keySlotId);
    if (!dek || !slab) {
      throw new Error(`DEK or ciphertext slab missing for key_slot_id "${params.keySlotId}"`);
    }
    const decipher = createDecipheriv('aes-256-gcm', dek, slab.iv);
    decipher.setAAD(Buffer.from(`${params.tenantId}:${params.memoryId}:${params.keySlotId}`, 'utf8'));
    decipher.setAuthTag(slab.authTag);
    const plaintext = Buffer.concat([decipher.update(slab.ciphertext), decipher.final()]).toString(
      'utf8'
    );
    return JSON.parse(plaintext) as CanonicalMap;
  }

  /** Irreversibly zero and delete DEK[key_slot_id] and reclaim ciphertext slab (INV-MEM-002). */
  shredAndReclaim(keySlotId: string): boolean {
    const dek = this.dekStore.get(keySlotId);
    let shredded = false;
    if (dek) {
      dek.fill(0);
      this.dekStore.delete(keySlotId);
      shredded = true;
    }
    const slab = this.slabStore.get(keySlotId);
    if (slab) {
      slab.ciphertext.fill(0);
      slab.iv.fill(0);
      slab.authTag.fill(0);
      this.slabStore.delete(keySlotId);
      shredded = true;
    }
    return shredded;
  }

  hasActiveDek(keySlotId: string): boolean {
    return this.dekStore.has(keySlotId);
  }

  hasCiphertextSlab(keySlotId: string): boolean {
    return this.slabStore.has(keySlotId);
  }
}

export function createSignedErasureAttestation(params: {
  erasedMemoryIds: readonly MemoryId[];
  keySlotIds: readonly string[];
  reason: ErasureReason;
  erasedAtTx: number;
  erasedAtNs: number;
  kernelPrincipal?: PrincipalId;
  kernelSigningOptions?: KernelSigningOptions;
}): ErasureAttestation {
  const kernelIdentity = createDefaultKernelIdentity();
  const kernelPrincipal = deepClone(params.kernelPrincipal ?? kernelIdentity.principal);

  const preDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'memory-trace',
    profile: 'OC-CANON-JSON-v1',
    value: {
      erased_memory_ids: [...params.erasedMemoryIds],
      key_slot_ids: [...params.keySlotIds],
      reason: params.reason,
      erased_at_tx: params.erasedAtTx,
      erased_at_ns: params.erasedAtNs,
    },
  });
  const attestationId = `erase-${preDigest.digest_hex.slice(0, 16)}`;

  const body: Omit<ErasureAttestation, 'attestation_digest' | 'kernel_signature'> = {
    attestation_id: attestationId,
    erased_memory_ids: [...params.erasedMemoryIds],
    key_slot_ids: [...params.keySlotIds],
    reason: params.reason,
    erased_at_tx: params.erasedAtTx,
    erased_at_ns: params.erasedAtNs,
    kernel_principal: kernelPrincipal,
  };

  const attestationDigest = computeErasureAttestationDigest(body);
  const kernelSignature = signKernelDigest(
    attestationDigest,
    kernelPrincipal,
    params.kernelSigningOptions
  );

  return {
    ...body,
    attestation_digest: attestationDigest,
    kernel_signature: kernelSignature,
  };
}
