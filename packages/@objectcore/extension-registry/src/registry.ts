import {
  ExtensionFamily_VARIANTS,
  type AdvanceHotSwapInput,
  type BeginHotSwapInput,
  type CheckCompatibilityInput,
  type CompatibilityMeetResult,
  type ContractExecutionContext,
  type DeprecateExtensionInput,
  type ExtensionBindingRecord,
  type ExtensionFamily,
  type ExtensionLifecycleReceipt,
  type ExtensionManifest,
  type ExtensionRegistrationReceipt,
  type ExtensionStatus,
  type GetHotSwapStateInput,
  type HotSwapPhase,
  type HotSwapState,
  type RegisterExtensionInput,
  type ResolveExtensionInput,
  type RollbackHotSwapInput,
} from '@objectcore/decision-contracts';
import type { ContentDigest } from '@objectcore/tcb-contracts';
import { contentDigestEquals } from '@objectcore/crypto-proofs';
import {
  assertValidExtensionFamily,
  authorizeExtensionCapability,
  GLOBAL_LATTICE_SCOPE,
  verifyAdmissionReceiptForHotSwap,
  verifyExtensionManifestAndSignature,
  verifyProofBundleForExtension,
} from './auth.js';
import {
  compareUtf16,
  computeHotSwapStateDigest,
  deepClone,
  isL0ExtensionId,
  isL0Target,
} from './canonical.js';
import {
  checkExtensionCompatibilityImpl,
  compareSemver,
  parseSemver,
  validateBidirectionalCodec,
} from './compatibility.js';
import {
  throwExtensionError,
  type ExtensionRegistry,
  type ExtensionRegistryEvent,
  type ExtensionRegistryOptions,
} from './types.js';

interface EpochRecord {
  epoch_id: number;
  status: ExtensionStatus;
  manifest: ExtensionManifest;
  manifest_digest: ContentDigest;
  receipt: ExtensionRegistrationReceipt;
}

interface ExtensionEntry {
  family: ExtensionFamily;
  extension_id: string;
  activeEpoch: number;
  nextEpoch: number;
  epochs: Map<number, EpochRecord>;
}

interface HotSwapRecord {
  state: HotSwapState;
  candidate_manifest_digest: ContentDigest;
}

/**
 * Instantiates the S14 Decoupled Extension Registry & 4-Phase Hot-Swap Coordinator
 * implementing OC-CTR-EXT-001 and OC-CTR-EXT-002 across all five OC-REG-* families.
 */
export function createExtensionRegistry(
  options?: ExtensionRegistryOptions
): ExtensionRegistry {
  const families = new Map<ExtensionFamily, Map<string, ExtensionEntry>>();
  for (const fam of ExtensionFamily_VARIANTS) {
    families.set(fam, new Map());
  }

  const hotSwaps = new Map<string, HotSwapRecord>();
  const events: ExtensionRegistryEvent[] = [];

  const emitEvent = (event: ExtensionRegistryEvent): void => {
    events.push(event);
    options?.onEvent?.(event);
  };

  const buildBindingRecord = (
    entry: ExtensionEntry,
    epochRecord: EpochRecord
  ): ExtensionBindingRecord => ({
    extension_id: entry.extension_id,
    family: entry.family,
    active_epoch: epochRecord.epoch_id,
    status: epochRecord.status,
    manifest: deepClone(epochRecord.manifest),
    manifest_digest: deepClone(epochRecord.manifest_digest),
  });

  const buildHotSwapState = (
    body: Omit<HotSwapState, 'state_digest'>
  ): HotSwapState => ({
    ...body,
    admission_receipt_digest: deepClone(body.admission_receipt_digest),
    state_digest: computeHotSwapStateDigest(body),
  });

  const performAtomicRollback = (
    swapRecord: HotSwapRecord
  ): HotSwapState => {
    const { state } = swapRecord;
    const familyMap = families.get(state.family);
    const entry = familyMap?.get(state.extension_id);
    if (!entry) {
      throwExtensionError(
        'E_EXT_SWAP_ROLLBACK_FAILED',
        `Extension "${state.extension_id}" missing during rollback`
      );
    }

    const oldEpochRec = entry.epochs.get(state.old_epoch);
    const newEpochRec = entry.epochs.get(state.new_epoch);
    if (!oldEpochRec || !newEpochRec) {
      throwExtensionError(
        'E_EXT_SWAP_ROLLBACK_FAILED',
        `Missing epoch records for swap "${state.swap_id}"`
      );
    }

    entry.activeEpoch = state.old_epoch;
    oldEpochRec.status = 'ACTIVE';
    if (newEpochRec.status !== 'REVOKED') {
      newEpochRec.status = 'DEPRECATED';
    }

    const updated = buildHotSwapState({
      swap_id: state.swap_id,
      family: state.family,
      extension_id: state.extension_id,
      target_layer: state.target_layer,
      target_ring: state.target_ring,
      old_epoch: state.old_epoch,
      new_epoch: state.new_epoch,
      phase: 'ROLLED_BACK',
      in_flight_old_epoch: 0,
      drain_deadline_utc_ms: state.drain_deadline_utc_ms,
      admission_receipt_digest: state.admission_receipt_digest,
    });
    swapRecord.state = updated;

    emitEvent({
      event_id: 'OC-EVT-EXT-HOTSWAP-ROLLED-BACK',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(updated),
    });

    return deepClone(updated);
  };

  return {
    RegisterExtension(
      input: RegisterExtensionInput,
      ctx?: ContractExecutionContext
    ): ExtensionRegistrationReceipt {
      if (!input || typeof input !== 'object' || !input.manifest || typeof input.manifest !== 'object') {
        throwExtensionError('E_EXT_INVALID_MANIFEST', 'RegisterExtensionInput must include manifest');
      }

      const { manifest } = input;
      if (isL0Target(manifest.target_layer, manifest.target_ring) || isL0ExtensionId(manifest.extension_id)) {
        throwExtensionError(
          'E_EXT_L0_IMMUTABLE_REJECTED',
          `Cannot register L0 immutable extension "${manifest.extension_id}"`
        );
      }

      assertValidExtensionFamily(manifest.family);

      authorizeExtensionCapability({
        capTokenChain: input.cap_token_chain,
        requiredAction: 'OC-CAP-EXT-REGISTER',
        requiredLatticeScope: manifest.lattice_scope,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
        options,
      });

      verifyExtensionManifestAndSignature({
        manifest,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowUtcMs: input.now_utc_ms,
        ctx,
      });

      if (manifest.additive_only_verified !== true || manifest.unknown_preservation !== true) {
        throwExtensionError(
          'E_EXT_COMPATIBILITY_INCOMPATIBLE',
          `Extension "${manifest.extension_id}" must satisfy additive_only_verified and unknown_preservation`
        );
      }

      const familyMap = families.get(manifest.family)!;
      const existingEntry = familyMap.get(manifest.extension_id);

      // Idempotent-with-key: identical manifest_digest already registered under (family, extension_id)
      if (existingEntry) {
        for (const rec of existingEntry.epochs.values()) {
          if (contentDigestEquals(rec.manifest_digest, manifest.manifest_digest)) {
            return deepClone(rec.receipt);
          }
        }
      }

      const nextSemver = parseSemver(manifest.semver);
      if (existingEntry) {
        const currentLatest = existingEntry.epochs.get(existingEntry.nextEpoch - 1)!;
        const prevSemver = parseSemver(currentLatest.manifest.semver);
        if (compareSemver(nextSemver, prevSemver) < 0) {
          throwExtensionError(
            'E_EXT_COMPATIBILITY_INCOMPATIBLE',
            `Extension "${manifest.extension_id}" semver "${manifest.semver}" regresses below "${currentLatest.manifest.semver}"`
          );
        }
        if (nextSemver.major > prevSemver.major) {
          validateBidirectionalCodec(manifest.codec_descriptor, [
            [prevSemver.major, nextSemver.major],
          ]);
        }
      } else if (manifest.codec_descriptor !== null) {
        validateBidirectionalCodec(manifest.codec_descriptor, []);
      }

      const configuredHostSemver = options?.hostContractSemvers?.[manifest.host_contract_id];
      if (configuredHostSemver !== undefined || options?.capabilityCeiling !== undefined) {
        const prevMajor = existingEntry
          ? parseSemver(existingEntry.epochs.get(existingEntry.nextEpoch - 1)!.manifest.semver).major
          : nextSemver.major;
        checkExtensionCompatibilityImpl({
          manifest,
          host_contract_semver: configuredHostSemver ?? manifest.min_host_contract_semver,
          previous_major_version: prevMajor,
          capability_ceiling: options?.capabilityCeiling
            ? [...options.capabilityCeiling]
            : [...manifest.declared_capabilities],
        });
      }

      const proofBundleDigest = verifyProofBundleForExtension({
        bundle: input.proof_bundle,
        expectedArtifactDigest: manifest.artifact_digest,
        expectedLatticeScope: manifest.lattice_scope,
        requiredProofKinds: input.required_proof_kinds,
        trustedVerifiers: input.trusted_verifiers,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        capTokenChain: input.cap_token_chain,
        ctx,
        options,
      });

      const clonedManifest = deepClone(manifest);
      const clonedDigest = deepClone(manifest.manifest_digest);
      const epochId = existingEntry ? existingEntry.nextEpoch : 1;

      const receipt: ExtensionRegistrationReceipt = {
        extension_id: manifest.extension_id,
        family: manifest.family,
        semver: manifest.semver,
        epoch_id: epochId,
        manifest_digest: clonedDigest,
        proof_bundle_digest: deepClone(proofBundleDigest),
        registered_at_tx: input.now_tx,
      };

      const epochRecord: EpochRecord = {
        epoch_id: epochId,
        status: 'ACTIVE',
        manifest: clonedManifest,
        manifest_digest: clonedDigest,
        receipt,
      };

      if (existingEntry) {
        const prevActive = existingEntry.epochs.get(existingEntry.activeEpoch);
        if (prevActive && prevActive.status === 'ACTIVE') {
          prevActive.status = 'DEPRECATED';
        }
        existingEntry.epochs.set(epochId, epochRecord);
        existingEntry.activeEpoch = epochId;
        existingEntry.nextEpoch = epochId + 1;
      } else {
        const entry: ExtensionEntry = {
          family: manifest.family,
          extension_id: manifest.extension_id,
          activeEpoch: epochId,
          nextEpoch: epochId + 1,
          epochs: new Map([[epochId, epochRecord]]),
        };
        familyMap.set(manifest.extension_id, entry);
      }

      emitEvent({
        event_id: 'OC-EVT-EXT-REGISTERED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(receipt),
      });

      return deepClone(receipt);
    },

    CheckExtensionCompatibility(
      input: CheckCompatibilityInput,
      _ctx?: ContractExecutionContext
    ): CompatibilityMeetResult {
      return checkExtensionCompatibilityImpl(input);
    },

    ResolveActiveExtension(
      input: ResolveExtensionInput,
      ctx?: ContractExecutionContext
    ): ExtensionBindingRecord {
      assertValidExtensionFamily(input.family);

      authorizeExtensionCapability({
        capTokenChain: input.cap_token_chain,
        requiredAction: 'OC-CAP-EXT-READ',
        requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
        options,
      });

      const entry = families.get(input.family)?.get(input.extension_id);
      if (!entry) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Extension "${input.extension_id}" not found in family "${input.family}"`
        );
      }

      const targetEpoch = input.requested_epoch ?? entry.activeEpoch;
      const epochRecord = entry.epochs.get(targetEpoch);
      if (!epochRecord) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Epoch ${targetEpoch} not found for "${input.extension_id}" in "${input.family}"`
        );
      }

      return buildBindingRecord(entry, epochRecord);
    },

    DeprecateExtension(
      input: DeprecateExtensionInput,
      ctx?: ContractExecutionContext
    ): ExtensionLifecycleReceipt {
      if (isL0ExtensionId(input.extension_id)) {
        throwExtensionError(
          'E_EXT_L0_IMMUTABLE_REJECTED',
          `Cannot deprecate L0 immutable component "${input.extension_id}"`
        );
      }

      assertValidExtensionFamily(input.family);

      const entry = families.get(input.family)?.get(input.extension_id);
      const epochRecord = entry?.epochs.get(input.epoch_id);
      if (
        epochRecord &&
        isL0Target(epochRecord.manifest.target_layer, epochRecord.manifest.target_ring)
      ) {
        throwExtensionError(
          'E_EXT_L0_IMMUTABLE_REJECTED',
          `Cannot deprecate L0 immutable extension "${input.extension_id}"`
        );
      }

      authorizeExtensionCapability({
        capTokenChain: input.cap_token_chain,
        requiredAction: 'OC-CAP-EXT-GOVERN',
        requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
        options,
      });

      if (!entry || !epochRecord) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Extension "${input.extension_id}" epoch ${input.epoch_id} not found in "${input.family}"`
        );
      }

      const normalizedReason = (input.reason_code ?? '').toUpperCase();
      const targetStatus: ExtensionStatus =
        normalizedReason.includes('REVOKE') ? 'REVOKED' : 'DEPRECATED';

      if (epochRecord.status === targetStatus) {
        return {
          extension_id: entry.extension_id,
          family: entry.family,
          epoch_id: epochRecord.epoch_id,
          new_status: epochRecord.status,
          updated_at_tx: input.now_tx,
        };
      }

      epochRecord.status = targetStatus;

      const receipt: ExtensionLifecycleReceipt = {
        extension_id: entry.extension_id,
        family: entry.family,
        epoch_id: epochRecord.epoch_id,
        new_status: targetStatus,
        updated_at_tx: input.now_tx,
      };

      emitEvent({
        event_id: 'OC-EVT-EXT-DEPRECATED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(receipt),
      });

      return receipt;
    },

    BeginEpochHotSwap(
      input: BeginHotSwapInput,
      ctx?: ContractExecutionContext
    ): HotSwapState {
      if (!input || typeof input !== 'object' || !input.candidate_manifest) {
        throwExtensionError(
          'E_EXT_INVALID_PHASE_TRANSITION',
          'BeginHotSwapInput must include candidate_manifest'
        );
      }

      const { candidate_manifest } = input;
      if (
        isL0Target(candidate_manifest.target_layer, candidate_manifest.target_ring) ||
        isL0ExtensionId(input.extension_id) ||
        isL0ExtensionId(candidate_manifest.extension_id)
      ) {
        throwExtensionError(
          'E_EXT_L0_HOTSWAP_FORBIDDEN',
          `Hot-swap is unconditionally forbidden for L0 target "${input.extension_id}"`
        );
      }

      assertValidExtensionFamily(input.family);

      authorizeExtensionCapability({
        capTokenChain: input.cap_token_chain,
        requiredAction: 'OC-CAP-EXT-HOTSWAP',
        requiredLatticeScope: candidate_manifest.lattice_scope,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
        options,
      });

      const existingSwap = hotSwaps.get(input.swap_id);
      if (existingSwap) {
        if (
          existingSwap.state.family === input.family &&
          existingSwap.state.extension_id === input.extension_id &&
          contentDigestEquals(
            existingSwap.candidate_manifest_digest,
            candidate_manifest.manifest_digest
          )
        ) {
          return deepClone(existingSwap.state);
        }
        throwExtensionError(
          'E_EXT_INVALID_PHASE_TRANSITION',
          `Hot-swap "${input.swap_id}" already exists with conflicting parameters`
        );
      }

      const familyMap = families.get(input.family)!;
      const entry = familyMap.get(input.extension_id);
      if (!entry) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Cannot hot-swap unregistered extension "${input.extension_id}" in "${input.family}"`
        );
      }

      const oldEpochRecord = entry.epochs.get(entry.activeEpoch);
      if (!oldEpochRecord) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Active epoch ${entry.activeEpoch} missing for "${input.extension_id}"`
        );
      }
      if (isL0Target(oldEpochRecord.manifest.target_layer, oldEpochRecord.manifest.target_ring)) {
        throwExtensionError(
          'E_EXT_L0_HOTSWAP_FORBIDDEN',
          `Cannot hot-swap L0 immutable extension "${input.extension_id}"`
        );
      }

      if (
        candidate_manifest.family !== input.family ||
        candidate_manifest.extension_id !== input.extension_id
      ) {
        throwExtensionError(
          'E_EXT_INVALID_PHASE_TRANSITION',
          'candidate_manifest family/extension_id does not match BeginHotSwapInput'
        );
      }

      try {
        verifyExtensionManifestAndSignature({
          manifest: candidate_manifest,
          rootKeySet: input.root_key_set,
          revocationFrontier: input.revocation_frontier,
          nowUtcMs: input.now_utc_ms,
          ctx,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwExtensionError('E_EXT_PROOF_BUNDLE_INVALID', msg);
      }

      const admissionReceiptDigest = verifyAdmissionReceiptForHotSwap({
        decision: input.admission_decision,
        candidateManifest: candidate_manifest,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowUtcMs: input.now_utc_ms,
        ctx,
        options,
      });

      verifyProofBundleForExtension({
        bundle: input.proof_bundle,
        expectedArtifactDigest: candidate_manifest.artifact_digest,
        expectedLatticeScope: candidate_manifest.lattice_scope,
        requiredProofKinds: [],
        trustedVerifiers: input.trusted_verifiers,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        capTokenChain: input.cap_token_chain,
        ctx,
        options,
      });

      if (input.shadow_health_passed !== true) {
        throwExtensionError(
          'E_EXT_SHADOW_WARMUP_FAILED',
          `Shadow warmup health check failed for "${input.extension_id}"`,
          true
        );
      }

      if (!Number.isFinite(input.drain_timeout_ms) || input.drain_timeout_ms < 0) {
        throwExtensionError(
          'E_EXT_INVALID_PHASE_TRANSITION',
          `Invalid drain_timeout_ms: ${String(input.drain_timeout_ms)}`
        );
      }

      const newEpoch = entry.nextEpoch;
      entry.nextEpoch = newEpoch + 1;

      const clonedCandidate = deepClone(candidate_manifest);
      const clonedCandidateDigest = deepClone(candidate_manifest.manifest_digest);

      entry.epochs.set(newEpoch, {
        epoch_id: newEpoch,
        status: 'REGISTERED',
        manifest: clonedCandidate,
        manifest_digest: clonedCandidateDigest,
        receipt: {
          extension_id: entry.extension_id,
          family: entry.family,
          semver: clonedCandidate.semver,
          epoch_id: newEpoch,
          manifest_digest: clonedCandidateDigest,
          proof_bundle_digest: deepClone(input.proof_bundle.bundle_digest),
          registered_at_tx: input.now_tx,
        },
      });

      const state = buildHotSwapState({
        swap_id: input.swap_id,
        family: input.family,
        extension_id: input.extension_id,
        target_layer: candidate_manifest.target_layer,
        target_ring: candidate_manifest.target_ring,
        old_epoch: oldEpochRecord.epoch_id,
        new_epoch: newEpoch,
        phase: 'PHASE_1_PREPARE_SHADOW',
        in_flight_old_epoch: 0,
        drain_deadline_utc_ms: input.now_utc_ms + input.drain_timeout_ms,
        admission_receipt_digest: admissionReceiptDigest,
      });

      hotSwaps.set(input.swap_id, {
        state,
        candidate_manifest_digest: clonedCandidateDigest,
      });

      emitEvent({
        event_id: 'OC-EVT-EXT-HOTSWAP-STARTED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(state),
      });

      return deepClone(state);
    },

    AdvanceHotSwapPhase(
      input: AdvanceHotSwapInput,
      ctx?: ContractExecutionContext
    ): HotSwapState {
      const swapRecord = hotSwaps.get(input.swap_id);
      if (!swapRecord) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Hot-swap "${input.swap_id}" not found`
        );
      }

      const { state } = swapRecord;
      if (isL0Target(state.target_layer, state.target_ring) || isL0ExtensionId(state.extension_id)) {
        throwExtensionError(
          'E_EXT_L0_HOTSWAP_FORBIDDEN',
          `Hot-swap phase transition forbidden for L0 target "${state.extension_id}"`
        );
      }

      authorizeExtensionCapability({
        capTokenChain: input.cap_token_chain,
        requiredAction: 'OC-CAP-EXT-HOTSWAP',
        requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
        options,
      });

      if (state.phase !== input.expected_phase) {
        throwExtensionError(
          'E_EXT_INVALID_PHASE_TRANSITION',
          `Expected HotSwapPhase "${input.expected_phase}" but current phase is "${state.phase}"`
        );
      }

      if (
        !Number.isInteger(input.observed_in_flight_old_epoch) ||
        input.observed_in_flight_old_epoch < 0
      ) {
        throwExtensionError(
          'E_EXT_INVALID_PHASE_TRANSITION',
          `observed_in_flight_old_epoch must be a non-negative integer, got ${String(input.observed_in_flight_old_epoch)}`
        );
      }

      const entry = families.get(state.family)?.get(state.extension_id);
      if (!entry) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Extension "${state.extension_id}" not found for swap "${state.swap_id}"`
        );
      }
      const oldEpochRec = entry.epochs.get(state.old_epoch);
      const newEpochRec = entry.epochs.get(state.new_epoch);
      if (!oldEpochRec || !newEpochRec) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Epoch records missing for swap "${state.swap_id}"`
        );
      }

      let nextPhase: HotSwapPhase;
      switch (state.phase) {
        case 'PHASE_1_PREPARE_SHADOW': {
          nextPhase = 'PHASE_2_DUAL_EPOCH_DRAIN';
          oldEpochRec.status = 'DRAINING';
          break;
        }
        case 'PHASE_2_DUAL_EPOCH_DRAIN': {
          if (input.now_utc_ms > state.drain_deadline_utc_ms) {
            performAtomicRollback(swapRecord);
            throwExtensionError(
              'E_EXT_DRAIN_TIMEOUT',
              `Hot-swap "${state.swap_id}" exceeded drain_deadline_utc_ms (${state.drain_deadline_utc_ms}) at ${input.now_utc_ms}; rolled back to epoch ${state.old_epoch}`
            );
          }
          if (input.observed_in_flight_old_epoch > 0) {
            swapRecord.state = buildHotSwapState({
              ...state,
              in_flight_old_epoch: input.observed_in_flight_old_epoch,
            });
            throwExtensionError(
              'E_EXT_INVALID_PHASE_TRANSITION',
              `Zero-tearing drain barrier active: observed_in_flight_old_epoch=${input.observed_in_flight_old_epoch} > 0`
            );
          }
          nextPhase = 'PHASE_3_ATOMIC_CUTOVER';
          entry.activeEpoch = state.new_epoch;
          newEpochRec.status = 'ACTIVE';
          oldEpochRec.status = 'DRAINING';
          break;
        }
        case 'PHASE_3_ATOMIC_CUTOVER': {
          nextPhase = 'PHASE_4_RETIRE_OLD';
          oldEpochRec.status = 'DEPRECATED';
          break;
        }
        case 'PHASE_4_RETIRE_OLD':
        case 'ROLLED_BACK': {
          throwExtensionError(
            'E_EXT_INVALID_PHASE_TRANSITION',
            `Hot-swap "${state.swap_id}" is already in terminal phase "${state.phase}"`
          );
        }
      }

      const updated = buildHotSwapState({
        swap_id: state.swap_id,
        family: state.family,
        extension_id: state.extension_id,
        target_layer: state.target_layer,
        target_ring: state.target_ring,
        old_epoch: state.old_epoch,
        new_epoch: state.new_epoch,
        phase: nextPhase,
        in_flight_old_epoch: input.observed_in_flight_old_epoch,
        drain_deadline_utc_ms: state.drain_deadline_utc_ms,
        admission_receipt_digest: state.admission_receipt_digest,
      });
      swapRecord.state = updated;

      emitEvent({
        event_id: 'OC-EVT-EXT-HOTSWAP-PHASE-ADVANCED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(updated),
      });

      return deepClone(updated);
    },

    RollbackHotSwap(
      input: RollbackHotSwapInput,
      ctx?: ContractExecutionContext
    ): HotSwapState {
      authorizeExtensionCapability({
        capTokenChain: input.cap_token_chain,
        requiredAction: 'OC-CAP-EXT-HOTSWAP',
        requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
        options,
      });

      const swapRecord = hotSwaps.get(input.swap_id);
      if (!swapRecord) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Hot-swap "${input.swap_id}" not found`
        );
      }

      if (
        isL0Target(swapRecord.state.target_layer, swapRecord.state.target_ring) ||
        isL0ExtensionId(swapRecord.state.extension_id)
      ) {
        throwExtensionError(
          'E_EXT_L0_HOTSWAP_FORBIDDEN',
          `Hot-swap rollback forbidden for L0 target "${swapRecord.state.extension_id}"`
        );
      }

      if (swapRecord.state.phase === 'PHASE_4_RETIRE_OLD') {
        throwExtensionError(
          'E_EXT_SWAP_ROLLBACK_FAILED',
          `Hot-swap "${input.swap_id}" already completed PHASE_4_RETIRE_OLD; old_epoch is retired`
        );
      }

      if (swapRecord.state.phase === 'ROLLED_BACK') {
        return deepClone(swapRecord.state);
      }

      return performAtomicRollback(swapRecord);
    },

    GetHotSwapState(
      input: GetHotSwapStateInput,
      ctx?: ContractExecutionContext
    ): HotSwapState {
      authorizeExtensionCapability({
        capTokenChain: input.cap_token_chain,
        requiredAction: 'OC-CAP-EXT-READ',
        requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
        options,
      });

      const swapRecord = hotSwaps.get(input.swap_id);
      if (!swapRecord) {
        throwExtensionError(
          'E_EXT_EXTENSION_NOT_FOUND',
          `Hot-swap "${input.swap_id}" not found`
        );
      }

      return deepClone(swapRecord.state);
    },

    GetHotSwapStatus(
      input: GetHotSwapStateInput,
      ctx?: ContractExecutionContext
    ): HotSwapState {
      return this.GetHotSwapState(input, ctx);
    },

    getEvents(): readonly ExtensionRegistryEvent[] {
      return deepClone(events);
    },

    listFamilyExtensions(family: ExtensionFamily): readonly ExtensionBindingRecord[] {
      assertValidExtensionFamily(family);
      const familyMap = families.get(family)!;
      const ids = [...familyMap.keys()].sort(compareUtf16);
      const result: ExtensionBindingRecord[] = [];
      for (const id of ids) {
        const entry = familyMap.get(id)!;
        const active = entry.epochs.get(entry.activeEpoch);
        if (active) {
          result.push(buildBindingRecord(entry, active));
        }
      }
      return result;
    },

    listAllExtensions(): Record<ExtensionFamily, readonly ExtensionBindingRecord[]> {
      return {
        'OC-REG-DXP-ADAPTER': this.listFamilyExtensions('OC-REG-DXP-ADAPTER'),
        'OC-REG-SURFACE-COMPILER': this.listFamilyExtensions('OC-REG-SURFACE-COMPILER'),
        'OC-REG-PROOF-RULE': this.listFamilyExtensions('OC-REG-PROOF-RULE'),
        'OC-REG-CAUSAL-EVAL': this.listFamilyExtensions('OC-REG-CAUSAL-EVAL'),
        'OC-REG-PROTOCOL-TRANSPORT': this.listFamilyExtensions('OC-REG-PROTOCOL-TRANSPORT'),
      };
    },
  };
}
