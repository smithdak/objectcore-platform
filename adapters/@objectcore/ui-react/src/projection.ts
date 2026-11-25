import type {
  SemanticLandmarkNode,
} from '@objectcore/decision-contracts';
import { computeHumanExperienceDigest, toCanonicalAst } from '@objectcore/dual-compiler';
import { compareUtf16, deepClone } from '@objectcore/extension-registry';
import type {
  ClaimDisclosureNode,
  ExperienceComponentNode,
  HumanAffordanceSpec,
  HumanExperienceIR,
  ReactHydrationIslandSpec,
  ReactRenderRequest,
  ReactServerProjectionDescriptor,
  ReactSlotBindingEntry,
  ReactSlotBindingMap,
} from '@objectcore/protocol-contracts';
import { assertValidContentDigest } from '@objectcore/tcb-kernel';
import {
  cloneAndFreeze,
  computeCanonicalIrBundleDigestHex,
  computeRegistryDigestHex,
  isPlainObject,
  normalizeIrVersion,
  normalizePreservedExtensions,
  sortSlotBindingsCanonical,
} from './canonical.js';
import {
  throwReactUiError,
  type ProjectedReactServerTree,
  type ReactA11yPreservationSnapshot,
  type ReactProjectedNodeDescriptor,
  type StoredReactRegistry,
} from './types.js';

const VALID_A11Y_ROLE_REGEX = /^[A-Za-z][A-Za-z0-9_-]*$/;
const VALID_LANDMARK_ROLES = new Set<string>([
  'BANNER',
  'NAVIGATION',
  'MAIN',
  'COMPLEMENTARY',
  'CONTENTINFO',
  'REGION',
  'INTERACTIVE',
]);
const PRESENTATION_ROLES = new Set<string>(['none', 'presentation']);

/** Validates and normalizes a ReactSlotBindingMap into an immutable StoredReactRegistry. */
export function validateAndNormalizeBindingMap(
  input: ReactSlotBindingMap
): StoredReactRegistry {
  if (!isPlainObject(input)) {
    throwReactUiError(
      'E_PLAT_REACT_UNREGISTERED_SLOT',
      'ReactSlotBindingMap must be a plain object.'
    );
  }
  if (typeof input.registry_id !== 'string' || input.registry_id.trim().length === 0) {
    throwReactUiError(
      'E_PLAT_REACT_UNREGISTERED_SLOT',
      'ReactSlotBindingMap.registry_id must be a non-empty string.'
    );
  }
  if (typeof input.ir_version !== 'string' || input.ir_version.trim().length === 0) {
    throwReactUiError(
      'E_PLAT_REACT_UNREGISTERED_SLOT',
      'ReactSlotBindingMap.ir_version must be a non-empty string.'
    );
  }
  const parsedVersion = normalizeIrVersion(input.ir_version);
  if (!parsedVersion) {
    throwReactUiError(
      'E_PLAT_REACT_UNREGISTERED_SLOT',
      `Invalid ReactSlotBindingMap.ir_version "${input.ir_version}".`
    );
  }
  if (!Array.isArray(input.bindings)) {
    throwReactUiError(
      'E_PLAT_REACT_UNREGISTERED_SLOT',
      'ReactSlotBindingMap.bindings must be an array.'
    );
  }

  const byIntent = new Map<string, ReactSlotBindingEntry>();
  for (let i = 0; i < input.bindings.length; i++) {
    const raw = input.bindings[i];
    if (!isPlainObject(raw)) {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        `bindings[${i}] must be a plain object.`
      );
    }
    if (
      typeof raw.component_intent !== 'string' ||
      raw.component_intent.trim().length === 0
    ) {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        `bindings[${i}].component_intent must be a non-empty string.`
      );
    }
    const intent = raw.component_intent.trim();
    if (byIntent.has(intent)) {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        `Duplicate slot binding for component_intent "${intent}".`
      );
    }
    if (
      typeof raw.react_module_ref !== 'string' ||
      raw.react_module_ref.trim().length === 0
    ) {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        `bindings[${i}].react_module_ref must be a non-empty string for "${intent}".`
      );
    }
    if (typeof raw.is_client_island !== 'boolean') {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        `bindings[${i}].is_client_island must be a boolean for "${intent}".`
      );
    }
    if (
      typeof raw.a11y_role !== 'string' ||
      !VALID_A11Y_ROLE_REGEX.test(raw.a11y_role.trim())
    ) {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        `bindings[${i}].a11y_role must be a valid non-empty ARIA role for "${intent}".`
      );
    }

    const normalizedEntry: ReactSlotBindingEntry = cloneAndFreeze({
      component_intent: intent,
      react_module_ref: raw.react_module_ref.trim(),
      is_client_island: raw.is_client_island,
      a11y_role: raw.a11y_role.trim(),
    });
    byIntent.set(intent, normalizedEntry);
  }

  const normalizedExt = normalizePreservedExtensions(input._preservedExtensions);
  const normalizedMap: ReactSlotBindingMap = cloneAndFreeze({
    registry_id: input.registry_id.trim(),
    ir_version: input.ir_version.trim(),
    bindings: sortSlotBindingsCanonical(input.bindings),
    ...(normalizedExt ? { _preservedExtensions: normalizedExt } : {}),
  });

  const digestHex = computeRegistryDigestHex(normalizedMap);
  return {
    bindingMap: normalizedMap,
    byIntent,
    digestHex,
    parsedVersion,
  };
}

function validateHumanExperienceIrStructure(
  humanIr: HumanExperienceIR,
  registry: StoredReactRegistry,
  supportedMajorVersions: readonly number[],
  verifyHumanIrDigest: boolean
): void {
  if (!supportedMajorVersions.includes(registry.parsedVersion.major)) {
    throwReactUiError(
      'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
      `Bound registry "${registry.bindingMap.registry_id}" targets unsupported IR version "${registry.parsedVersion.raw}".`
    );
  }

  if (!isPlainObject(humanIr)) {
    throwReactUiError(
      'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
      'HumanExperienceIR must be a plain object.'
    );
  }

  // Check optional explicit version markers on HumanExperienceIR or _preservedExtensions
  const rawRecord = humanIr as unknown as Record<string, unknown>;
  const ext = isPlainObject(humanIr._preservedExtensions)
    ? humanIr._preservedExtensions
    : undefined;
  const candidateVersions: unknown[] = [
    rawRecord.ir_version,
    rawRecord.schema_version,
    ext?.ir_version,
    ext?.schema_version,
    ext?.schema_urn,
  ];
  for (const candidate of candidateVersions) {
    if (candidate === undefined) continue;
    const parsed = normalizeIrVersion(candidate);
    if (!parsed || !supportedMajorVersions.includes(parsed.major)) {
      throwReactUiError(
        'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
        `Unsupported HumanExperienceIR schema version "${String(candidate)}".`
      );
    }
    if (parsed.major !== registry.parsedVersion.major) {
      throwReactUiError(
        'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
        `HumanExperienceIR major version ${parsed.major} does not match registry ir_version "${registry.parsedVersion.raw}".`
      );
    }
  }

  if (
    typeof humanIr.experience_id !== 'string' ||
    humanIr.experience_id.trim().length === 0 ||
    !isPlainObject(humanIr.tx_commit_hash) ||
    !isPlainObject(humanIr.target_coord) ||
    !Array.isArray(humanIr.layout_tree) ||
    !Array.isArray(humanIr.interactive_affordances) ||
    !Array.isArray(humanIr.claim_disclosures) ||
    !isPlainObject(humanIr.verifiable_ir) ||
    !Array.isArray(humanIr.verifiable_ir.landmarks)
  ) {
    throwReactUiError(
      'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
      'Supplied HumanExperienceIR does not conform to OC-SCHEMA-SURF-HumanExperienceIR@v1.0.'
    );
  }

  try {
    assertValidContentDigest(humanIr.tx_commit_hash, 'E_PLAT_REACT_IR_VERSION_UNSUPPORTED');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwReactUiError(
      'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
      `Invalid HumanExperienceIR.tx_commit_hash: ${msg}`
    );
  }

  for (const axis of ['brand', 'region', 'locale', 'channel'] as const) {
    const val = (humanIr.target_coord as unknown as Record<string, unknown>)[axis];
    if (typeof val !== 'string' || val.trim().length === 0) {
      throwReactUiError(
        'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
        `HumanExperienceIR.target_coord.${axis} must be a non-empty string.`
      );
    }
  }

  try {
    assertValidContentDigest(humanIr.human_ir_digest, 'E_PLAT_REACT_IR_VERSION_UNSUPPORTED');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwReactUiError(
      'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
      `Invalid HumanExperienceIR.human_ir_digest: ${msg}`
    );
  }

  if (verifyHumanIrDigest) {
    const expected = computeHumanExperienceDigest(humanIr);
    if (
      expected.alg !== humanIr.human_ir_digest.alg ||
      expected.domain !== humanIr.human_ir_digest.domain ||
      expected.digest_hex !== humanIr.human_ir_digest.digest_hex
    ) {
      throwReactUiError(
        'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
        `HumanExperienceIR.human_ir_digest mismatch: expected ${expected.digest_hex}, got ${humanIr.human_ir_digest.digest_hex}.`
      );
    }
  }
}

function validateLandmarks(landmarks: readonly SemanticLandmarkNode[]): void {
  for (let i = 0; i < landmarks.length; i++) {
    const lm = landmarks[i];
    if (!isPlainObject(lm)) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `verifiable_ir.landmarks[${i}] must be a plain object.`
      );
    }
    if (typeof lm.landmark_role !== 'string' || !VALID_LANDMARK_ROLES.has(lm.landmark_role)) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `Landmark "${String(lm.node_id)}" has invalid landmark_role "${String(lm.landmark_role)}".`
      );
    }
    if (typeof lm.accessible_name !== 'string' || lm.accessible_name.trim().length === 0) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `Landmark "${String(lm.node_id)}" dropped mandatory accessible_name.`
      );
    }
  }
}

function validateAffordances(affordances: readonly HumanAffordanceSpec[]): void {
  for (let i = 0; i < affordances.length; i++) {
    const aff = affordances[i];
    if (!isPlainObject(aff)) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `interactive_affordances[${i}] must be a plain object.`
      );
    }
    if (typeof aff.aria_role !== 'string' || !VALID_A11Y_ROLE_REGEX.test(aff.aria_role.trim())) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `Affordance "${String(aff.affordance_id)}" dropped mandatory aria_role.`
      );
    }
    if (
      typeof aff.accessible_label !== 'string' ||
      aff.accessible_label.trim().length === 0
    ) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `Affordance "${String(aff.affordance_id)}" dropped mandatory accessible_label.`
      );
    }
    if (
      typeof aff.focus_tab_index !== 'number' ||
      !Number.isInteger(aff.focus_tab_index) ||
      aff.focus_tab_index < -1
    ) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `Affordance "${String(aff.affordance_id)}" has invalid focus_tab_index.`
      );
    }
  }
}

function normalizeAriaAttributeValue(
  key: string,
  rawVal: unknown,
  componentId: string
): string | number | boolean {
  if (rawVal === null || rawVal === undefined) {
    throwReactUiError(
      'E_PLAT_REACT_A11Y_ATTR_DROPPED',
      `Component "${componentId}" dropped mandatory ARIA attribute "${key}".`
    );
  }
  if (typeof rawVal === 'string') {
    const trimmed = rawVal.trim();
    if (trimmed.length === 0) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `Component "${componentId}" has empty ARIA attribute "${key}".`
      );
    }
    return trimmed;
  }
  if (typeof rawVal === 'number') {
    if (!Number.isFinite(rawVal)) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `Component "${componentId}" has non-finite ARIA attribute "${key}".`
      );
    }
    return rawVal;
  }
  if (typeof rawVal === 'boolean') {
    return rawVal;
  }
  throwReactUiError(
    'E_PLAT_REACT_A11Y_ATTR_DROPPED',
    `Component "${componentId}" has unsupported value type for ARIA attribute "${key}".`
  );
}

function extractAndVerifyNodeAriaAttributes(params: {
  node: ExperienceComponentNode;
  binding: ReactSlotBindingEntry;
  attachedAffordances: readonly HumanAffordanceSpec[];
  attachedLandmark?: SemanticLandmarkNode;
}): Record<string, string | number | boolean> {
  const { node, binding, attachedAffordances, attachedLandmark } = params;
  const props = isPlainObject(node.props) ? node.props : {};
  const sourceAria: Record<string, string | number | boolean> = {};

  const collectFromBag = (bag: Record<string, unknown>, nestedBag: boolean): void => {
    for (const rawKey of Object.keys(bag).sort(compareUtf16)) {
      const val = bag[rawKey];
      const lowerKey = rawKey.toLowerCase();

      if (lowerKey.startsWith('aria-') || lowerKey.startsWith('aria_')) {
        const canonicalKey = `aria-${lowerKey.slice(5).replace(/_/g, '-')}`;
        if (canonicalKey === 'aria-role') {
          const normalizedRole = String(
            normalizeAriaAttributeValue(rawKey, val, node.component_id)
          );
          sourceAria['role'] = normalizedRole;
        } else {
          sourceAria[canonicalKey] = normalizeAriaAttributeValue(
            canonicalKey,
            val,
            node.component_id
          );
        }
        continue;
      }

      if (lowerKey === 'role' || lowerKey === 'a11y_role') {
        const normalizedRole = String(
          normalizeAriaAttributeValue(rawKey, val, node.component_id)
        );
        sourceAria['role'] = normalizedRole;
        continue;
      }

      if (lowerKey === 'tabindex' || lowerKey === 'tab_index') {
        const numVal = normalizeAriaAttributeValue('tabIndex', val, node.component_id);
        if (typeof numVal !== 'number' || !Number.isInteger(numVal) || numVal < -1) {
          throwReactUiError(
            'E_PLAT_REACT_A11Y_ATTR_DROPPED',
            `Component "${node.component_id}" has invalid tabIndex.`
          );
        }
        sourceAria['tabIndex'] = numVal;
        continue;
      }

      if (nestedBag && lowerKey === 'label') {
        sourceAria['aria-label'] = normalizeAriaAttributeValue(
          'aria-label',
          val,
          node.component_id
        );
        continue;
      }

      if (lowerKey === 'alt') {
        if (val === null || val === undefined) {
          throwReactUiError(
            'E_PLAT_REACT_A11Y_ATTR_DROPPED',
            `Component "${node.component_id}" dropped mandatory alt attribute.`
          );
        }
        if (typeof val !== 'string') {
          throwReactUiError(
            'E_PLAT_REACT_A11Y_ATTR_DROPPED',
            `Component "${node.component_id}" alt attribute must be a string.`
          );
        }
        sourceAria['alt'] = val;
      }
    }
  };

  collectFromBag(props, false);
  if (isPlainObject(props.aria)) {
    collectFromBag(props.aria, true);
  }
  if (isPlainObject(props.a11y)) {
    collectFromBag(props.a11y, true);
  }

  const bindingRoleLower = binding.a11y_role.toLowerCase();
  const hasExplicitNonPresentationalRole =
    typeof sourceAria.role === 'string' &&
    !PRESENTATION_ROLES.has(sourceAria.role.toLowerCase());

  if (
    PRESENTATION_ROLES.has(bindingRoleLower) &&
    (attachedAffordances.length > 0 ||
      attachedLandmark !== undefined ||
      hasExplicitNonPresentationalRole ||
      sourceAria['aria-label'] !== undefined)
  ) {
    throwReactUiError(
      'E_PLAT_REACT_A11Y_ATTR_DROPPED',
      `Slot binding role "${binding.a11y_role}" for intent "${binding.component_intent}" would drop ARIA semantics on component "${node.component_id}".`
    );
  }

  // Merge binding, affordance, and landmark ARIA attributes without dropping any source attribute
  const projectedAria: Record<string, string | number | boolean> = {
    role: typeof sourceAria.role === 'string' ? sourceAria.role : binding.a11y_role,
  };

  for (const key of Object.keys(sourceAria).sort(compareUtf16)) {
    projectedAria[key] = sourceAria[key];
  }

  if (attachedAffordances.length > 0) {
    const primary = attachedAffordances[0];
    if (projectedAria['aria-label'] === undefined) {
      projectedAria['aria-label'] = primary.accessible_label;
    }
    if (projectedAria['tabIndex'] === undefined) {
      projectedAria['tabIndex'] = primary.focus_tab_index;
    }
  } else if (attachedLandmark !== undefined && projectedAria['aria-label'] === undefined) {
    projectedAria['aria-label'] = attachedLandmark.accessible_name;
  }

  // Post-projection invariant assertion (INV-PLAT-005): 100% of source ARIA attributes preserved
  for (const [k, v] of Object.entries(sourceAria)) {
    if (projectedAria[k] !== v) {
      throwReactUiError(
        'E_PLAT_REACT_A11Y_ATTR_DROPPED',
        `Projected React node "${node.component_id}" failed to preserve ARIA attribute "${k}".`
      );
    }
  }

  const sortedOut: Record<string, string | number | boolean> = {};
  for (const k of Object.keys(projectedAria).sort(compareUtf16)) {
    sortedOut[k] = projectedAria[k];
  }
  return sortedOut;
}

function matchAffordancesForNode(
  node: ExperienceComponentNode,
  affordances: readonly HumanAffordanceSpec[]
): HumanAffordanceSpec[] {
  const props = isPlainObject(node.props) ? node.props : {};
  const explicitIds = new Set<string>();
  if (typeof props.affordance_id === 'string') {
    explicitIds.add(props.affordance_id);
  }
  if (Array.isArray(props.affordance_ids)) {
    for (const id of props.affordance_ids) {
      if (typeof id === 'string') explicitIds.add(id);
    }
  }
  const explicitActionId = typeof props.action_id === 'string' ? props.action_id : undefined;

  return affordances.filter(
    (aff) =>
      explicitIds.has(aff.affordance_id) ||
      (explicitActionId !== undefined && aff.action_id === explicitActionId)
  );
}

/**
 * Pure projection mapping an S06::HumanExperienceIR into an immutable React Server Component
 * tree with selective client hydration island descriptors (INV-PLAT-002, INV-PLAT-005, INV-PLAT-006).
 * Performs zero mutation of input or core state.
 */
export function projectReactServerTreePure(
  request: ReactRenderRequest,
  registry: StoredReactRegistry,
  options?: {
    readonly supportedMajorVersions?: readonly number[];
    readonly verifyHumanIrDigest?: boolean;
  }
): ProjectedReactServerTree {
  if (!isPlainObject(request)) {
    throwReactUiError(
      'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
      'ReactRenderRequest must be a plain object.'
    );
  }
  if (typeof request.locale !== 'string' || request.locale.trim().length === 0) {
    throwReactUiError(
      'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
      'ReactRenderRequest.locale must be a non-empty string.'
    );
  }

  const supportedMajors = options?.supportedMajorVersions ?? [1];
  validateHumanExperienceIrStructure(
    request.human_ir,
    registry,
    supportedMajors,
    options?.verifyHumanIrDigest ?? false
  );

  const humanIr = request.human_ir;
  const locale = request.locale.trim();

  validateLandmarks(humanIr.verifiable_ir.landmarks);
  validateAffordances(humanIr.interactive_affordances);

  const landmarkByNodeId = new Map<string, SemanticLandmarkNode>();
  for (const lm of humanIr.verifiable_ir.landmarks) {
    landmarkByNodeId.set(lm.node_id, lm);
  }

  const disclosuresByComponentId = new Map<string, ClaimDisclosureNode[]>();
  for (const disc of humanIr.claim_disclosures) {
    const existing = disclosuresByComponentId.get(disc.display_component_id);
    if (existing) {
      existing.push(deepClone(disc));
    } else {
      disclosuresByComponentId.set(disc.display_component_id, [deepClone(disc)]);
    }
  }

  const matchedAffordanceIds = new Set<string>();
  const rootNodes: ReactProjectedNodeDescriptor[] = [];
  const islands: ReactHydrationIslandSpec[] = [];
  let preservedAriaAttrCount = 0;

  for (const comp of humanIr.layout_tree) {
    if (!isPlainObject(comp) || typeof comp.component_kind !== 'string') {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        'ExperienceComponentNode must specify a valid component_kind.'
      );
    }

    const intent = comp.component_kind.trim();
    const binding = registry.byIntent.get(intent);
    if (!binding) {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        `HumanExperienceIR references unregistered component intent "${intent}" (node "${comp.component_id}").`
      );
    }

    const attachedAffordances = matchAffordancesForNode(
      comp,
      humanIr.interactive_affordances
    );
    for (const aff of attachedAffordances) {
      matchedAffordanceIds.add(aff.affordance_id);
    }

    const attachedLandmark = landmarkByNodeId.get(comp.component_id);
    const ariaAttributes = extractAndVerifyNodeAriaAttributes({
      node: comp,
      binding,
      attachedAffordances,
      attachedLandmark,
    });
    preservedAriaAttrCount += Object.keys(ariaAttributes).length;

    const canonicalProps = toCanonicalAst(
      isPlainObject(comp.props) ? comp.props : {}
    ) as Record<string, unknown>;
    const slotChildren = Array.isArray(comp.slot_children)
      ? comp.slot_children.map(String)
      : [];
    const tokenBindings = Array.isArray(comp.token_bindings)
      ? deepClone(comp.token_bindings)
      : [];
    const nodeDisclosures = disclosuresByComponentId.get(comp.component_id) ?? [];
    const clonedAffordances = deepClone(attachedAffordances);

    let islandSpec: ReactHydrationIslandSpec | null = null;
    if (binding.is_client_island) {
      const propsDigestHex = computeCanonicalIrBundleDigestHex({
        component_id: comp.component_id,
        component_intent: binding.component_intent,
        react_module_ref: binding.react_module_ref,
        locale,
        props: canonicalProps,
        aria_attributes: ariaAttributes,
        slot_children: slotChildren,
        token_bindings: tokenBindings,
        affordances: clonedAffordances,
        claim_disclosures: nodeDisclosures,
      });
      islandSpec = {
        island_id: comp.component_id,
        slot_name: binding.component_intent,
        props_digest_hex: propsDigestHex,
      };
      islands.push(islandSpec);
    }

    rootNodes.push({
      component_id: comp.component_id,
      component_intent: binding.component_intent,
      react_module_ref: binding.react_module_ref,
      render_mode: binding.is_client_island ? 'CLIENT_ISLAND' : 'RSC',
      a11y_role: binding.a11y_role,
      aria_attributes: ariaAttributes,
      props: canonicalProps,
      slot_children: slotChildren,
      token_bindings: tokenBindings,
      affordances: clonedAffordances,
      claim_disclosures: nodeDisclosures,
      island_spec: islandSpec,
    });
  }

  islands.sort((a, b) => compareUtf16(a.island_id, b.island_id));

  const unmatchedAffordances = deepClone(
    humanIr.interactive_affordances.filter(
      (aff) => !matchedAffordanceIds.has(aff.affordance_id)
    )
  );
  // Each affordance preserves aria_role + accessible_label + focus_tab_index
  preservedAriaAttrCount += unmatchedAffordances.length * 3;
  const clonedLandmarks = deepClone(humanIr.verifiable_ir.landmarks);
  preservedAriaAttrCount += clonedLandmarks.length * 2;

  const ssrTreeDigestHex = computeCanonicalIrBundleDigestHex({
    contract: 'OC-CTR-PLAT-003',
    registry_id: registry.bindingMap.registry_id,
    registry_digest_hex: registry.digestHex,
    ir_version: registry.bindingMap.ir_version,
    locale,
    experience_id: humanIr.experience_id,
    tx_commit_hash: humanIr.tx_commit_hash,
    target_coord: humanIr.target_coord,
    human_ir_digest: humanIr.human_ir_digest,
    root_nodes: rootNodes,
    islands,
    unmatched_affordances: unmatchedAffordances,
    landmarks: clonedLandmarks,
    claim_disclosures: deepClone(humanIr.claim_disclosures),
    a11y_preserved: true,
  });

  const projectionId = `proj:${humanIr.experience_id}:${registry.bindingMap.registry_id}:${ssrTreeDigestHex.slice(0, 16)}`;

  const descriptor: ReactServerProjectionDescriptor = {
    projection_id: projectionId,
    ssr_tree_digest_hex: ssrTreeDigestHex,
    islands,
    a11y_preserved: true,
  };

  const a11ySnapshot: ReactA11yPreservationSnapshot = {
    conformance_level: humanIr.verifiable_ir.conformance_level,
    landmark_count: clonedLandmarks.length,
    affordance_count: humanIr.interactive_affordances.length,
    preserved_aria_attribute_count: preservedAriaAttrCount,
    landmarks: clonedLandmarks,
    all_attributes_preserved: true,
  };

  return cloneAndFreeze({
    descriptor,
    registry_id: registry.bindingMap.registry_id,
    registry_digest_hex: registry.digestHex,
    ir_version: registry.bindingMap.ir_version,
    locale,
    experience_id: humanIr.experience_id,
    tx_commit_hash: humanIr.tx_commit_hash,
    target_coord: humanIr.target_coord,
    human_ir_digest: deepClone(humanIr.human_ir_digest),
    root_nodes: rootNodes,
    unmatched_affordances: unmatchedAffordances,
    a11y_snapshot: a11ySnapshot,
  });
}
