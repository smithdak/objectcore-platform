import { ContractError } from '@objectcore/protocol-contracts';
import type {
  ClaimDisclosureNode,
  DeclarativeShadowTree,
  ExperienceComponentNode,
  HumanAffordanceSpec,
  ShadowRootMode,
  ShadowSurfaceRenderRequest,
} from '@objectcore/protocol-contracts';
import {
  inspectElementInternalsA11y,
  type ElementInternalsDescriptor,
} from './a11y-internals.js';
import {
  canonicalSerialize,
  computeSha256Hex,
  deriveCustomElementTag,
  escapeHtmlAttr,
  escapeHtmlText,
} from './canonical.js';

/**
 * Registered slot metadata used during Declarative Shadow DOM compilation.
 */
export interface RegisteredElementSlot {
  tag_name: string;
  component_intent: string;
  shadow_mode: ShadowRootMode;
  form_associated: boolean;
  registry_digest_hex: string;
}

/**
 * Complete compiled Declarative Shadow DOM output including HTML markup and ElementInternals metadata.
 */
export interface CompiledDeclarativeShadowDocument {
  tree: DeclarativeShadowTree;
  html: string;
  internals: ElementInternalsDescriptor[];
}

function validateShadowRequest(input: ShadowSurfaceRenderRequest): void {
  if (input.shadow_mode !== 'OPEN' && input.shadow_mode !== 'CLOSED') {
    throw new ContractError(
      'E_PLAT_WC_SHADOW_TREE_INVALID',
      `Unsupported shadow_mode "${String(input.shadow_mode)}". Expected "OPEN" or "CLOSED".`
    );
  }
  if (typeof input.locale !== 'string' || input.locale.trim().length === 0) {
    throw new ContractError(
      'E_PLAT_WC_SHADOW_TREE_INVALID',
      'ShadowSurfaceRenderRequest.locale must be a non-empty string.'
    );
  }
  const ir = input.human_ir;
  if (
    !ir ||
    typeof ir.experience_id !== 'string' ||
    ir.experience_id.trim().length === 0 ||
    !Array.isArray(ir.layout_tree) ||
    ir.layout_tree.length === 0 ||
    !ir.verifiable_ir
  ) {
    throw new ContractError(
      'E_PLAT_WC_SHADOW_TREE_INVALID',
      'HumanExperienceIR must contain a non-empty experience_id, non-empty layout_tree, and verifiable_ir.'
    );
  }
}

function indexAndValidateLayoutTree(
  nodes: readonly ExperienceComponentNode[]
): {
  byId: Map<string, ExperienceComponentNode>;
  roots: ExperienceComponentNode[];
} {
  const byId = new Map<string, ExperienceComponentNode>();
  const referencedChildren = new Set<string>();

  for (const node of nodes) {
    if (!node.component_id || node.component_id.trim().length === 0) {
      throw new ContractError(
        'E_PLAT_WC_SHADOW_TREE_INVALID',
        'Every ExperienceComponentNode must have a non-empty component_id.'
      );
    }
    if (byId.has(node.component_id)) {
      throw new ContractError(
        'E_PLAT_WC_SHADOW_TREE_INVALID',
        `Duplicate component_id "${node.component_id}" in layout_tree.`
      );
    }
    byId.set(node.component_id, node);
    for (const childId of node.slot_children) {
      referencedChildren.add(childId);
    }
  }

  // Detect cycles in layout_tree slot_children
  const visiting = new Set<string>();
  const visited = new Set<string>();

  function dfs(id: string): void {
    if (visited.has(id)) return;
    if (visiting.has(id)) {
      throw new ContractError(
        'E_PLAT_WC_SHADOW_TREE_INVALID',
        `Cycle detected in layout_tree at component_id "${id}".`
      );
    }
    visiting.add(id);
    const node = byId.get(id);
    if (node) {
      for (const childId of node.slot_children) {
        if (byId.has(childId)) {
          dfs(childId);
        }
      }
    }
    visiting.delete(id);
    visited.add(id);
  }

  for (const id of [...byId.keys()].sort()) {
    dfs(id);
  }

  const roots = nodes.filter((node) => !referencedChildren.has(node.component_id));
  return { byId, roots };
}

function renderTokenCssVariables(
  ir: ShadowSurfaceRenderRequest['human_ir']
): string {
  const vars: string[] = [];
  const seen = new Set<string>();
  const allTokens = [
    ...ir.verifiable_ir.design_tokens,
    ...ir.layout_tree.flatMap((n) => n.token_bindings),
  ].sort((a, b) => a.token_id.localeCompare(b.token_id));

  for (const binding of allTokens) {
    const safeName = binding.token_id.replace(/[^a-zA-Z0-9_-]/g, '-');
    if (seen.has(safeName)) continue;
    seen.add(safeName);
    const safeVal = binding.bound_value.replace(/[;{}<>]/g, '');
    vars.push(`--oc-${safeName}: ${safeVal};`);
  }

  if (vars.length === 0) {
    return ':host { display: block; }';
  }
  return `:host { display: block; ${vars.join(' ')} }`;
}

function resolveNodeTag(
  node: ExperienceComponentNode,
  slotsByIntent?: ReadonlyMap<string, RegisteredElementSlot>
): { tagName: string; formAssociated: boolean; shadowMode: ShadowRootMode | null } {
  const registered = slotsByIntent?.get(node.component_kind);
  if (registered) {
    return {
      tagName: registered.tag_name,
      formAssociated: registered.form_associated,
      shadowMode: registered.shadow_mode,
    };
  }
  return {
    tagName: deriveCustomElementTag(node.component_kind),
    formAssociated: false,
    shadowMode: null,
  };
}

function renderComponentNode(
  node: ExperienceComponentNode,
  byId: ReadonlyMap<string, ExperienceComponentNode>,
  slotsByIntent: ReadonlyMap<string, RegisteredElementSlot> | undefined,
  slotNames: Set<string>,
  renderedIds: Set<string>
): string {
  renderedIds.add(node.component_id);
  const resolved = resolveNodeTag(node, slotsByIntent);
  const slotName = `slot-${node.component_id}`;
  slotNames.add(slotName);

  const childMarkup: string[] = [];
  for (const childId of node.slot_children) {
    const childNode = byId.get(childId);
    if (childNode && !renderedIds.has(childId)) {
      childMarkup.push(
        renderComponentNode(childNode, byId, slotsByIntent, slotNames, renderedIds)
      );
    } else {
      const childSlot = `slot-${childId}`;
      slotNames.add(childSlot);
      childMarkup.push(`<slot name="${escapeHtmlAttr(childSlot)}"></slot>`);
    }
  }

  const propsAttr = escapeHtmlAttr(canonicalSerialize(node.props));
  return `<${resolved.tagName} part="${escapeHtmlAttr(node.component_kind)}" data-component-id="${escapeHtmlAttr(node.component_id)}" data-component-intent="${escapeHtmlAttr(node.component_kind)}" data-source-node="${escapeHtmlAttr(node.source_node_id)}" data-form-associated="${resolved.formAssociated ? 'true' : 'false'}" data-props="${propsAttr}"><slot name="${escapeHtmlAttr(slotName)}"></slot>${childMarkup.join('')}</${resolved.tagName}>`;
}

function renderAffordances(
  affordances: readonly HumanAffordanceSpec[],
  slotNames: Set<string>
): string {
  const sorted = [...affordances].sort((a, b) =>
    a.affordance_id.localeCompare(b.affordance_id)
  );
  return sorted
    .map((aff) => {
      const slotName = `affordance-${aff.affordance_id}`;
      slotNames.add(slotName);
      return `<div role="${escapeHtmlAttr(aff.aria_role.trim().toLowerCase())}" aria-label="${escapeHtmlAttr(aff.accessible_label.trim())}" tabindex="${aff.focus_tab_index}" data-affordance-id="${escapeHtmlAttr(aff.affordance_id)}" data-action-id="${escapeHtmlAttr(aff.action_id)}" data-cap-action="${escapeHtmlAttr(aff.required_cap_action)}" data-human-root-only="${aff.human_root_only ? 'true' : 'false'}" data-element-internals="true"><slot name="${escapeHtmlAttr(slotName)}"></slot></div>`;
    })
    .join('');
}

function renderClaimDisclosures(
  claims: readonly ClaimDisclosureNode[],
  slotNames: Set<string>
): string {
  const sorted = [...claims].sort((a, b) => a.claim_id.localeCompare(b.claim_id));
  return sorted
    .map((claim) => {
      const slotName = `claim-${claim.claim_id}`;
      slotNames.add(slotName);
      return `<aside role="note" data-claim-id="${escapeHtmlAttr(claim.claim_id)}" data-claim-digest="${escapeHtmlAttr(claim.claim_digest.digest_hex)}" data-display-component="${escapeHtmlAttr(claim.display_component_id)}"><slot name="${escapeHtmlAttr(slotName)}"></slot></aside>`;
    })
    .join('');
}

/**
 * Compiles a S06::HumanExperienceIR into a framework-neutral Declarative Shadow DOM
 * HTML document, slot manifest, and verified ElementInternals ARIA snapshot.
 */
export function compileDeclarativeShadowSurface(
  input: ShadowSurfaceRenderRequest,
  slotsByIntent?: ReadonlyMap<string, RegisteredElementSlot>
): CompiledDeclarativeShadowDocument {
  validateShadowRequest(input);
  const { byId, roots } = indexAndValidateLayoutTree(input.human_ir.layout_tree);

  const a11yReport = inspectElementInternalsA11y(input.human_ir, {
    slotTagByIntent: slotsByIntent,
  });

  if (
    a11yReport.violations.length > 0 ||
    !a11yReport.snapshot.focus_delegates_valid ||
    !a11yReport.snapshot.wcag_compliant
  ) {
    throw new ContractError(
      'E_PLAT_WC_A11Y_INTERNALS_VIOLATION',
      `ElementInternals A11Y verification failed: ${a11yReport.violations.join('; ')}`
    );
  }

  const rootTagName =
    roots.length === 1
      ? resolveNodeTag(roots[0]!, slotsByIntent).tagName
      : 'oc-surface-root';

  const slotNames = new Set<string>();
  const renderedIds = new Set<string>();
  const sortedRoots = [...roots].sort((a, b) =>
    a.component_id.localeCompare(b.component_id)
  );
  const bodyNodes = (sortedRoots.length > 0 ? sortedRoots : [input.human_ir.layout_tree[0]!])
    .map((node) =>
      renderComponentNode(node, byId, slotsByIntent, slotNames, renderedIds)
    )
    .join('');

  const affordancesMarkup = renderAffordances(
    input.human_ir.interactive_affordances,
    slotNames
  );
  const claimsMarkup = renderClaimDisclosures(
    input.human_ir.claim_disclosures,
    slotNames
  );

  const shadowModeAttr = input.shadow_mode === 'CLOSED' ? 'closed' : 'open';
  const delegatesFocusAttr = a11yReport.snapshot.focus_delegates_valid
    ? ' shadowrootdelegatesfocus'
    : '';
  const styleBlock = `<style>${escapeHtmlText(renderTokenCssVariables(input.human_ir))}</style>`;

  const html = `<${rootTagName} data-experience-id="${escapeHtmlAttr(input.human_ir.experience_id)}" data-tx-commit="${escapeHtmlAttr(input.human_ir.tx_commit_hash.digest_hex)}" data-locale="${escapeHtmlAttr(input.locale)}" lang="${escapeHtmlAttr(input.locale)}"><template shadowrootmode="${shadowModeAttr}"${delegatesFocusAttr}>${styleBlock}<div part="surface">${bodyNodes}${affordancesMarkup}${claimsMarkup}</div></template></${rootTagName}>`;

  const sortedSlotNames = [...slotNames].sort();
  const treeDigestHex = computeSha256Hex({
    root_tag_name: rootTagName,
    shadow_mode: input.shadow_mode,
    locale: input.locale,
    experience_id: input.human_ir.experience_id,
    tx_commit_hash: input.human_ir.tx_commit_hash,
    target_coord: input.human_ir.target_coord,
    directive_digest: input.human_ir.directive_digest,
    human_ir_digest: input.human_ir.human_ir_digest,
    slot_names: sortedSlotNames,
    a11y_internals: a11yReport.snapshot,
    html,
  });

  return {
    tree: {
      root_tag_name: rootTagName,
      tree_digest_hex: treeDigestHex,
      slot_names: sortedSlotNames,
      a11y_internals: a11yReport.snapshot,
    },
    html,
    internals: a11yReport.internals,
  };
}
