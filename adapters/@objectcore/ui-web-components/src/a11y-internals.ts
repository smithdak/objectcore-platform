import type {
  ComputedStyleNode,
  ConformanceLevel,
  FocusGraphEdge,
  SemanticLandmarkNode,
  VerifiableArtifactIR,
  ViewportConstraint,
} from '@objectcore/decision-contracts';
import type {
  A11yInternalsSnapshot,
  HumanAffordanceSpec,
  HumanExperienceIR,
} from '@objectcore/protocol-contracts';
import { deriveCustomElementTag } from './canonical.js';

const VALID_ARIA_ROLES = new Set<string>([
  'alert',
  'alertdialog',
  'application',
  'article',
  'banner',
  'button',
  'cell',
  'checkbox',
  'columnheader',
  'combobox',
  'complementary',
  'contentinfo',
  'definition',
  'dialog',
  'directory',
  'document',
  'feed',
  'figure',
  'form',
  'grid',
  'gridcell',
  'group',
  'heading',
  'img',
  'link',
  'list',
  'listbox',
  'listitem',
  'log',
  'main',
  'marquee',
  'math',
  'menu',
  'menubar',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'meter',
  'navigation',
  'none',
  'note',
  'option',
  'presentation',
  'progressbar',
  'radio',
  'radiogroup',
  'region',
  'row',
  'rowgroup',
  'rowheader',
  'scrollbar',
  'search',
  'searchbox',
  'separator',
  'slider',
  'spinbutton',
  'status',
  'switch',
  'tab',
  'table',
  'tablist',
  'tabpanel',
  'term',
  'textbox',
  'timer',
  'toolbar',
  'tooltip',
  'tree',
  'treegrid',
  'treeitem',
]);

const LANDMARK_TO_ARIA_ROLE: Record<SemanticLandmarkNode['landmark_role'], string> = {
  BANNER: 'banner',
  NAVIGATION: 'navigation',
  MAIN: 'main',
  COMPLEMENTARY: 'complementary',
  CONTENTINFO: 'contentinfo',
  REGION: 'region',
  INTERACTIVE: 'button',
};

/**
 * Framework-neutral ElementInternals descriptor generated for a Web Component surface element.
 */
export interface ElementInternalsDescriptor {
  element_id: string;
  tag_name: string;
  role: string;
  aria_label: string;
  tab_index: number;
  delegates_focus: boolean;
  form_associated: boolean;
  aria_disabled: boolean;
}

/**
 * Detailed ElementInternals accessibility inspection result.
 */
export interface ElementInternalsA11yReport {
  snapshot: A11yInternalsSnapshot;
  violations: string[];
  internals: ElementInternalsDescriptor[];
}

function parseSrgbHex(hex: string): [number, number, number] | null {
  const normalized = hex.trim();
  const fullMatch = /^#([0-9a-fA-F]{6})$/.exec(normalized);
  if (fullMatch?.[1]) {
    const raw = fullMatch[1];
    return [
      Number.parseInt(raw.slice(0, 2), 16),
      Number.parseInt(raw.slice(2, 4), 16),
      Number.parseInt(raw.slice(4, 6), 16),
    ];
  }
  const shortMatch = /^#([0-9a-fA-F]{3})$/.exec(normalized);
  if (shortMatch?.[1]) {
    const raw = shortMatch[1];
    return [
      Number.parseInt((raw[0] ?? '0') + (raw[0] ?? '0'), 16),
      Number.parseInt((raw[1] ?? '0') + (raw[1] ?? '0'), 16),
      Number.parseInt((raw[2] ?? '0') + (raw[2] ?? '0'), 16),
    ];
  }
  return null;
}

function linearizeChannel(c8: number): number {
  const cs = c8 / 255;
  return cs <= 0.04045 ? cs / 12.92 : ((cs + 0.055) / 1.055) ** 2.4;
}

function computeRelativeLuminance(rgb: [number, number, number]): number {
  const r = linearizeChannel(rgb[0]);
  const g = linearizeChannel(rgb[1]);
  const b = linearizeChannel(rgb[2]);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/**
 * Computes the WCAG 2.2 sRGB contrast ratio between foreground and background hex colors.
 */
export function computeWcagContrastRatio(fgHex: string, bgHex: string): number | null {
  const fg = parseSrgbHex(fgHex);
  const bg = parseSrgbHex(bgHex);
  if (!fg || !bg) return null;
  const lFg = computeRelativeLuminance(fg);
  const lBg = computeRelativeLuminance(bg);
  const lighter = Math.max(lFg, lBg);
  const darker = Math.min(lFg, lBg);
  const ratio = (lighter + 0.05) / (darker + 0.05);
  return Number.isFinite(ratio) ? ratio : null;
}

function requiredContrastRatio(node: ComputedStyleNode, level: ConformanceLevel): number {
  const isLargeText =
    node.font_size_px_milli >= 24000 ||
    (node.font_size_px_milli >= 18660 && node.font_weight >= 700);
  if (level === 'WCAG_22_AAA') {
    if (node.is_ui_component) return 3.0;
    return isLargeText ? 4.5 : 7.0;
  }
  if (node.is_ui_component || isLargeText) return 3.0;
  return 4.5;
}

function checkFocusGraph(
  verifiable: VerifiableArtifactIR,
  violations: string[]
): boolean {
  const edges: readonly FocusGraphEdge[] = verifiable.focus_edges;
  const interactiveLandmarks = verifiable.landmarks.filter(
    (lm) => lm.landmark_role === 'INTERACTIVE'
  );

  if (edges.length === 0) {
    return true;
  }

  const initialId = verifiable.initial_focus_node_id;
  if (!initialId || initialId.trim().length === 0) {
    violations.push('initial_focus_node_id is required when focus_edges are defined.');
    return false;
  }

  const adjacency = new Map<string, FocusGraphEdge[]>();
  const allNodes = new Set<string>([initialId]);
  for (const lm of interactiveLandmarks) {
    allNodes.add(lm.node_id);
  }

  for (const edge of edges) {
    if (!Number.isInteger(edge.tab_index) || edge.tab_index < -1) {
      violations.push(`Invalid focus edge tab_index on ${edge.from_node_id} -> ${edge.to_node_id}.`);
      return false;
    }
    allNodes.add(edge.from_node_id);
    allNodes.add(edge.to_node_id);
    const list = adjacency.get(edge.from_node_id) ?? [];
    list.push(edge);
    adjacency.set(edge.from_node_id, list);
  }

  // BFS reachability from initial_focus_node_id
  const visited = new Set<string>([initialId]);
  const queue: string[] = [initialId];
  while (queue.length > 0) {
    const current = queue.shift()!;
    for (const edge of adjacency.get(current) ?? []) {
      if (!visited.has(edge.to_node_id)) {
        visited.add(edge.to_node_id);
        queue.push(edge.to_node_id);
      }
    }
  }

  for (const nodeId of allNodes) {
    if (!visited.has(nodeId)) {
      violations.push(`Interactive focus node "${nodeId}" is unreachable from "${initialId}".`);
      return false;
    }
  }

  // Tarjan SCC check for keyboard traps
  let indexCounter = 0;
  const indices = new Map<string, number>();
  const lowlinks = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const sccs: string[][] = [];

  function strongConnect(nodeId: string): void {
    indices.set(nodeId, indexCounter);
    lowlinks.set(nodeId, indexCounter);
    indexCounter++;
    stack.push(nodeId);
    onStack.add(nodeId);

    for (const edge of adjacency.get(nodeId) ?? []) {
      const target = edge.to_node_id;
      if (!indices.has(target)) {
        strongConnect(target);
        lowlinks.set(nodeId, Math.min(lowlinks.get(nodeId)!, lowlinks.get(target)!));
      } else if (onStack.has(target)) {
        lowlinks.set(nodeId, Math.min(lowlinks.get(nodeId)!, indices.get(target)!));
      }
    }

    if (lowlinks.get(nodeId) === indices.get(nodeId)) {
      const component: string[] = [];
      let member: string;
      do {
        member = stack.pop()!;
        onStack.delete(member);
        component.push(member);
      } while (member !== nodeId);
      sccs.push(component);
    }
  }

  for (const nodeId of [...allNodes].sort()) {
    if (!indices.has(nodeId)) {
      strongConnect(nodeId);
    }
  }

  for (const component of sccs) {
    const memberSet = new Set(component);
    const hasSelfLoop =
      component.length === 1 &&
      (adjacency.get(component[0]!) ?? []).some((e) => e.to_node_id === component[0]);
    if (component.length > 1 || hasSelfLoop) {
      const hasTrapExit = component.some((nodeId) =>
        (adjacency.get(nodeId) ?? []).some(
          (edge) => edge.is_keyboard_trap_exit && !memberSet.has(edge.to_node_id)
        )
      );
      if (!hasTrapExit) {
        violations.push(
          `Keyboard focus trap detected in SCC [${component.join(', ')}] without an escape edge.`
        );
        return false;
      }
    }
  }

  return true;
}

function checkWcagCompliance(
  verifiable: VerifiableArtifactIR,
  violations: string[]
): boolean {
  let compliant = true;

  for (const token of verifiable.design_tokens) {
    if (token.is_raw_literal_override) {
      compliant = false;
      violations.push(`Raw literal override forbidden for design token "${token.token_id}".`);
    }
  }

  const minTargetPxMilli = verifiable.conformance_level === 'WCAG_22_AAA' ? 44000 : 24000;
  for (const styleNode of verifiable.style_nodes) {
    const ratio = computeWcagContrastRatio(styleNode.fg_srgb_hex, styleNode.bg_srgb_hex);
    const threshold = requiredContrastRatio(styleNode, verifiable.conformance_level);
    if (ratio === null || ratio < threshold) {
      compliant = false;
      violations.push(
        `WCAG contrast violation on "${styleNode.node_id}": observed=${ratio?.toFixed(2) ?? 'invalid'}, required>=${threshold.toFixed(1)}.`
      );
    }
    if (
      styleNode.is_ui_component &&
      (styleNode.bounding_width_px_milli < minTargetPxMilli ||
        styleNode.bounding_height_px_milli < minTargetPxMilli)
    ) {
      compliant = false;
      violations.push(
        `WCAG target-size violation on "${styleNode.node_id}": ${styleNode.bounding_width_px_milli}x${styleNode.bounding_height_px_milli} < ${minTargetPxMilli} milli-px.`
      );
    }
  }

  for (const vp of verifiable.viewport_checks as ViewportConstraint[]) {
    if (
      vp.scroll_width_px > vp.viewport_width_px ||
      vp.clipped_node_ids.length > 0 ||
      vp.overlapping_pairs.length > 0
    ) {
      compliant = false;
      violations.push(
        `Viewport reflow violation at ${vp.viewport_width_px}px: scroll_width=${vp.scroll_width_px}, clipped=${vp.clipped_node_ids.length}, overlapping=${vp.overlapping_pairs.length}.`
      );
    }
  }

  return compliant;
}

/**
 * Inspects a HumanExperienceIR and produces an ElementInternals ARIA verification
 * snapshot along with per-element descriptors and any violations.
 */
export function inspectElementInternalsA11y(
  humanIr: HumanExperienceIR,
  options?: {
    slotTagByIntent?: ReadonlyMap<string, { tag_name: string; form_associated: boolean }>;
  }
): ElementInternalsA11yReport {
  const violations: string[] = [];
  const internals: ElementInternalsDescriptor[] = [];
  let verifiedRoles = 0;

  const sortedAffordances: HumanAffordanceSpec[] = [...humanIr.interactive_affordances].sort(
    (a, b) => a.affordance_id.localeCompare(b.affordance_id)
  );
  for (const affordance of sortedAffordances) {
    const normalizedRole = affordance.aria_role.trim().toLowerCase();
    const label = affordance.accessible_label.trim();
    const validRole = VALID_ARIA_ROLES.has(normalizedRole);
    const validLabel = label.length > 0;
    const validTabIndex =
      Number.isInteger(affordance.focus_tab_index) && affordance.focus_tab_index >= -1;

    if (!validRole) {
      violations.push(
        `Invalid ARIA role "${affordance.aria_role}" on affordance "${affordance.affordance_id}".`
      );
    }
    if (!validLabel) {
      violations.push(
        `Missing accessible_label on affordance "${affordance.affordance_id}".`
      );
    }
    if (!validTabIndex) {
      violations.push(
        `Invalid focus_tab_index "${affordance.focus_tab_index}" on affordance "${affordance.affordance_id}".`
      );
    }

    if (validRole && validLabel && validTabIndex) {
      verifiedRoles++;
    }

    const registeredSlot = options?.slotTagByIntent?.get(affordance.action_id);
    internals.push({
      element_id: affordance.affordance_id,
      tag_name: registeredSlot?.tag_name ?? deriveCustomElementTag(`affordance-${affordance.action_id}`),
      role: normalizedRole,
      aria_label: label,
      tab_index: affordance.focus_tab_index,
      delegates_focus: true,
      form_associated: registeredSlot?.form_associated ?? false,
      aria_disabled: false,
    });
  }

  let mainLandmarkCount = 0;
  let lastHeadingLevel: number | null = null;
  const sortedLandmarks = [...humanIr.verifiable_ir.landmarks].sort((a, b) =>
    a.node_id.localeCompare(b.node_id)
  );

  for (const landmark of sortedLandmarks) {
    const mappedRole = LANDMARK_TO_ARIA_ROLE[landmark.landmark_role];
    if (!mappedRole) {
      violations.push(
        `Unknown landmark_role "${String(landmark.landmark_role)}" on node "${landmark.node_id}".`
      );
      continue;
    }

    if (landmark.landmark_role === 'MAIN') {
      mainLandmarkCount++;
      if (mainLandmarkCount > 1) {
        violations.push(`Multiple MAIN landmarks detected (including "${landmark.node_id}").`);
      }
    }

    const name = landmark.accessible_name.trim();
    if (landmark.landmark_role === 'INTERACTIVE' && name.length === 0) {
      violations.push(
        `INTERACTIVE landmark "${landmark.node_id}" requires a non-empty accessible_name.`
      );
    }

    let headingValid = true;
    if (landmark.heading_level !== null) {
      if (!Number.isInteger(landmark.heading_level) || landmark.heading_level < 1 || landmark.heading_level > 6) {
        headingValid = false;
        violations.push(
          `Invalid heading_level ${String(landmark.heading_level)} on landmark "${landmark.node_id}".`
        );
      } else if (lastHeadingLevel !== null && landmark.heading_level > lastHeadingLevel + 1) {
        headingValid = false;
        violations.push(
          `Skipped heading level on "${landmark.node_id}": jumped from h${lastHeadingLevel} to h${landmark.heading_level}.`
        );
      } else {
        lastHeadingLevel = landmark.heading_level;
      }
    }

    if (
      headingValid &&
      (landmark.landmark_role !== 'INTERACTIVE' || name.length > 0) &&
      mainLandmarkCount <= 1
    ) {
      verifiedRoles++;
    }

    internals.push({
      element_id: landmark.node_id,
      tag_name: deriveCustomElementTag(`landmark-${landmark.landmark_role}`),
      role: landmark.heading_level !== null ? 'heading' : mappedRole,
      aria_label: name,
      tab_index: landmark.landmark_role === 'INTERACTIVE' ? 0 : -1,
      delegates_focus: landmark.landmark_role === 'INTERACTIVE',
      form_associated: false,
      aria_disabled: false,
    });
  }

  const focusDelegatesValid = checkFocusGraph(humanIr.verifiable_ir, violations);
  const wcagCompliant = checkWcagCompliance(humanIr.verifiable_ir, violations);

  return {
    snapshot: {
      aria_roles_verified: verifiedRoles,
      focus_delegates_valid: focusDelegatesValid,
      wcag_compliant: wcagCompliant && violations.length === 0,
    },
    violations,
    internals,
  };
}
