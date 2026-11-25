import {
  ConformanceLevel_VARIANTS,
  type CompileDesignA11yInput,
  type CounterexampleWitness,
  type CounterexampleWitnessBundle,
  type DesignA11yCheckReport,
  type DesignA11yProofResult,
  type DesignTokenBinding,
  type FocusGraphEdge,
  type SemanticLandmarkNode,
  type VerifiableArtifactIR,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import {
  assertValidContentDigest,
  formatContentDigestUrn,
  isLatticeScopeRefinedBy,
} from '@objectcore/tcb-kernel';
import type { ContentDigest } from '@objectcore/tcb-contracts';
import { authorizeProofCapability, buildExactLatticeScope } from './auth.js';
import {
  buildCounterexampleWitness,
  buildSignedProofReceipt,
  compareUtf16,
  computeCounterexampleBundleDigest,
  deepClone,
  sortCounterexampleWitnesses,
} from './canonical.js';
import {
  isPlainObject,
  throwProofError,
  type AllowedDesignTokenSet,
  type ProofVerifierEvent,
  type ProofVerifierOptions,
} from './types.js';

const CONFORMANCE_LEVELS = new Set<string>(ConformanceLevel_VARIANTS);
const TOKEN_CATEGORIES = new Set<string>([
  'COLOR',
  'SPACING',
  'TYPOGRAPHY',
  'ELEVATION',
  'MOTION',
]);
const LANDMARK_ROLES = new Set<string>([
  'BANNER',
  'NAVIGATION',
  'MAIN',
  'COMPLEMENTARY',
  'CONTENTINFO',
  'REGION',
  'INTERACTIVE',
]);
const HEX_6_RE = /^#([0-9a-fA-F]{6})$/;
const HEX_3_RE = /^#([0-9a-fA-F]{3})$/;

/** Parses #RGB or #RRGGBB sRGB hex color into [R8, G8, B8] in [0, 255]. */
export function parseSrgbHex(hex: string): [number, number, number] {
  if (typeof hex !== 'string') {
    throwProofError('E_PROOF_INVALID_ARTIFACT_IR', `Invalid sRGB hex value: ${String(hex)}`);
  }
  const m6 = HEX_6_RE.exec(hex);
  if (m6) {
    const raw = m6[1];
    return [
      Number.parseInt(raw.slice(0, 2), 16),
      Number.parseInt(raw.slice(2, 4), 16),
      Number.parseInt(raw.slice(4, 6), 16),
    ];
  }
  const m3 = HEX_3_RE.exec(hex);
  if (m3) {
    const raw = m3[1];
    return [
      Number.parseInt(raw[0] + raw[0], 16),
      Number.parseInt(raw[1] + raw[1], 16),
      Number.parseInt(raw[2] + raw[2], 16),
    ];
  }
  throwProofError(
    'E_PROOF_INVALID_ARTIFACT_IR',
    `Invalid sRGB hex color "${hex}"; expected #RGB or #RRGGBB`
  );
}

function srgbChannelToLinear(c8: number): number {
  const cs = c8 / 255;
  return cs <= 0.04045 ? cs / 12.92 : Math.pow((cs + 0.055) / 1.055, 2.4);
}

/** Computes WCAG 2.2 relative luminance L in [0, 1] from 8-bit sRGB channels. */
export function computeRelativeLuminance(r8: number, g8: number, b8: number): number {
  const rLin = srgbChannelToLinear(r8);
  const gLin = srgbChannelToLinear(g8);
  const bLin = srgbChannelToLinear(b8);
  return 0.2126 * rLin + 0.7152 * gLin + 0.0722 * bLin;
}

/** Computes exact WCAG 2.2 contrast ratio scaled to milli-units (e.g., 4.5:1 -> 4500). */
export function computeContrastRatioMilli(fgHex: string, bgHex: string): number {
  const [fr, fg, fb] = parseSrgbHex(fgHex);
  const [br, bg, bb] = parseSrgbHex(bgHex);
  const lFg = computeRelativeLuminance(fr, fg, fb);
  const lBg = computeRelativeLuminance(br, bg, bb);
  const lighter = Math.max(lFg, lBg);
  const darker = Math.min(lFg, lBg);
  const ratio = (lighter + 0.05) / (darker + 0.05);
  if (!Number.isFinite(ratio) || Number.isNaN(ratio)) {
    throwProofError('E_PROOF_INVALID_ARTIFACT_IR', 'Non-finite WCAG contrast ratio computed');
  }
  return Math.floor(ratio * 1000 + 1e-12);
}

function assertValidLatticeCoordStruct(coord: unknown, label = 'target_coord'): asserts coord is LatticeCoord {
  if (!isPlainObject(coord)) {
    throwProofError('E_PROOF_INVALID_ARTIFACT_IR', `Missing ${label}`);
  }
  for (const k of ['brand', 'region', 'locale', 'channel'] as const) {
    if (typeof coord[k] !== 'string' || coord[k].length === 0) {
      throwProofError('E_PROOF_INVALID_ARTIFACT_IR', `${label}.${k} must be a non-empty string`);
    }
  }
}

function assertValidArtifactIr(artifact: unknown): asserts artifact is VerifiableArtifactIR {
  if (!isPlainObject(artifact)) {
    throwProofError('E_PROOF_INVALID_ARTIFACT_IR', 'Missing VerifiableArtifactIR object');
  }
  if (typeof artifact.artifact_id !== 'string' || artifact.artifact_id.trim().length === 0) {
    throwProofError('E_PROOF_INVALID_ARTIFACT_IR', 'VerifiableArtifactIR.artifact_id must be non-empty');
  }
  try {
    assertValidContentDigest(artifact.artifact_digest, 'E_PROOF_INVALID_ARTIFACT_IR');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwProofError('E_PROOF_INVALID_ARTIFACT_IR', msg);
  }
  assertValidLatticeCoordStruct(artifact.target_coord, 'VerifiableArtifactIR.target_coord');
  if (typeof artifact.conformance_level !== 'string' || !CONFORMANCE_LEVELS.has(artifact.conformance_level)) {
    throwProofError(
      'E_PROOF_INVALID_ARTIFACT_IR',
      `Unsupported conformance_level: ${String(artifact.conformance_level)}`
    );
  }
  if (
    !Array.isArray(artifact.design_tokens) ||
    !Array.isArray(artifact.style_nodes) ||
    !Array.isArray(artifact.focus_edges) ||
    !Array.isArray(artifact.landmarks) ||
    !Array.isArray(artifact.viewport_checks)
  ) {
    throwProofError(
      'E_PROOF_INVALID_ARTIFACT_IR',
      'VerifiableArtifactIR array fields (design_tokens, style_nodes, focus_edges, landmarks, viewport_checks) must be arrays'
    );
  }
  if (
    artifact.initial_focus_node_id !== null &&
    typeof artifact.initial_focus_node_id !== 'string'
  ) {
    throwProofError(
      'E_PROOF_INVALID_ARTIFACT_IR',
      'VerifiableArtifactIR.initial_focus_node_id must be string | null'
    );
  }

  for (const token of artifact.design_tokens) {
    if (
      !isPlainObject(token) ||
      typeof token.token_id !== 'string' ||
      token.token_id.length === 0 ||
      typeof token.token_category !== 'string' ||
      !TOKEN_CATEGORIES.has(token.token_category) ||
      typeof token.bound_value !== 'string' ||
      typeof token.is_raw_literal_override !== 'boolean'
    ) {
      throwProofError('E_PROOF_INVALID_ARTIFACT_IR', 'Malformed DesignTokenBinding');
    }
    try {
      assertValidContentDigest(token.allowed_token_set_digest, 'E_PROOF_INVALID_ARTIFACT_IR');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwProofError('E_PROOF_INVALID_ARTIFACT_IR', msg);
    }
  }

  for (const node of artifact.style_nodes) {
    if (
      !isPlainObject(node) ||
      typeof node.node_id !== 'string' ||
      node.node_id.length === 0 ||
      typeof node.is_ui_component !== 'boolean' ||
      typeof node.fg_srgb_hex !== 'string' ||
      typeof node.bg_srgb_hex !== 'string'
    ) {
      throwProofError('E_PROOF_INVALID_ARTIFACT_IR', 'Malformed ComputedStyleNode');
    }
    parseSrgbHex(node.fg_srgb_hex);
    parseSrgbHex(node.bg_srgb_hex);
    for (const numField of [
      'font_size_px_milli',
      'font_weight',
      'bounding_width_px_milli',
      'bounding_height_px_milli',
    ] as const) {
      const val = node[numField];
      if (typeof val !== 'number' || !Number.isFinite(val) || val < 0) {
        throwProofError(
          'E_PROOF_INVALID_ARTIFACT_IR',
          `ComputedStyleNode "${node.node_id}".${numField} must be a non-negative finite number`
        );
      }
    }
  }

  for (const edge of artifact.focus_edges) {
    if (
      !isPlainObject(edge) ||
      typeof edge.from_node_id !== 'string' ||
      edge.from_node_id.length === 0 ||
      typeof edge.to_node_id !== 'string' ||
      edge.to_node_id.length === 0 ||
      typeof edge.tab_index !== 'number' ||
      !Number.isSafeInteger(edge.tab_index) ||
      typeof edge.is_keyboard_trap_exit !== 'boolean'
    ) {
      throwProofError('E_PROOF_INVALID_ARTIFACT_IR', 'Malformed FocusGraphEdge');
    }
  }

  for (const lm of artifact.landmarks) {
    if (
      !isPlainObject(lm) ||
      typeof lm.node_id !== 'string' ||
      lm.node_id.length === 0 ||
      typeof lm.landmark_role !== 'string' ||
      !LANDMARK_ROLES.has(lm.landmark_role) ||
      typeof lm.accessible_name !== 'string' ||
      (lm.parent_landmark_id !== null && typeof lm.parent_landmark_id !== 'string')
    ) {
      throwProofError('E_PROOF_INVALID_ARTIFACT_IR', 'Malformed SemanticLandmarkNode');
    }
    if (
      lm.heading_level !== null &&
      (typeof lm.heading_level !== 'number' ||
        !Number.isInteger(lm.heading_level) ||
        lm.heading_level < 1 ||
        lm.heading_level > 6)
    ) {
      throwProofError(
        'E_PROOF_INVALID_ARTIFACT_IR',
        `SemanticLandmarkNode "${lm.node_id}".heading_level must be null or integer in [1, 6]`
      );
    }
  }

  for (const vc of artifact.viewport_checks) {
    if (
      !isPlainObject(vc) ||
      typeof vc.viewport_width_px !== 'number' ||
      !Number.isFinite(vc.viewport_width_px) ||
      vc.viewport_width_px <= 0 ||
      typeof vc.viewport_height_px !== 'number' ||
      !Number.isFinite(vc.viewport_height_px) ||
      vc.viewport_height_px <= 0 ||
      typeof vc.scroll_width_px !== 'number' ||
      !Number.isFinite(vc.scroll_width_px) ||
      vc.scroll_width_px < 0 ||
      !Array.isArray(vc.clipped_node_ids) ||
      !Array.isArray(vc.overlapping_pairs)
    ) {
      throwProofError('E_PROOF_INVALID_ARTIFACT_IR', 'Malformed ViewportConstraint');
    }
  }
}

function resolveAllowedTokenSetForDigest(
  digest: ContentDigest,
  options?: ProofVerifierOptions
): AllowedDesignTokenSet | undefined {
  if (options?.resolveAllowedTokenSet) {
    const resolved = options.resolveAllowedTokenSet(digest);
    if (resolved) return resolved;
  }
  const sets = options?.allowedTokenSets;
  if (!sets) return undefined;
  const urn = formatContentDigestUrn(digest);
  if (sets instanceof Map) {
    return sets.get(urn) ?? sets.get(digest.digest_hex);
  }
  const record = sets as Readonly<Record<string, AllowedDesignTokenSet>>;
  return record[urn] ?? record[digest.digest_hex];
}

function isTokenInAllowedSet(
  token: DesignTokenBinding,
  allowedSet: AllowedDesignTokenSet
): boolean {
  const entry =
    allowedSet instanceof Map
      ? allowedSet.get(token.token_id)
      : (allowedSet as Readonly<Record<string, string | readonly string[]>>)[token.token_id];
  if (entry === undefined) return false;
  if (Array.isArray(entry)) {
    return entry.includes(token.bound_value);
  }
  return entry === token.bound_value;
}

function runTarjanScc(
  vertices: readonly string[],
  adj: ReadonlyMap<string, readonly string[]>
): string[][] {
  let index = 0;
  const indices = new Map<string, number>();
  const lowlink = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const sccs: string[][] = [];

  function strongConnect(v: string): void {
    indices.set(v, index);
    lowlink.set(v, index);
    index++;
    stack.push(v);
    onStack.add(v);

    const neighbors = adj.get(v) ?? [];
    for (const w of neighbors) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!));
      }
    }

    if (lowlink.get(v) === indices.get(v)) {
      const comp: string[] = [];
      while (true) {
        const w = stack.pop()!;
        onStack.delete(w);
        comp.push(w);
        if (w === v) break;
      }
      comp.sort(compareUtf16);
      sccs.push(comp);
    }
  }

  for (const v of vertices) {
    if (!indices.has(v)) {
      strongConnect(v);
    }
  }
  return sccs;
}

/**
 * Pure deterministic validation of VerifiableArtifactIR across all 5 verification passes
 * (INV-PROOF-001, INV-PROOF-002, INV-PROOF-003).
 */
export function validateDesignA11yPureImpl(
  input: VerifiableArtifactIR,
  _ctx?: ContractExecutionContext,
  options?: ProofVerifierOptions
): DesignA11yCheckReport {
  assertValidArtifactIr(input);

  const witnesses: CounterexampleWitness[] = [];

  // Pass 1: Design Token Literal-Override Prohibition (INV-PROOF-002)
  const sortedTokens = [...input.design_tokens].sort((a, b) => {
    const c1 = compareUtf16(a.token_id, b.token_id);
    if (c1 !== 0) return c1;
    const c2 = compareUtf16(a.token_category, b.token_category);
    if (c2 !== 0) return c2;
    return compareUtf16(a.bound_value, b.bound_value);
  });

  for (const token of sortedTokens) {
    if (token.is_raw_literal_override) {
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_DESIGN_TOKEN_VIOLATION',
          invariant_id: 'INV-PROOF-002',
          target_node_id: token.token_id,
          property_path: `design_tokens[${token.token_id}].is_raw_literal_override`,
          observed_value: `raw_literal_override=true (${token.bound_value})`,
          expected_constraint: 'is_raw_literal_override == false',
        })
      );
      continue;
    }

    const allowedSet = resolveAllowedTokenSetForDigest(token.allowed_token_set_digest, options);
    if (allowedSet !== undefined) {
      if (!isTokenInAllowedSet(token, allowedSet)) {
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: 'E_PROOF_DESIGN_TOKEN_VIOLATION',
            invariant_id: 'INV-PROOF-002',
            target_node_id: token.token_id,
            property_path: `design_tokens[${token.token_id}].bound_value`,
            observed_value: `${token.token_id}=${token.bound_value}`,
            expected_constraint: `token present in pinned set ${formatContentDigestUrn(token.allowed_token_set_digest)}`,
          })
        );
      }
    } else if (options?.requirePinnedTokenSet) {
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_DESIGN_TOKEN_VIOLATION',
          invariant_id: 'INV-PROOF-002',
          target_node_id: token.token_id,
          property_path: `design_tokens[${token.token_id}].allowed_token_set_digest`,
          observed_value: formatContentDigestUrn(token.allowed_token_set_digest),
          expected_constraint: 'allowed_token_set_digest must resolve to a pinned S02 token set',
        })
      );
    }
  }

  // Interactive node set V_int
  const interactiveNodeIds = new Set<string>();
  for (const lm of input.landmarks) {
    if (lm.landmark_role === 'INTERACTIVE') {
      interactiveNodeIds.add(lm.node_id);
    }
  }
  for (const edge of input.focus_edges) {
    interactiveNodeIds.add(edge.from_node_id);
    interactiveNodeIds.add(edge.to_node_id);
  }

  // Pass 2: WCAG 2.2 AA / AAA Contrast & Interactive Target-Size (INV-PROOF-003)
  const isAAA = input.conformance_level === 'WCAG_22_AAA';
  const minTargetMilli = isAAA ? 44000 : 24000;
  const sortedStyleNodes = [...input.style_nodes].sort((a, b) =>
    compareUtf16(a.node_id, b.node_id)
  );

  for (const node of sortedStyleNodes) {
    const ratioMilli = computeContrastRatioMilli(node.fg_srgb_hex, node.bg_srgb_hex);
    const isLargeText =
      node.font_size_px_milli >= 24000 ||
      (node.font_weight >= 700 && node.font_size_px_milli >= 18660);

    const requiredContrastMilli = node.is_ui_component
      ? 3000
      : isLargeText
        ? isAAA
          ? 4500
          : 3000
        : isAAA
          ? 7000
          : 4500;

    if (ratioMilli < requiredContrastMilli) {
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_WCAG_CONTRAST_FAILED',
          invariant_id: 'INV-PROOF-003',
          target_node_id: node.node_id,
          property_path: `style_nodes[${node.node_id}].contrast_ratio_milli`,
          observed_value: `${ratioMilli} (${node.fg_srgb_hex} on ${node.bg_srgb_hex})`,
          expected_constraint: `>= ${requiredContrastMilli} (${input.conformance_level})`,
        })
      );
    }

    if (node.is_ui_component || interactiveNodeIds.has(node.node_id)) {
      if (
        node.bounding_width_px_milli < minTargetMilli ||
        node.bounding_height_px_milli < minTargetMilli
      ) {
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: 'E_PROOF_WCAG_CONTRAST_FAILED',
            invariant_id: 'INV-PROOF-003',
            target_node_id: node.node_id,
            property_path: `style_nodes[${node.node_id}].bounding_box_px_milli`,
            observed_value: `${node.bounding_width_px_milli}x${node.bounding_height_px_milli}`,
            expected_constraint: `>= ${minTargetMilli}x${minTargetMilli} (${input.conformance_level})`,
          })
        );
      }
    }
  }

  // Pass 3: Focus Graph Reachability (BFS) & Trap-Freedom (Tarjan SCC)
  const sortedInteractive = [...interactiveNodeIds].sort(compareUtf16);
  const allFocusVerticesSet = new Set<string>(sortedInteractive);
  if (input.initial_focus_node_id !== null && input.initial_focus_node_id.length > 0) {
    allFocusVerticesSet.add(input.initial_focus_node_id);
  }
  const allFocusVertices = [...allFocusVerticesSet].sort(compareUtf16);

  const sortedEdges: FocusGraphEdge[] = [...input.focus_edges].sort((a, b) => {
    const c1 = compareUtf16(a.from_node_id, b.from_node_id);
    if (c1 !== 0) return c1;
    if (a.tab_index !== b.tab_index) return a.tab_index - b.tab_index;
    return compareUtf16(a.to_node_id, b.to_node_id);
  });

  const adj = new Map<string, string[]>();
  for (const v of allFocusVertices) {
    adj.set(v, []);
  }
  for (const edge of sortedEdges) {
    const list = adj.get(edge.from_node_id) ?? [];
    list.push(edge.to_node_id);
    adj.set(edge.from_node_id, list);
  }

  let focusReachableCount = 0;
  if (sortedInteractive.length > 0) {
    if (!input.initial_focus_node_id || input.initial_focus_node_id.length === 0) {
      for (const nid of sortedInteractive) {
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: 'E_PROOF_FOCUS_GRAPH_CYCLE_OR_UNREACHABLE',
            invariant_id: 'INV-PROOF-003',
            target_node_id: nid,
            property_path: 'initial_focus_node_id',
            observed_value: 'null',
            expected_constraint: 'non-null initial_focus_node_id reaching all interactive nodes',
          })
        );
      }
    } else {
      const visited = new Set<string>([input.initial_focus_node_id]);
      const queue: string[] = [input.initial_focus_node_id];
      let head = 0;
      while (head < queue.length) {
        const curr = queue[head++]!;
        for (const next of adj.get(curr) ?? []) {
          if (!visited.has(next)) {
            visited.add(next);
            queue.push(next);
          }
        }
      }

      for (const nid of sortedInteractive) {
        if (visited.has(nid)) {
          focusReachableCount++;
        } else {
          witnesses.push(
            buildCounterexampleWitness({
              rule_id: 'E_PROOF_FOCUS_GRAPH_CYCLE_OR_UNREACHABLE',
              invariant_id: 'INV-PROOF-003',
              target_node_id: nid,
              property_path: `focus_edges.reachability[${nid}]`,
              observed_value: 'UNREACHABLE',
              expected_constraint: `reachable from initial_focus_node_id="${input.initial_focus_node_id}"`,
            })
          );
        }
      }
    }
  }

  if (allFocusVertices.length > 0) {
    const sccs = runTarjanScc(allFocusVertices, adj);
    for (const comp of sccs) {
      const hasSelfLoop =
        comp.length === 1 &&
        sortedEdges.some((e) => e.from_node_id === comp[0] && e.to_node_id === comp[0]);
      if (comp.length > 1 || hasSelfLoop) {
        const compSet = new Set(comp);
        const hasTrapExit = sortedEdges.some(
          (e) =>
            compSet.has(e.from_node_id) &&
            !compSet.has(e.to_node_id) &&
            e.is_keyboard_trap_exit === true
        );
        if (!hasTrapExit) {
          witnesses.push(
            buildCounterexampleWitness({
              rule_id: 'E_PROOF_FOCUS_GRAPH_CYCLE_OR_UNREACHABLE',
              invariant_id: 'INV-PROOF-003',
              target_node_id: comp[0],
              property_path: `focus_edges.scc[${comp.join(',')}]`,
              observed_value: `TRAP_SCC(${comp.join(',')})`,
              expected_constraint:
                'non-trivial SCC must have >= 1 outgoing edge with is_keyboard_trap_exit == true',
            })
          );
        }
      }
    }
  }

  // Pass 4: Semantic Landmark & Heading Monotonicity
  const landmarkById = new Map<string, SemanticLandmarkNode>();
  for (const lm of input.landmarks) {
    if (landmarkById.has(lm.node_id)) {
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_LANDMARK_VIOLATION',
          invariant_id: 'INV-PROOF-003',
          target_node_id: lm.node_id,
          property_path: `landmarks[${lm.node_id}].node_id`,
          observed_value: 'DUPLICATE_NODE_ID',
          expected_constraint: 'unique landmark node_id',
        })
      );
    } else {
      landmarkById.set(lm.node_id, lm);
    }
  }

  const topLevelMains = input.landmarks.filter(
    (l) => l.landmark_role === 'MAIN' && l.parent_landmark_id === null
  );
  if (topLevelMains.length !== 1) {
    witnesses.push(
      buildCounterexampleWitness({
        rule_id: 'E_PROOF_LANDMARK_VIOLATION',
        invariant_id: 'INV-PROOF-003',
        target_node_id: topLevelMains[0]?.node_id ?? input.artifact_id,
        property_path: 'landmarks.MAIN',
        observed_value: String(topLevelMains.length),
        expected_constraint: 'exactly 1 top-level MAIN landmark',
      })
    );
  }

  const topLevelBanners = input.landmarks.filter(
    (l) => l.landmark_role === 'BANNER' && l.parent_landmark_id === null
  );
  if (topLevelBanners.length > 1) {
    witnesses.push(
      buildCounterexampleWitness({
        rule_id: 'E_PROOF_LANDMARK_VIOLATION',
        invariant_id: 'INV-PROOF-003',
        target_node_id: topLevelBanners[1].node_id,
        property_path: 'landmarks.BANNER',
        observed_value: String(topLevelBanners.length),
        expected_constraint: '<= 1 top-level BANNER landmark',
      })
    );
  }

  const topLevelContentInfos = input.landmarks.filter(
    (l) => l.landmark_role === 'CONTENTINFO' && l.parent_landmark_id === null
  );
  if (topLevelContentInfos.length > 1) {
    witnesses.push(
      buildCounterexampleWitness({
        rule_id: 'E_PROOF_LANDMARK_VIOLATION',
        invariant_id: 'INV-PROOF-003',
        target_node_id: topLevelContentInfos[1].node_id,
        property_path: 'landmarks.CONTENTINFO',
        observed_value: String(topLevelContentInfos.length),
        expected_constraint: '<= 1 top-level CONTENTINFO landmark',
      })
    );
  }

  let prevHeadingLevel: number | null = null;
  for (const lm of input.landmarks) {
    if (lm.landmark_role === 'INTERACTIVE' && lm.accessible_name.trim().length === 0) {
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_LANDMARK_VIOLATION',
          invariant_id: 'INV-PROOF-003',
          target_node_id: lm.node_id,
          property_path: `landmarks[${lm.node_id}].accessible_name`,
          observed_value: '""',
          expected_constraint: 'non-empty accessible_name for INTERACTIVE landmark',
        })
      );
    }

    if (lm.parent_landmark_id !== null) {
      const parent = landmarkById.get(lm.parent_landmark_id);
      if (!parent) {
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: 'E_PROOF_LANDMARK_VIOLATION',
            invariant_id: 'INV-PROOF-003',
            target_node_id: lm.node_id,
            property_path: `landmarks[${lm.node_id}].parent_landmark_id`,
            observed_value: lm.parent_landmark_id,
            expected_constraint: 'existing parent_landmark_id',
          })
        );
      } else {
        // Check parent cycle
        const seenParents = new Set<string>([lm.node_id]);
        let cursor: SemanticLandmarkNode | undefined = parent;
        while (cursor) {
          if (seenParents.has(cursor.node_id)) {
            witnesses.push(
              buildCounterexampleWitness({
                rule_id: 'E_PROOF_LANDMARK_VIOLATION',
                invariant_id: 'INV-PROOF-003',
                target_node_id: lm.node_id,
                property_path: `landmarks[${lm.node_id}].parent_landmark_id`,
                observed_value: `CYCLE(${cursor.node_id})`,
                expected_constraint: 'acyclic landmark hierarchy',
              })
            );
            break;
          }
          seenParents.add(cursor.node_id);
          cursor =
            cursor.parent_landmark_id !== null
              ? landmarkById.get(cursor.parent_landmark_id)
              : undefined;
        }
        if (
          lm.heading_level !== null &&
          parent.heading_level !== null &&
          lm.heading_level > parent.heading_level + 1
        ) {
          witnesses.push(
            buildCounterexampleWitness({
              rule_id: 'E_PROOF_LANDMARK_VIOLATION',
              invariant_id: 'INV-PROOF-003',
              target_node_id: lm.node_id,
              property_path: `landmarks[${lm.node_id}].heading_level`,
              observed_value: `h${lm.heading_level} under parent h${parent.heading_level}`,
              expected_constraint: `heading_level <= ${parent.heading_level + 1}`,
            })
          );
        }
      }
    }

    if (lm.heading_level !== null) {
      if (prevHeadingLevel !== null && lm.heading_level > prevHeadingLevel + 1) {
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: 'E_PROOF_LANDMARK_VIOLATION',
            invariant_id: 'INV-PROOF-003',
            target_node_id: lm.node_id,
            property_path: `landmarks[${lm.node_id}].heading_level`,
            observed_value: `h${lm.heading_level} after h${prevHeadingLevel}`,
            expected_constraint: `heading_level <= ${prevHeadingLevel + 1}`,
          })
        );
      }
      prevHeadingLevel = lm.heading_level;
    }
  }

  // Pass 5: Multi-Breakpoint Viewport Reflow
  const sortedViewports = [...input.viewport_checks].sort((a, b) => {
    if (a.viewport_width_px !== b.viewport_width_px) {
      return a.viewport_width_px - b.viewport_width_px;
    }
    return a.viewport_height_px - b.viewport_height_px;
  });

  for (const vc of sortedViewports) {
    const vpLabel = `${vc.viewport_width_px}x${vc.viewport_height_px}`;
    if (vc.scroll_width_px > vc.viewport_width_px) {
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_VIEWPORT_REFLOW_FAILED',
          invariant_id: 'INV-PROOF-003',
          target_node_id: vpLabel,
          property_path: `viewport_checks[${vpLabel}].scroll_width_px`,
          observed_value: String(vc.scroll_width_px),
          expected_constraint: `<= ${vc.viewport_width_px}`,
        })
      );
    }
    if (vc.clipped_node_ids.length > 0) {
      const sortedClipped = [...vc.clipped_node_ids].sort(compareUtf16);
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_VIEWPORT_REFLOW_FAILED',
          invariant_id: 'INV-PROOF-003',
          target_node_id: sortedClipped[0],
          property_path: `viewport_checks[${vpLabel}].clipped_node_ids`,
          observed_value: sortedClipped.join(','),
          expected_constraint: '[]',
        })
      );
    }
    if (vc.overlapping_pairs.length > 0) {
      const sortedOverlaps = [...vc.overlapping_pairs].sort(compareUtf16);
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_VIEWPORT_REFLOW_FAILED',
          invariant_id: 'INV-PROOF-003',
          target_node_id: vpLabel,
          property_path: `viewport_checks[${vpLabel}].overlapping_pairs`,
          observed_value: sortedOverlaps.join(','),
          expected_constraint: '[]',
        })
      );
    }
  }

  const canonicalWitnesses = sortCounterexampleWitnesses(witnesses);
  return {
    passed: canonicalWitnesses.length === 0,
    artifact_digest: deepClone(input.artifact_digest),
    contrast_checks_count: sortedStyleNodes.length,
    focus_reachable_count: focusReachableCount,
    token_checks_count: sortedTokens.length,
    witnesses: canonicalWitnesses,
  };
}

/**
 * Compiles VerifiableArtifactIR against design-token and WCAG 2.2 invariants,
 * issuing a signed DESIGN_A11Y or COUNTEREXAMPLE_WITNESS ProofReceipt.
 */
export function compileDesignA11yProofImpl(
  input: CompileDesignA11yInput,
  emitEvent: (event: ProofVerifierEvent) => void,
  ctx?: ContractExecutionContext,
  options?: ProofVerifierOptions
): DesignA11yProofResult {
  if (!input || typeof input !== 'object' || !input.artifact) {
    throwProofError('E_PROOF_INVALID_ARTIFACT_IR', 'Missing CompileDesignA11yInput or artifact');
  }

  assertValidArtifactIr(input.artifact);

  authorizeProofCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-PROOF-COMPILE',
    targetCoord: input.artifact.target_coord,
    requiredLatticeScope: input.lattice_scope,
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    inputRootKeySet: input.root_key_set,
    inputFrontier: input.revocation_frontier,
    ctx,
    options,
  });

  // Ensure input.lattice_scope covers artifact.target_coord
  const targetExactScope = buildExactLatticeScope(input.artifact.target_coord);
  if (!isLatticeScopeRefinedBy(targetExactScope, input.lattice_scope)) {
    throwProofError(
      'E_PROOF_UNAUTHORIZED_CAPABILITY',
      'CompileDesignA11yInput.lattice_scope does not cover artifact.target_coord'
    );
  }

  // Strict Separation of Duties (INV-PROOF-008)
  if (input.verifier_principal.id === input.proposer_principal_id) {
    throwProofError(
      'E_PROOF_SELF_ATTESTATION_FORBIDDEN',
      `Verifier "${input.verifier_principal.id}" cannot self-attest own proposal`
    );
  }

  if (
    input.revocation_frontier.revoked_principal_ids.includes(input.verifier_principal.id) ||
    input.revocation_frontier.revoked_key_ids.includes(input.verifier_principal.key_id)
  ) {
    throwProofError(
      'E_PROOF_UNAUTHORIZED_CAPABILITY',
      `Verifier "${input.verifier_principal.id}" or key "${input.verifier_principal.key_id}" is revoked`
    );
  }

  const report = validateDesignA11yPureImpl(input.artifact, ctx, options);
  const issuedAtUtcMs = Math.floor(input.eval_time_ns / 1_000_000);

  if (report.passed) {
    const proof_receipt = buildSignedProofReceipt({
      proof_kind: 'DESIGN_A11Y',
      artifact_digest: input.artifact.artifact_digest,
      predicate_id: 'OC-PROOF-DESIGN-A11Y',
      lattice_scope: input.lattice_scope,
      verifier_principal: input.verifier_principal,
      proposer_principal_id: input.proposer_principal_id,
      issued_at_tx: input.eval_tx,
      valid_until_tx: input.valid_until_tx,
      issued_at_utc_ms: issuedAtUtcMs,
      valid_until_utc_ms: input.valid_until_utc_ms,
      counterexample_digest: null,
      merkle_root: input.merkle_root,
      merkle_leaf_index: input.merkle_leaf_index,
      merkle_inclusion_path: input.merkle_inclusion_path,
      fallbackSignature: input.verifier_signature,
      options,
    });

    const result: DesignA11yProofResult = {
      passed: true,
      report,
      proof_receipt,
      counterexamples: [],
    };
    emitEvent({
      event_id: 'OC-EVT-PROOF-DESIGN-A11Y-COMPILED',
      emission_guarantee: 'exactly-once-ledger',
      payload: result,
    });
    return result;
  }

  const bundle_digest = computeCounterexampleBundleDigest({
    artifact_digest: input.artifact.artifact_digest,
    target_coord: input.artifact.target_coord,
    witnesses: report.witnesses,
  });

  const proof_receipt = buildSignedProofReceipt({
    proof_kind: 'COUNTEREXAMPLE_WITNESS',
    artifact_digest: input.artifact.artifact_digest,
    predicate_id: 'OC-PROOF-COUNTEREXAMPLE',
    lattice_scope: input.lattice_scope,
    verifier_principal: input.verifier_principal,
    proposer_principal_id: input.proposer_principal_id,
    issued_at_tx: input.eval_tx,
    valid_until_tx: input.valid_until_tx,
    issued_at_utc_ms: issuedAtUtcMs,
    valid_until_utc_ms: input.valid_until_utc_ms,
    counterexample_digest: bundle_digest,
    merkle_root: input.merkle_root,
    merkle_leaf_index: input.merkle_leaf_index,
    merkle_inclusion_path: input.merkle_inclusion_path,
    fallbackSignature: input.verifier_signature,
    options,
  });

  const witnessBundle: CounterexampleWitnessBundle = {
    artifact_digest: deepClone(input.artifact.artifact_digest),
    target_coord: deepClone(input.artifact.target_coord),
    witnesses: deepClone(report.witnesses),
    bundle_digest,
    counterexample_receipt: deepClone(proof_receipt),
  };

  emitEvent({
    event_id: 'OC-EVT-PROOF-DESIGN-A11Y-FAILED',
    emission_guarantee: 'exactly-once-ledger',
    payload: witnessBundle,
  });

  return {
    passed: false,
    report,
    proof_receipt,
    counterexamples: deepClone(report.witnesses),
  };
}
