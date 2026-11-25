import {
  AxisKind_VARIANTS,
  type AxisKind,
  type AxisPoset,
  type LatticeCoord,
} from '@objectcore/graph-contracts';
import type { AxisScope, LatticeScopeDescriptor } from '@objectcore/tcb-contracts';
import { compareUtf16 } from './canonical.js';
import { throwLatticeError } from './errors.js';

export const UNIVERSAL_TOP = '*';

export const AXIS_TO_COORD_KEY: Record<AxisKind, keyof LatticeCoord> = {
  B: 'brand',
  R: 'region',
  L: 'locale',
  C: 'channel',
};

export interface CompiledAxisPoset {
  readonly axis: AxisKind;
  readonly raw: AxisPoset;
  readonly elements: ReadonlySet<string>;
  readonly depths: ReadonlyMap<string, number>;
  readonly ancestors: ReadonlyMap<string, ReadonlySet<string>>;
}

/** Validates acyclicity and universal top reachability via Kahn topological sort and compiles depths/ancestors. */
export function compileAxisPoset(poset: AxisPoset): CompiledAxisPoset {
  if (!AxisKind_VARIANTS.includes(poset.axis)) {
    throwLatticeError('E_GRAPH_INVALID_TOP_ELEMENT', `Unsupported axis kind: ${String(poset.axis)}`);
  }
  if (poset.top_element !== UNIVERSAL_TOP) {
    throwLatticeError(
      'E_GRAPH_INVALID_TOP_ELEMENT',
      `Axis ${poset.axis} top_element must be "${UNIVERSAL_TOP}", got "${String(poset.top_element)}"`
    );
  }

  const elements = new Set<string>([UNIVERSAL_TOP]);
  const parentsMap = new Map<string, string[]>();
  const childrenMap = new Map<string, string[]>();

  const ensureNode = (id: string) => {
    elements.add(id);
    if (!parentsMap.has(id)) parentsMap.set(id, []);
    if (!childrenMap.has(id)) childrenMap.set(id, []);
  };
  ensureNode(UNIVERSAL_TOP);

  const rawEdges = poset.parent_edges ?? {};
  for (const child of Object.keys(rawEdges).sort(compareUtf16)) {
    ensureNode(child);
    const seenParents = new Set<string>();
    const rawParents = rawEdges[child] ?? [];
    for (const parent of rawParents) {
      ensureNode(parent);
      if (!seenParents.has(parent)) {
        seenParents.add(parent);
        parentsMap.get(child)!.push(parent);
        childrenMap.get(parent)!.push(child);
      }
    }
  }

  // Kahn's topological sort from maximal elements (inDegree === 0 in parent -> child)
  const inDegree = new Map<string, number>();
  const queue: string[] = [];
  for (const node of [...elements].sort(compareUtf16)) {
    const deg = parentsMap.get(node)!.length;
    inDegree.set(node, deg);
    if (deg === 0) {
      queue.push(node);
    }
  }

  const topoOrder: string[] = [];
  let head = 0;
  while (head < queue.length) {
    const current = queue[head++]!;
    topoOrder.push(current);
    const children = [...childrenMap.get(current)!].sort(compareUtf16);
    for (const child of children) {
      const nextDeg = inDegree.get(child)! - 1;
      inDegree.set(child, nextDeg);
      if (nextDeg === 0) {
        queue.push(child);
      }
    }
  }

  if (topoOrder.length < elements.size) {
    throwLatticeError(
      'E_GRAPH_AXIS_CYCLE',
      `Cycle detected in AxisPoset for axis "${poset.axis}"`
    );
  }

  // Verify universal top reachability: "*" must be the unique node with 0 parents
  if (parentsMap.get(UNIVERSAL_TOP)!.length > 0) {
    throwLatticeError(
      'E_GRAPH_INVALID_TOP_ELEMENT',
      `Universal top "${UNIVERSAL_TOP}" for axis "${poset.axis}" must not have parent edges`
    );
  }
  for (const node of elements) {
    if (node !== UNIVERSAL_TOP && parentsMap.get(node)!.length === 0) {
      throwLatticeError(
        'E_GRAPH_INVALID_TOP_ELEMENT',
        `Element "${node}" in axis "${poset.axis}" cannot reach universal top "${UNIVERSAL_TOP}"`
      );
    }
  }

  // Compute longest-path depth and transitive ancestor closures in topological order
  const depths = new Map<string, number>();
  const ancestors = new Map<string, ReadonlySet<string>>();

  for (const node of topoOrder) {
    if (node === UNIVERSAL_TOP) {
      depths.set(UNIVERSAL_TOP, 0);
      ancestors.set(UNIVERSAL_TOP, new Set([UNIVERSAL_TOP]));
      continue;
    }
    const parents = parentsMap.get(node)!;
    let maxParentDepth = 0;
    const ancSet = new Set<string>([node]);
    for (const parent of parents) {
      const pDepth = depths.get(parent)!;
      if (pDepth > maxParentDepth) {
        maxParentDepth = pDepth;
      }
      for (const anc of ancestors.get(parent)!) {
        ancSet.add(anc);
      }
    }
    depths.set(node, 1 + maxParentDepth);
    ancestors.set(node, ancSet);
  }

  // Store a defensive canonical copy of parent_edges
  const normalizedEdges: Record<string, string[]> = {};
  for (const node of [...elements].sort(compareUtf16)) {
    normalizedEdges[node] = [...parentsMap.get(node)!].sort(compareUtf16);
  }

  return {
    axis: poset.axis,
    raw: {
      axis: poset.axis,
      top_element: UNIVERSAL_TOP,
      parent_edges: normalizedEdges,
    },
    elements,
    depths,
    ancestors,
  };
}

export function createDefaultAxisPoset(axis: AxisKind): CompiledAxisPoset {
  return compileAxisPoset({
    axis,
    top_element: UNIVERSAL_TOP,
    parent_edges: { [UNIVERSAL_TOP]: [] },
  });
}

export function coordEquals(a: LatticeCoord, b: LatticeCoord): boolean {
  return (
    a.brand === b.brand &&
    a.region === b.region &&
    a.locale === b.locale &&
    a.channel === b.channel
  );
}

/**
 * 4D BRLC product lattice poset registry.
 */
export class ProductLatticeRegistry {
  private readonly posets: Record<AxisKind, CompiledAxisPoset>;

  constructor(initialPosets?: Partial<Record<AxisKind, AxisPoset>>) {
    this.posets = {
      B: initialPosets?.B ? compileAxisPoset(initialPosets.B) : createDefaultAxisPoset('B'),
      R: initialPosets?.R ? compileAxisPoset(initialPosets.R) : createDefaultAxisPoset('R'),
      L: initialPosets?.L ? compileAxisPoset(initialPosets.L) : createDefaultAxisPoset('L'),
      C: initialPosets?.C ? compileAxisPoset(initialPosets.C) : createDefaultAxisPoset('C'),
    };
  }

  registerPoset(poset: AxisPoset): CompiledAxisPoset {
    const compiled = compileAxisPoset(poset);
    this.posets[poset.axis] = compiled;
    return compiled;
  }

  getCompiledPoset(axis: AxisKind): CompiledAxisPoset {
    return this.posets[axis];
  }

  getAxisDepth(axis: AxisKind, element: string): number {
    if (element === UNIVERSAL_TOP) return 0;
    const compiled = this.posets[axis];
    return compiled.depths.get(element) ?? 1;
  }

  getAxisAncestors(axis: AxisKind, element: string): ReadonlySet<string> {
    if (element === UNIVERSAL_TOP) return new Set([UNIVERSAL_TOP]);
    const compiled = this.posets[axis];
    return compiled.ancestors.get(element) ?? new Set([element, UNIVERSAL_TOP]);
  }

  /** Returns true iff narrow <=_k wide in axis k. */
  isAxisLessOrEqual(axis: AxisKind, narrow: string, wide: string): boolean {
    if (narrow === wide || wide === UNIVERSAL_TOP) return true;
    return this.getAxisAncestors(axis, narrow).has(wide);
  }

  /** Returns true iff narrow <_k wide in axis k. */
  isAxisStrictLess(axis: AxisKind, narrow: string, wide: string): boolean {
    return narrow !== wide && this.isAxisLessOrEqual(axis, narrow, wide);
  }

  /** Componentwise product lattice specialization: narrow ⊑ wide. */
  isCoordLessOrEqual(narrow: LatticeCoord, wide: LatticeCoord): boolean {
    return (
      this.isAxisLessOrEqual('B', narrow.brand, wide.brand) &&
      this.isAxisLessOrEqual('R', narrow.region, wide.region) &&
      this.isAxisLessOrEqual('L', narrow.locale, wide.locale) &&
      this.isAxisLessOrEqual('C', narrow.channel, wide.channel)
    );
  }

  /** Strict product lattice specialization: narrow ⊏ wide. */
  isCoordStrictLess(narrow: LatticeCoord, wide: LatticeCoord): boolean {
    return !coordEquals(narrow, wide) && this.isCoordLessOrEqual(narrow, wide);
  }

  /** 4D specificity depth vector [depth_B, depth_R, depth_L, depth_C]. */
  getSpecVector(coord: LatticeCoord): readonly [number, number, number, number] {
    return [
      this.getAxisDepth('B', coord.brand),
      this.getAxisDepth('R', coord.region),
      this.getAxisDepth('L', coord.locale),
      this.getAxisDepth('C', coord.channel),
    ];
  }

  getTotalSpecificity(coord: LatticeCoord): number {
    const [b, r, l, c] = this.getSpecVector(coord);
    return b + r + l + c;
  }

  /**
   * Spec 02 §2.2 step 6: Expands each axis element x_k of coord into its poset ancestor closure
   * ↑_k(x_k) ∩ cap_token.lattice_scope[k] for S01::VerifyCapability, falling back to [x_k] if empty.
   */
  expandRequiredLatticeScope(
    coord: LatticeCoord,
    tokenScope: LatticeScopeDescriptor
  ): LatticeScopeDescriptor {
    const expandAxis = (axis: AxisKind, element: string, scope: AxisScope): AxisScope => {
      if (scope.mode === 'ALL') {
        return { mode: 'EXACT_SET', values: [element] };
      }
      const ancestors = this.getAxisAncestors(axis, element);
      const admitted = scope.values
        .filter((val) => ancestors.has(val))
        .sort(compareUtf16);
      const deduped = [...new Set(admitted)];
      return {
        mode: 'EXACT_SET',
        values: deduped.length > 0 ? deduped : [element],
      };
    };

    return {
      brand: expandAxis('B', coord.brand, tokenScope.brand),
      region: expandAxis('R', coord.region, tokenScope.region),
      locale: expandAxis('L', coord.locale, tokenScope.locale),
      channel: expandAxis('C', coord.channel, tokenScope.channel),
    };
  }
}
