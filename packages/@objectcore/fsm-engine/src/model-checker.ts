import {
  StateKind_VARIANTS,
  type FSMEventSpec,
  type ModelCheckReport,
  type ModelViolationWitness,
  type ProofCarryingGuard,
  type StatechartSpec,
  type StateDef,
  type StateId,
  type TransitionDef,
} from '@objectcore/graph-contracts';
import { compareUtf16, computeSpecDigest } from './canonical.js';
import {
  MAX_CUSTOM_GUARD_STEPS,
  staticEvaluateGuardAstInConfig,
  validatePureGuardAst,
} from './guard-ast.js';
import { throwFsmError } from './types.js';

const STATE_KINDS = new Set<string>(StateKind_VARIANTS);
export const DEFAULT_MAX_STATES_CHECKED = 65_536;

export interface CompiledStatechart {
  spec: StatechartSpec;
  stateMap: Map<StateId, StateDef>;
  childrenByParent: Map<StateId, StateDef[]>;
  regionsByOrthogonal: Map<StateId, Map<string, StateDef[]>>;
  regionOrderByOrthogonal: Map<StateId, string[]>;
  guardMap: Map<string, ProofCarryingGuard>;
  eventMap: Map<string, FSMEventSpec>;
}

function getAncestors(stateMap: ReadonlyMap<StateId, StateDef>, stateId: StateId): StateId[] {
  const path: StateId[] = [];
  let curr: StateId | null = stateId;
  const seen = new Set<StateId>();
  while (curr !== null) {
    if (seen.has(curr)) break;
    seen.add(curr);
    path.push(curr);
    curr = stateMap.get(curr)?.parent_id ?? null;
  }
  return path;
}

export function findLca(
  stateMap: ReadonlyMap<StateId, StateDef>,
  a: StateId,
  b: StateId
): StateId | null {
  const ancestorsA = new Set(getAncestors(stateMap, a));
  let curr: StateId | null = b;
  while (curr !== null) {
    if (ancestorsA.has(curr)) {
      return curr;
    }
    curr = stateMap.get(curr)?.parent_id ?? null;
  }
  return null;
}

function findDirectChildUnder(
  stateMap: ReadonlyMap<StateId, StateDef>,
  descendant: StateId,
  ancestor: StateId
): StateDef | null {
  let curr: StateId | null = descendant;
  while (curr !== null) {
    const def = stateMap.get(curr);
    if (!def) return null;
    if (def.parent_id === ancestor) return def;
    curr = def.parent_id;
  }
  return null;
}

export function compileAndValidateStructure(spec: StatechartSpec): CompiledStatechart {
  if (!spec || typeof spec !== 'object') {
    throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'Missing StatechartSpec');
  }
  if (typeof spec.machine_id !== 'string' || spec.machine_id.length === 0) {
    throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'StatechartSpec.machine_id must be non-empty');
  }
  if (typeof spec.semver !== 'string' || spec.semver.length === 0) {
    throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'StatechartSpec.semver must be non-empty');
  }
  if (!Number.isSafeInteger(spec.max_rtc_microsteps) || spec.max_rtc_microsteps < 1) {
    throwFsmError(
      'E_FSM_INVALID_SPEC_STRUCTURE',
      `StatechartSpec.max_rtc_microsteps must be an integer >= 1, got ${String(spec.max_rtc_microsteps)}`
    );
  }
  if (!Array.isArray(spec.states) || spec.states.length === 0) {
    throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'StatechartSpec.states must be a non-empty array');
  }

  const stateMap = new Map<StateId, StateDef>();
  const childrenByParent = new Map<StateId, StateDef[]>();

  for (const s of spec.states) {
    if (!s || typeof s.state_id !== 'string' || s.state_id.length === 0) {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'StateDef.state_id must be a non-empty string');
    }
    if (stateMap.has(s.state_id)) {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', `Duplicate state_id "${s.state_id}"`);
    }
    if (!STATE_KINDS.has(s.kind)) {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', `Invalid StateKind "${String(s.kind)}"`);
    }
    stateMap.set(s.state_id, s);
  }

  if (!stateMap.has(spec.initial_state)) {
    throwFsmError(
      'E_FSM_INVALID_SPEC_STRUCTURE',
      `initial_state "${spec.initial_state}" does not exist in states`
    );
  }

  // Validate parent links, cycles, and build childrenByParent
  for (const s of spec.states) {
    if (s.parent_id !== null) {
      const parent = stateMap.get(s.parent_id);
      if (!parent) {
        throwFsmError(
          'E_FSM_INVALID_SPEC_STRUCTURE',
          `State "${s.state_id}" references missing parent_id "${s.parent_id}"`
        );
      }
      if (parent.kind !== 'COMPOSITE' && parent.kind !== 'ORTHOGONAL') {
        throwFsmError(
          'E_FSM_INVALID_SPEC_STRUCTURE',
          `State "${s.state_id}" parent "${parent.state_id}" has kind "${parent.kind}", expected COMPOSITE or ORTHOGONAL`
        );
      }
      const list = childrenByParent.get(s.parent_id) ?? [];
      list.push(s);
      childrenByParent.set(s.parent_id, list);
    }

    // Cycle check in hierarchy
    const visited = new Set<StateId>();
    let curr: StateId | null = s.state_id;
    while (curr !== null) {
      if (visited.has(curr)) {
        throwFsmError(
          'E_FSM_INVALID_SPEC_STRUCTURE',
          `Hierarchy cycle detected involving state "${curr}"`
        );
      }
      visited.add(curr);
      curr = stateMap.get(curr)?.parent_id ?? null;
    }
  }

  const regionsByOrthogonal = new Map<StateId, Map<string, StateDef[]>>();
  const regionOrderByOrthogonal = new Map<StateId, string[]>();

  for (const s of spec.states) {
    const children = childrenByParent.get(s.state_id) ?? [];
    if (s.kind === 'COMPOSITE') {
      if (children.length === 0) {
        throwFsmError(
          'E_FSM_INVALID_SPEC_STRUCTURE',
          `COMPOSITE state "${s.state_id}" must have at least one child`
        );
      }
      if (!s.initial_child_id || !children.some((c) => c.state_id === s.initial_child_id)) {
        throwFsmError(
          'E_FSM_INVALID_SPEC_STRUCTURE',
          `COMPOSITE state "${s.state_id}" must declare valid initial_child_id among its direct children`
        );
      }
    } else if (s.kind === 'ORTHOGONAL') {
      if (children.length < 2) {
        throwFsmError(
          'E_FSM_INVALID_SPEC_STRUCTURE',
          `ORTHOGONAL state "${s.state_id}" must have at least 2 orthogonal regions`
        );
      }
      const regionMap = new Map<string, StateDef[]>();
      const regionOrder: string[] = [];
      for (const child of children) {
        if (!child.region_id || child.region_id.length === 0) {
          throwFsmError(
            'E_FSM_INVALID_SPEC_STRUCTURE',
            `Child "${child.state_id}" of ORTHOGONAL state "${s.state_id}" must declare a non-empty region_id`
          );
        }
        let rList = regionMap.get(child.region_id);
        if (!rList) {
          rList = [];
          regionMap.set(child.region_id, rList);
          regionOrder.push(child.region_id);
        }
        rList.push(child);
      }
      if (regionOrder.length < 2) {
        throwFsmError(
          'E_FSM_INVALID_SPEC_STRUCTURE',
          `ORTHOGONAL state "${s.state_id}" must partition children into >= 2 distinct region_ids`
        );
      }
      regionsByOrthogonal.set(s.state_id, regionMap);
      regionOrderByOrthogonal.set(s.state_id, regionOrder);
    }
  }

  const eventMap = new Map<string, FSMEventSpec>();
  if (!Array.isArray(spec.events)) {
    throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'StatechartSpec.events must be an array');
  }
  for (const ev of spec.events) {
    if (!ev || typeof ev.event_type !== 'string' || ev.event_type.length === 0) {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'FSMEventSpec.event_type must be non-empty');
    }
    if (eventMap.has(ev.event_type)) {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', `Duplicate event_type "${ev.event_type}"`);
    }
    eventMap.set(ev.event_type, ev);
  }

  const guardMap = new Map<string, ProofCarryingGuard>();
  if (!Array.isArray(spec.guards)) {
    throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'StatechartSpec.guards must be an array');
  }
  for (const g of spec.guards) {
    if (!g || typeof g.guard_id !== 'string' || g.guard_id.length === 0) {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'ProofCarryingGuard.guard_id must be non-empty');
    }
    if (guardMap.has(g.guard_id)) {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', `Duplicate guard_id "${g.guard_id}"`);
    }
    validatePureGuardAst(g.predicate_expr, MAX_CUSTOM_GUARD_STEPS, 'E_FSM_INVALID_SPEC_STRUCTURE');
    guardMap.set(g.guard_id, g);
  }

  if (!Array.isArray(spec.transitions)) {
    throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'StatechartSpec.transitions must be an array');
  }
  const seenTxIds = new Set<string>();
  for (const t of spec.transitions) {
    if (!t || typeof t.transition_id !== 'string' || t.transition_id.length === 0) {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'TransitionDef.transition_id must be non-empty');
    }
    if (seenTxIds.has(t.transition_id)) {
      throwFsmError(
        'E_FSM_INVALID_SPEC_STRUCTURE',
        `Duplicate transition_id "${t.transition_id}"`
      );
    }
    seenTxIds.add(t.transition_id);

    const fromState = stateMap.get(t.from_state);
    if (!fromState) {
      throwFsmError(
        'E_FSM_INVALID_SPEC_STRUCTURE',
        `Transition "${t.transition_id}" references missing from_state "${t.from_state}"`
      );
    }
    if (fromState.kind === 'TERMINAL') {
      throwFsmError(
        'E_FSM_INVALID_SPEC_STRUCTURE',
        `TERMINAL state "${fromState.state_id}" cannot have outgoing transition "${t.transition_id}" (INV-FSM-010)`
      );
    }
    if (!stateMap.has(t.to_state)) {
      throwFsmError(
        'E_FSM_INVALID_SPEC_STRUCTURE',
        `Transition "${t.transition_id}" references missing to_state "${t.to_state}"`
      );
    }
    if (!eventMap.has(t.event_type)) {
      throwFsmError(
        'E_FSM_INVALID_SPEC_STRUCTURE',
        `Transition "${t.transition_id}" references unknown event_type "${t.event_type}"`
      );
    }
    if (!guardMap.has(t.guard_id)) {
      throwFsmError(
        'E_FSM_INVALID_SPEC_STRUCTURE',
        `Transition "${t.transition_id}" references unknown guard_id "${t.guard_id}"`
      );
    }
  }

  return {
    spec,
    stateMap,
    childrenByParent,
    regionsByOrthogonal,
    regionOrderByOrthogonal,
    guardMap,
    eventMap,
  };
}

export function expandStateEntry(
  compiled: CompiledStatechart,
  targetId: StateId,
  history?: ReadonlyMap<StateId, StateId[]>
): StateId[] {
  const result = new Set<StateId>();

  function enterDown(stateId: StateId): void {
    const def = compiled.stateMap.get(stateId);
    if (!def) return;

    if (def.kind === 'HISTORY_SHALLOW' || def.kind === 'HISTORY_DEEP') {
      const parentId = def.parent_id;
      if (parentId) {
        const saved = history?.get(parentId);
        if (saved && saved.length > 0) {
          if (def.kind === 'HISTORY_DEEP') {
            for (const s of saved) {
              result.add(s);
            }
            return;
          }
          // HISTORY_SHALLOW: re-enter the direct child of parentId from saved history
          const directSavedChild = saved.find(
            (s) => compiled.stateMap.get(s)?.parent_id === parentId
          );
          if (directSavedChild) {
            enterDown(directSavedChild);
            return;
          }
        }
        const fallback = compiled.stateMap.get(parentId)?.initial_child_id;
        if (fallback) {
          enterDown(fallback);
        }
      }
      return;
    }

    result.add(stateId);
    if (def.kind === 'COMPOSITE' && def.initial_child_id) {
      enterDown(def.initial_child_id);
    } else if (def.kind === 'ORTHOGONAL') {
      const regionMap = compiled.regionsByOrthogonal.get(stateId);
      const regionOrder = compiled.regionOrderByOrthogonal.get(stateId) ?? [];
      if (regionMap) {
        for (const regionId of regionOrder) {
          const regionChildren = regionMap.get(regionId);
          if (regionChildren && regionChildren.length > 0) {
            enterDown(regionChildren[0].state_id);
          }
        }
      }
    }
  }

  // Also include ancestors up to root and activate sibling regions if entering inside an orthogonal parent
  const ancestors = getAncestors(compiled.stateMap, targetId).reverse(); // root -> targetId
  for (let i = 0; i < ancestors.length - 1; i++) {
    const ancId = ancestors[i];
    const nextId = ancestors[i + 1];
    result.add(ancId);
    const ancDef = compiled.stateMap.get(ancId);
    if (ancDef?.kind === 'ORTHOGONAL') {
      const nextChild = compiled.stateMap.get(nextId);
      const activeRegion = nextChild?.region_id;
      const regionMap = compiled.regionsByOrthogonal.get(ancId);
      const regionOrder = compiled.regionOrderByOrthogonal.get(ancId) ?? [];
      if (regionMap) {
        for (const rId of regionOrder) {
          if (rId !== activeRegion) {
            const rChildren = regionMap.get(rId);
            if (rChildren && rChildren.length > 0) {
              enterDown(rChildren[0].state_id);
            }
          }
        }
      }
    }
  }

  enterDown(targetId);
  return [...result].sort(compareUtf16);
}

export function computeTransitionExitSet(
  compiled: CompiledStatechart,
  activeConfig: readonly StateId[],
  transition: TransitionDef
): {
  exitSet: StateId[];
  scopeRoot: StateId | null;
  intraRegionId: string | null;
} {
  if (transition.kind === 'INTERNAL') {
    return { exitSet: [], scopeRoot: null, intraRegionId: null };
  }

  const { from_state, to_state, kind } = transition;
  let lca = findLca(compiled.stateMap, from_state, to_state);

  if (lca !== null) {
    const lcaId = lca;
    const lcaDef = compiled.stateMap.get(lcaId);
    if (lcaDef?.kind === 'ORTHOGONAL' && from_state !== lcaId && to_state !== lcaId) {
      const fromDirect = findDirectChildUnder(compiled.stateMap, from_state, lcaId);
      const toDirect = findDirectChildUnder(compiled.stateMap, to_state, lcaId);
      if (fromDirect && toDirect && fromDirect.region_id && fromDirect.region_id === toDirect.region_id) {
        const regionId = fromDirect.region_id;
        const exitSet = activeConfig.filter((s) => {
          if (s === lcaId) return false;
          const dc = findDirectChildUnder(compiled.stateMap, s, lcaId);
          return dc !== null && dc.region_id === regionId;
        });
        return { exitSet, scopeRoot: lcaId, intraRegionId: regionId };
      }
    }
  }

  if (kind === 'EXTERNAL' && (from_state === to_state || lca === from_state || lca === to_state)) {
    lca = lca !== null ? (compiled.stateMap.get(lca)?.parent_id ?? null) : null;
  }

  const exitSet = activeConfig.filter((s) => {
    if (lca === null) return true;
    if (s === lca) return false;
    const anc = getAncestors(compiled.stateMap, s);
    return anc.includes(lca);
  });

  return { exitSet, scopeRoot: lca, intraRegionId: null };
}

export function applyTransitionToConfig(
  compiled: CompiledStatechart,
  activeConfig: readonly StateId[],
  transition: TransitionDef,
  history?: Map<StateId, StateId[]>
): StateId[] {
  if (transition.kind === 'INTERNAL') {
    return [...activeConfig].sort(compareUtf16);
  }

  const { exitSet, scopeRoot, intraRegionId } = computeTransitionExitSet(
    compiled,
    activeConfig,
    transition
  );
  const exitLookup = new Set(exitSet);

  // Record shallow/deep history for exited composite parents if history map provided
  if (history) {
    for (const exitedId of exitSet) {
      const def = compiled.stateMap.get(exitedId);
      if (def?.kind === 'COMPOSITE') {
        const descendants = exitSet.filter(
          (s) => s !== exitedId && getAncestors(compiled.stateMap, s).includes(exitedId)
        );
        if (descendants.length > 0) {
          history.set(exitedId, descendants);
        }
      }
    }
  }

  const nextSet = new Set<StateId>(activeConfig.filter((s) => !exitLookup.has(s)));

  // Enter path from just below scopeRoot (and within intraRegionId if intra-orthogonal) down to to_state + expandEntry(to_state)
  const expanded = expandStateEntry(compiled, transition.to_state, history);
  for (const s of expanded) {
    if (scopeRoot === null) {
      nextSet.add(s);
    } else if (intraRegionId !== null) {
      if (s === scopeRoot) {
        nextSet.add(s);
      } else {
        const dc = findDirectChildUnder(compiled.stateMap, s, scopeRoot);
        if (dc !== null && dc.region_id === intraRegionId) {
          nextSet.add(s);
        }
      }
    } else {
      // Only add states that are descendants of scopeRoot (or scopeRoot itself)
      const anc = getAncestors(compiled.stateMap, s);
      if (s === scopeRoot || anc.includes(scopeRoot)) {
        nextSet.add(s);
      }
    }
  }

  return [...nextSet].sort(compareUtf16);
}

export function getLeafStates(
  compiled: CompiledStatechart,
  activeConfig: readonly StateId[]
): StateId[] {
  const activeSet = new Set(activeConfig);
  const parentsOfActive = new Set<StateId>();
  for (const s of activeConfig) {
    const p = compiled.stateMap.get(s)?.parent_id;
    if (p && activeSet.has(p)) {
      parentsOfActive.add(p);
    }
  }
  return activeConfig.filter((s) => !parentsOfActive.has(s));
}

export function isTerminalConfig(
  compiled: CompiledStatechart,
  activeConfig: readonly StateId[]
): boolean {
  const leaves = getLeafStates(compiled, activeConfig);
  return (
    leaves.length > 0 &&
    leaves.every((s) => compiled.stateMap.get(s)?.kind === 'TERMINAL')
  );
}

export function isRestConfig(
  compiled: CompiledStatechart,
  activeConfig: readonly StateId[]
): boolean {
  const leaves = getLeafStates(compiled, activeConfig);
  return (
    leaves.length > 0 &&
    leaves.every((s) => {
      const k = compiled.stateMap.get(s)?.kind;
      return k === 'TERMINAL' || k === 'SAFE_REST';
    })
  );
}

export function getTransitionRegionKey(
  compiled: CompiledStatechart,
  fromState: StateId
): { key: string; orderIndex: number } {
  let curr: StateId | null = fromState;
  while (curr !== null) {
    const def = compiled.stateMap.get(curr);
    if (!def) break;
    if (def.parent_id !== null) {
      const parent = compiled.stateMap.get(def.parent_id);
      if (parent?.kind === 'ORTHOGONAL' && def.region_id) {
        const order = compiled.regionOrderByOrthogonal.get(parent.state_id) ?? [];
        const idx = order.indexOf(def.region_id);
        return { key: `${parent.state_id}::${def.region_id}`, orderIndex: idx >= 0 ? idx : 0 };
      }
    }
    curr = def.parent_id;
  }
  return { key: '__root__', orderIndex: 0 };
}

function configKey(config: readonly StateId[]): string {
  return config.join('|');
}

interface ConfigEdge {
  fromKey: string;
  toKey: string;
  transition: TransitionDef;
  event: FSMEventSpec;
}

function runTarjanScc(
  nodes: readonly string[],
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
    index += 1;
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
      const scc: string[] = [];
      while (true) {
        const w = stack.pop()!;
        onStack.delete(w);
        scc.push(w);
        if (w === v) break;
      }
      sccs.push(scc);
    }
  }

  for (const n of nodes) {
    if (!indices.has(n)) {
      strongConnect(n);
    }
  }
  return sccs;
}

/**
 * Pure static model checker verifying INV-FSM-001 through INV-FSM-005 & INV-FSM-010:
 * - Structural well-formedness
 * - Bounded BFS reachability from C0
 * - Deadlock detection (out-degree >= 1 + reverse-BFS from rest configurations)
 * - Tarjan SCC livelock detection (retry_bound required on zero-external-progress cycles & closed trap SCCs)
 * - Priority determinism and orthogonal exit-set conflict-freedom
 */
export function runStaticModelCheck(
  spec: StatechartSpec,
  maxStatesChecked: number = DEFAULT_MAX_STATES_CHECKED
): ModelCheckReport {
  const specDigest = computeSpecDigest(spec);
  const violations: ModelViolationWitness[] = [];

  let compiled: CompiledStatechart;
  try {
    compiled = compileAndValidateStructure(spec);
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err
        ? String((err as { code: unknown }).code)
        : 'E_FSM_INVALID_SPEC_STRUCTURE';
    const message = err instanceof Error ? err.message : String(err);
    violations.push({
      error_code: code,
      trace_configs: [],
      description: message,
    });
    return {
      passed: false,
      spec_digest: specDigest,
      checked_configurations_count: 0,
      reachable_states_count: 0,
      violations,
    };
  }

  const effectiveMaxStates =
    Number.isSafeInteger(maxStatesChecked) && maxStatesChecked > 0
      ? maxStatesChecked
      : DEFAULT_MAX_STATES_CHECKED;

  const c0 = expandStateEntry(compiled, spec.initial_state);
  const c0Key = configKey(c0);

  const configsByKey = new Map<string, StateId[]>();
  const parentTrace = new Map<string, string | null>();
  const edgesByFrom = new Map<string, ConfigEdge[]>();
  const reverseAdj = new Map<string, Set<string>>();

  configsByKey.set(c0Key, c0);
  parentTrace.set(c0Key, null);
  const queue: string[] = [c0Key];
  let headIdx = 0;
  let exploded = false;

  function buildTrace(k: string): StateId[][] {
    const trace: StateId[][] = [];
    let curr: string | null = k;
    const seen = new Set<string>();
    while (curr !== null && !seen.has(curr)) {
      seen.add(curr);
      const cfg = configsByKey.get(curr);
      if (cfg) trace.push(cfg);
      curr = parentTrace.get(curr) ?? null;
    }
    return trace.reverse();
  }

  let determinismViolationRecorded = false;
  let orthogonalConflictRecorded = false;

  while (headIdx < queue.length) {
    const currKey = queue[headIdx++];
    const currConfig = configsByKey.get(currKey)!;
    const outEdges: ConfigEdge[] = [];
    edgesByFrom.set(currKey, outEdges);

    for (const ev of spec.events) {
      const candidates = spec.transitions.filter((t) => {
        if (t.event_type !== ev.event_type) return false;
        if (!currConfig.includes(t.from_state)) return false;
        const guard = compiled.guardMap.get(t.guard_id)!;
        return staticEvaluateGuardAstInConfig(guard.predicate_expr, currConfig) !== 'FALSE';
      });

      // INV-FSM-005: Check determinism within regions and exit-set conflicts across orthogonal regions
      if (candidates.length > 1) {
        const meta = candidates.map((t) => ({
          t,
          region: getTransitionRegionKey(compiled, t.from_state),
          exitSet: new Set(computeTransitionExitSet(compiled, currConfig, t).exitSet),
        }));

        for (let i = 0; i < meta.length; i++) {
          for (let j = i + 1; j < meta.length; j++) {
            const a = meta[i];
            const b = meta[j];
            if (a.region.key === b.region.key) {
              if (a.t.priority === b.t.priority && !determinismViolationRecorded) {
                determinismViolationRecorded = true;
                violations.push({
                  error_code: 'E_FSM_NONDETERMINISTIC_TRANSITION',
                  trace_configs: buildTrace(currKey),
                  description: `Transitions "${a.t.transition_id}" and "${b.t.transition_id}" on event "${ev.event_type}" in region "${a.region.key}" share priority ${a.t.priority}`,
                });
              }
            } else {
              let overlaps = false;
              for (const s of a.exitSet) {
                if (b.exitSet.has(s)) {
                  overlaps = true;
                  break;
                }
              }
              if (overlaps) {
                const oneIsRoot = a.region.key === '__root__' || b.region.key === '__root__';
                const preemptedByPriority = oneIsRoot && a.t.priority !== b.t.priority;
                if (!preemptedByPriority && !orthogonalConflictRecorded) {
                  orthogonalConflictRecorded = true;
                  violations.push({
                    error_code: 'E_FSM_ORTHOGONAL_CONFLICT',
                    trace_configs: buildTrace(currKey),
                    description: `Orthogonal transitions "${a.t.transition_id}" (${a.region.key}) and "${b.t.transition_id}" (${b.region.key}) on event "${ev.event_type}" have overlapping exit sets`,
                  });
                }
              }
            }
          }
        }
      }

      for (const t of candidates) {
        const nextConfig = applyTransitionToConfig(compiled, currConfig, t);
        const nextKey = configKey(nextConfig);
        if (!configsByKey.has(nextKey)) {
          if (configsByKey.size >= effectiveMaxStates) {
            exploded = true;
            violations.push({
              error_code: 'E_FSM_MODEL_STATE_EXPLOSION',
              trace_configs: buildTrace(currKey),
              description: `Statechart expansion exceeded max_states_checked (${effectiveMaxStates})`,
            });
            break;
          }
          configsByKey.set(nextKey, nextConfig);
          parentTrace.set(nextKey, currKey);
          queue.push(nextKey);
        }

        outEdges.push({ fromKey: currKey, toKey: nextKey, transition: t, event: ev });
        let rev = reverseAdj.get(nextKey);
        if (!rev) {
          rev = new Set<string>();
          reverseAdj.set(nextKey, rev);
        }
        rev.add(currKey);
      }

      if (exploded) break;
    }

    if (exploded) break;
  }

  // INV-FSM-002: Reachability
  const reachableStates = new Set<StateId>();
  for (const cfg of configsByKey.values()) {
    for (const s of cfg) {
      reachableStates.add(s);
    }
  }
  const unreachable = spec.states
    .map((s) => s.state_id)
    .filter((id) => !reachableStates.has(id));
  if (unreachable.length > 0 && !exploded) {
    violations.push({
      error_code: 'E_FSM_UNREACHABLE_STATE',
      trace_configs: [c0],
      description: `Unreachable state(s): ${unreachable.join(', ')}`,
    });
  }

  // INV-FSM-003: Deadlock detection
  const allKeys = [...configsByKey.keys()];
  const restKeys = allKeys.filter((k) => isRestConfig(compiled, configsByKey.get(k)!));
  const restSet = new Set(restKeys);

  let deadlockRecorded = false;
  for (const k of allKeys) {
    if (restSet.has(k)) continue;
    const out = edgesByFrom.get(k) ?? [];
    if (out.length === 0 && !deadlockRecorded) {
      deadlockRecorded = true;
      violations.push({
        error_code: 'E_FSM_DEADLOCK_DETECTED',
        trace_configs: buildTrace(k),
        description: `Non-rest configuration [${configsByKey.get(k)!.join(', ')}] has zero outgoing transitions`,
      });
    }
  }

  if (restKeys.length > 0 && !deadlockRecorded && !exploded) {
    const canReachRest = new Set<string>(restKeys);
    const revQueue = [...restKeys];
    let rIdx = 0;
    while (rIdx < revQueue.length) {
      const target = revQueue[rIdx++];
      const preds = reverseAdj.get(target);
      if (!preds) continue;
      for (const pred of preds) {
        if (!canReachRest.has(pred)) {
          canReachRest.add(pred);
          revQueue.push(pred);
        }
      }
    }
    for (const k of allKeys) {
      if (!canReachRest.has(k)) {
        deadlockRecorded = true;
        violations.push({
          error_code: 'E_FSM_DEADLOCK_DETECTED',
          trace_configs: buildTrace(k),
          description: `Configuration [${configsByKey.get(k)!.join(', ')}] cannot reach any TERMINAL or SAFE_REST configuration`,
        });
        break;
      }
    }
  }

  // INV-FSM-004: Tarjan SCC livelock detection
  // 1) Zero-external-progress subgraph G_auto (is_internal === true OR self-loop C -> C)
  const autoAdj = new Map<string, string[]>();
  const autoEdgesByFrom = new Map<string, ConfigEdge[]>();
  for (const k of allKeys) {
    const out = edgesByFrom.get(k) ?? [];
    const autoOut = out.filter((e) => e.event.is_internal || e.fromKey === e.toKey);
    autoEdgesByFrom.set(k, autoOut);
    autoAdj.set(
      k,
      autoOut.map((e) => e.toKey)
    );
  }

  const autoSccs = runTarjanScc(allKeys, autoAdj);
  let livelockRecorded = false;

  for (const scc of autoSccs) {
    if (livelockRecorded) break;
    const sccSet = new Set(scc);
    const hasCycle =
      scc.length > 1 ||
      (scc.length === 1 && (autoAdj.get(scc[0]) ?? []).includes(scc[0]));
    if (!hasCycle) continue;

    // Check if removing retry-bounded transitions breaks all cycles within this SCC
    const unboundedAdj = new Map<string, string[]>();
    for (const k of scc) {
      const edges = (autoEdgesByFrom.get(k) ?? []).filter(
        (e) =>
          sccSet.has(e.toKey) &&
          !(e.transition.max_retry_bound !== null && e.transition.max_retry_bound > 0)
      );
      unboundedAdj.set(
        k,
        edges.map((e) => e.toKey)
      );
    }

    const subSccs = runTarjanScc(scc, unboundedAdj);
    for (const sub of subSccs) {
      const subHasCycle =
        sub.length > 1 ||
        (sub.length === 1 && (unboundedAdj.get(sub[0]) ?? []).includes(sub[0]));
      if (subHasCycle) {
        livelockRecorded = true;
        violations.push({
          error_code: 'E_FSM_LIVELOCK_DETECTED',
          trace_configs: buildTrace(sub[0]),
          description: `Unbounded cycle in zero-external-progress subgraph involving [${configsByKey.get(sub[0])!.join(', ')}] lacks max_retry_bound`,
        });
        break;
      }
    }
  }

  // 2) Full-graph closed non-rest trap SCCs (cycles of non-terminal/non-safe-rest states with zero exiting edges)
  if (!livelockRecorded && !exploded) {
    const fullAdj = new Map<string, string[]>();
    for (const k of allKeys) {
      fullAdj.set(
        k,
        (edgesByFrom.get(k) ?? []).map((e) => e.toKey)
      );
    }
    const fullSccs = runTarjanScc(allKeys, fullAdj);
    for (const scc of fullSccs) {
      const sccSet = new Set(scc);
      const hasCycle =
        scc.length > 1 ||
        (scc.length === 1 && (fullAdj.get(scc[0]) ?? []).includes(scc[0]));
      if (!hasCycle) continue;
      if (scc.some((k) => restSet.has(k))) continue;

      const hasExitingEdge = scc.some((k) =>
        (edgesByFrom.get(k) ?? []).some((e) => !sccSet.has(e.toKey))
      );
      if (!hasExitingEdge) {
        livelockRecorded = true;
        violations.push({
          error_code: 'E_FSM_LIVELOCK_DETECTED',
          trace_configs: buildTrace(scc[0]),
          description: `Non-rest cycle [${scc.map((k) => configsByKey.get(k)!.join('.')).join(' -> ')}] has no exiting transition`,
        });
        break;
      }
    }
  }

  return {
    passed: violations.length === 0,
    spec_digest: specDigest,
    checked_configurations_count: configsByKey.size,
    reachable_states_count: reachableStates.size,
    violations,
  };
}
