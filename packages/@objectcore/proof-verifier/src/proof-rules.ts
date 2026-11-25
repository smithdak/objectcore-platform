import type {
  CounterexampleWitness,
  EvaluateProofRuleInput,
  ProofRuleAst,
  ProofRuleEvalResult,
  ProofRuleRegistrationReceipt,
  RegisterProofRuleInput,
  RuleVerdict,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import {
  assertValidContentDigest,
  ComputeCanonicalDigest,
  contentDigestEquals,
} from '@objectcore/tcb-kernel';
import type { CapabilityToken } from '@objectcore/tcb-contracts';
import { authorizeProofCapability } from './auth.js';
import {
  buildCounterexampleWitness,
  compareUtf16,
  computeProofRuleDigest,
  deepClone,
  sortCounterexampleWitnesses,
  toCanonicalAst,
} from './canonical.js';
import { computeContrastRatioMilli } from './design-a11y.js';
import {
  isPlainObject,
  throwProofError,
  type ProofVerifierEvent,
  type ProofVerifierOptions,
} from './types.js';

export const MAX_PROOF_RULE_EVAL_STEPS = 4096;

const ALLOWED_RULE_KINDS = new Set<string>([
  'TOKEN_SET_CHECK',
  'CONTRAST_RATIO_CHECK',
  'GRAPH_REACHABLE',
  'GRAPH_ACYCLIC',
  'NUMERIC_BOUND',
  'SCHEMA_PREDICATE',
]);

const FORBIDDEN_PATH_PATTERNS = [
  /math\.random/i,
  /date\.now/i,
  /performance\.now/i,
  /wall_?clock/i,
  /\brng\b/i,
  /\brandom\b/i,
  /^process\./i,
  /^fs\./i,
  /\bfetch\b/i,
  /\bhttp\b/i,
  /\bnetwork\b/i,
  /^io\./i,
  /^env\./i,
];

const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

export interface RegisteredProofRuleRecord {
  receipt: ProofRuleRegistrationReceipt;
  input: RegisterProofRuleInput;
}

function assertPureValue(value: unknown, seen = new WeakSet<object>()): void {
  if (
    value === null ||
    value === undefined ||
    typeof value === 'boolean' ||
    typeof value === 'number' ||
    typeof value === 'string'
  ) {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throwProofError(
        'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
        'Non-finite number is forbidden in ProofRuleAst'
      );
    }
    if (typeof value === 'string') {
      for (const pattern of FORBIDDEN_PATH_PATTERNS) {
        if (pattern.test(value)) {
          throwProofError(
            'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
            `Impure reference "${value}" is forbidden in ProofRuleAst`
          );
        }
      }
    }
    return;
  }

  if (typeof value === 'function' || typeof value === 'symbol' || typeof value === 'bigint') {
    throwProofError(
      'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
      `Impure type "${typeof value}" is forbidden in ProofRuleAst`
    );
  }

  if (typeof value === 'object') {
    if (seen.has(value)) {
      throwProofError(
        'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
        'Cyclic object references are forbidden in ProofRuleAst'
      );
    }
    seen.add(value);
    if (Array.isArray(value)) {
      for (const item of value) {
        assertPureValue(item, seen);
      }
    } else {
      const rec = value as Record<string, unknown>;
      if (typeof rec.kind === 'string' && !ALLOWED_RULE_KINDS.has(rec.kind)) {
        throwProofError(
          'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
          `Unsupported ProofRuleAst kind "${rec.kind}"`
        );
      }
      if (rec.effect !== undefined || rec.side_effect !== undefined || rec.io !== undefined) {
        throwProofError(
          'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
          'Side-effect declarations are forbidden in ProofRuleAst'
        );
      }
      for (const key of Object.keys(rec)) {
        assertPureValue(rec[key], seen);
      }
    }
  }
}

export function validateProofRuleAst(ast: unknown, maxEvalSteps: number): asserts ast is ProofRuleAst {
  if (!Number.isInteger(maxEvalSteps) || maxEvalSteps < 1 || maxEvalSteps > MAX_PROOF_RULE_EVAL_STEPS) {
    throwProofError(
      'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
      `max_eval_steps (${String(maxEvalSteps)}) must be an integer in [1, ${MAX_PROOF_RULE_EVAL_STEPS}]`
    );
  }
  if (!isPlainObject(ast) || typeof ast.kind !== 'string' || !ALLOWED_RULE_KINDS.has(ast.kind)) {
    throwProofError(
      'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
      `Invalid ProofRuleAst kind: ${isPlainObject(ast) ? String(ast.kind) : String(ast)}`
    );
  }
  assertPureValue(ast);
}

function getPathValue(payload: Record<string, unknown>, path: string): unknown {
  if (path === '' || path === '.') return payload;
  const segments = path.split('.');
  let current: unknown = payload;
  for (const seg of segments) {
    if (current === null || current === undefined) return undefined;
    if (Array.isArray(current)) {
      const idx = Number(seg);
      if (!Number.isInteger(idx) || idx < 0 || idx >= current.length) return undefined;
      current = current[idx];
    } else if (typeof current === 'object') {
      current = (current as Record<string, unknown>)[seg];
    } else {
      return undefined;
    }
  }
  return current;
}

class StepBudget {
  private used = 0;
  constructor(private readonly maxSteps: number) {}

  consume(n = 1): void {
    this.used += n;
    if (this.used > this.maxSteps) {
      throwProofError(
        'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
        `Proof rule evaluation exceeded max_eval_steps=${this.maxSteps}`
      );
    }
  }

  get stepsUsed(): number {
    return this.used;
  }
}

function evaluateRuleNode(
  ruleId: string,
  ast: ProofRuleAst,
  payload: Record<string, unknown>,
  budget: StepBudget,
  witnesses: CounterexampleWitness[]
): boolean {
  budget.consume(1);
  const node = ast as Record<string, unknown>;

  switch (ast.kind) {
    case 'TOKEN_SET_CHECK': {
      const fieldPath =
        typeof node.field === 'string'
          ? node.field
          : typeof node.path === 'string'
            ? node.path
            : 'design_tokens';
      const allowedRaw = node.allowed_values ?? node.allowed_tokens ?? node.allowed_set;
      const allowedArray = Array.isArray(allowedRaw) ? allowedRaw.map(String) : null;
      const allowedMap = isPlainObject(allowedRaw) ? allowedRaw : null;

      const rawTarget = getPathValue(payload, fieldPath);
      const items = Array.isArray(rawTarget) ? rawTarget : rawTarget !== undefined ? [rawTarget] : [];
      if (items.length === 0 && node.require_non_empty === true) {
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: ruleId,
            invariant_id: 'INV-PROOF-009',
            target_node_id: fieldPath,
            property_path: fieldPath,
            observed_value: 'EMPTY',
            expected_constraint: 'non-empty token set',
          })
        );
        return false;
      }

      let allOk = true;
      for (let i = 0; i < items.length; i++) {
        budget.consume(1);
        const item = items[i];
        if (isPlainObject(item)) {
          if (item.is_raw_literal_override === true) {
            allOk = false;
            witnesses.push(
              buildCounterexampleWitness({
                rule_id: ruleId,
                invariant_id: 'INV-PROOF-009',
                target_node_id: String(item.token_id ?? `${fieldPath}[${i}]`),
                property_path: `${fieldPath}[${i}].is_raw_literal_override`,
                observed_value: 'true',
                expected_constraint: 'is_raw_literal_override == false',
              })
            );
            continue;
          }
          const tokenId = String(item.token_id ?? item.id ?? '');
          const tokenVal = String(item.bound_value ?? item.value ?? '');
          if (allowedMap) {
            if (allowedMap[tokenId] !== tokenVal) {
              allOk = false;
              witnesses.push(
                buildCounterexampleWitness({
                  rule_id: ruleId,
                  invariant_id: 'INV-PROOF-009',
                  target_node_id: tokenId || `${fieldPath}[${i}]`,
                  property_path: `${fieldPath}[${i}]`,
                  observed_value: `${tokenId}=${tokenVal}`,
                  expected_constraint: `matches allowed token map for ${tokenId}`,
                })
              );
            }
          } else if (allowedArray) {
            if (!allowedArray.includes(tokenId) && !allowedArray.includes(tokenVal)) {
              allOk = false;
              witnesses.push(
                buildCounterexampleWitness({
                  rule_id: ruleId,
                  invariant_id: 'INV-PROOF-009',
                  target_node_id: tokenId || `${fieldPath}[${i}]`,
                  property_path: `${fieldPath}[${i}]`,
                  observed_value: tokenId || tokenVal,
                  expected_constraint: `in [${allowedArray.join(',')}]`,
                })
              );
            }
          }
        } else {
          const valStr = String(item);
          if (allowedArray && !allowedArray.includes(valStr)) {
            allOk = false;
            witnesses.push(
              buildCounterexampleWitness({
                rule_id: ruleId,
                invariant_id: 'INV-PROOF-009',
                target_node_id: `${fieldPath}[${i}]`,
                property_path: `${fieldPath}[${i}]`,
                observed_value: valStr,
                expected_constraint: `in [${allowedArray.join(',')}]`,
              })
            );
          }
        }
      }
      return allOk;
    }

    case 'CONTRAST_RATIO_CHECK': {
      const minRatioMilli =
        typeof node.min_ratio_milli === 'number' ? node.min_ratio_milli : 4500;
      const fieldPath =
        typeof node.field === 'string'
          ? node.field
          : typeof node.path === 'string'
            ? node.path
            : 'style_nodes';
      let items: Array<{ id: string; fg: string; bg: string; min: number }> = [];
      if (typeof node.fg_path === 'string' && typeof node.bg_path === 'string') {
        const fg = getPathValue(payload, node.fg_path);
        const bg = getPathValue(payload, node.bg_path);
        if (typeof fg === 'string' && typeof bg === 'string') {
          items = [{ id: node.fg_path, fg, bg, min: minRatioMilli }];
        }
      } else {
        const raw = getPathValue(payload, fieldPath);
        const list = Array.isArray(raw) ? raw : isPlainObject(raw) ? [raw] : [];
        items = list
          .filter(isPlainObject)
          .map((item, idx) => ({
            id: String(item.node_id ?? `${fieldPath}[${idx}]`),
            fg: String(item.fg_srgb_hex ?? item.fg ?? ''),
            bg: String(item.bg_srgb_hex ?? item.bg ?? ''),
            min:
              typeof item.min_ratio_milli === 'number'
                ? item.min_ratio_milli
                : minRatioMilli,
          }));
      }

      let allOk = true;
      for (const item of items) {
        budget.consume(1);
        const ratio = computeContrastRatioMilli(item.fg, item.bg);
        if (ratio < item.min) {
          allOk = false;
          witnesses.push(
            buildCounterexampleWitness({
              rule_id: ruleId,
              invariant_id: 'INV-PROOF-009',
              target_node_id: item.id,
              property_path: `${fieldPath}[${item.id}].contrast_ratio_milli`,
              observed_value: String(ratio),
              expected_constraint: `>= ${item.min}`,
            })
          );
        }
      }
      return allOk;
    }

    case 'GRAPH_REACHABLE': {
      const edgesPath =
        typeof node.edges_field === 'string'
          ? node.edges_field
          : typeof node.edges_path === 'string'
            ? node.edges_path
            : 'edges';
      const nodesPath =
        typeof node.nodes_field === 'string'
          ? node.nodes_field
          : typeof node.nodes_path === 'string'
            ? node.nodes_path
            : 'nodes';
      const fromKey = typeof node.from_key === 'string' ? node.from_key : 'from_node_id';
      const toKey = typeof node.to_key === 'string' ? node.to_key : 'to_node_id';
      const startNode =
        typeof node.start_node === 'string'
          ? node.start_node
          : typeof node.start_field === 'string'
            ? String(getPathValue(payload, node.start_field) ?? '')
            : String(payload.initial_focus_node_id ?? '');

      const rawEdges = getPathValue(payload, edgesPath);
      const rawNodes = getPathValue(payload, nodesPath);
      const edges = Array.isArray(rawEdges) ? rawEdges.filter(isPlainObject) : [];
      const targetNodes = new Set<string>();
      if (Array.isArray(rawNodes)) {
        for (const n of rawNodes) {
          budget.consume(1);
          if (typeof n === 'string') targetNodes.add(n);
          else if (isPlainObject(n) && typeof n.node_id === 'string') targetNodes.add(n.node_id);
          else if (isPlainObject(n) && typeof n.id === 'string') targetNodes.add(n.id);
        }
      }

      const adj = new Map<string, string[]>();
      for (const e of edges) {
        budget.consume(1);
        const u = String(e[fromKey] ?? e.from ?? '');
        const v = String(e[toKey] ?? e.to ?? '');
        if (!u || !v) continue;
        targetNodes.add(u);
        targetNodes.add(v);
        const list = adj.get(u) ?? [];
        list.push(v);
        adj.set(u, list);
      }

      if (targetNodes.size === 0) return true;
      if (!startNode) {
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: ruleId,
            invariant_id: 'INV-PROOF-009',
            target_node_id: edgesPath,
            property_path: edgesPath,
            observed_value: 'MISSING_START_NODE',
            expected_constraint: 'non-empty start_node for GRAPH_REACHABLE',
          })
        );
        return false;
      }

      const visited = new Set<string>([startNode]);
      const queue: string[] = [startNode];
      let head = 0;
      while (head < queue.length) {
        const curr = queue[head++]!;
        budget.consume(1);
        for (const nxt of (adj.get(curr) ?? []).sort(compareUtf16)) {
          if (!visited.has(nxt)) {
            visited.add(nxt);
            queue.push(nxt);
          }
        }
      }

      let allOk = true;
      for (const nid of [...targetNodes].sort(compareUtf16)) {
        if (!visited.has(nid)) {
          allOk = false;
          witnesses.push(
            buildCounterexampleWitness({
              rule_id: ruleId,
              invariant_id: 'INV-PROOF-009',
              target_node_id: nid,
              property_path: `${nodesPath}[${nid}]`,
              observed_value: 'UNREACHABLE',
              expected_constraint: `reachable from ${startNode}`,
            })
          );
        }
      }
      return allOk;
    }

    case 'GRAPH_ACYCLIC': {
      const edgesPath =
        typeof node.edges_field === 'string'
          ? node.edges_field
          : typeof node.edges_path === 'string'
            ? node.edges_path
            : 'edges';
      const fromKey = typeof node.from_key === 'string' ? node.from_key : 'from_node_id';
      const toKey = typeof node.to_key === 'string' ? node.to_key : 'to_node_id';
      const rawEdges = getPathValue(payload, edgesPath);
      const edges = Array.isArray(rawEdges) ? rawEdges.filter(isPlainObject) : [];

      const vertices = new Set<string>();
      const adj = new Map<string, string[]>();
      const inDegree = new Map<string, number>();

      for (const e of edges) {
        budget.consume(1);
        const u = String(e[fromKey] ?? e.from ?? '');
        const v = String(e[toKey] ?? e.to ?? '');
        if (!u || !v) continue;
        vertices.add(u);
        vertices.add(v);
        if (!adj.has(u)) adj.set(u, []);
        if (!adj.has(v)) adj.set(v, []);
        adj.get(u)!.push(v);
        inDegree.set(v, (inDegree.get(v) ?? 0) + 1);
        if (!inDegree.has(u)) inDegree.set(u, 0);
      }

      const queue: string[] = [];
      for (const v of [...vertices].sort(compareUtf16)) {
        if ((inDegree.get(v) ?? 0) === 0) queue.push(v);
      }
      let visitedCount = 0;
      let head = 0;
      while (head < queue.length) {
        const curr = queue[head++]!;
        visitedCount++;
        budget.consume(1);
        for (const nxt of (adj.get(curr) ?? []).sort(compareUtf16)) {
          const nextDeg = (inDegree.get(nxt) ?? 0) - 1;
          inDegree.set(nxt, nextDeg);
          if (nextDeg === 0) queue.push(nxt);
        }
      }

      if (visitedCount < vertices.size) {
        const cycleNodes = [...vertices]
          .filter((v) => (inDegree.get(v) ?? 0) > 0)
          .sort(compareUtf16);
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: ruleId,
            invariant_id: 'INV-PROOF-009',
            target_node_id: cycleNodes[0] ?? edgesPath,
            property_path: edgesPath,
            observed_value: `CYCLE(${cycleNodes.join(',')})`,
            expected_constraint: 'ACYCLIC_GRAPH',
          })
        );
        return false;
      }
      return true;
    }

    case 'NUMERIC_BOUND': {
      const fieldPath =
        typeof node.field === 'string'
          ? node.field
          : typeof node.path === 'string'
            ? node.path
            : '';
      const rawVal = getPathValue(payload, fieldPath);
      if (typeof rawVal !== 'number' || !Number.isFinite(rawVal)) {
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: ruleId,
            invariant_id: 'INV-PROOF-009',
            target_node_id: fieldPath || 'payload',
            property_path: fieldPath || '.',
            observed_value: String(rawVal),
            expected_constraint: 'finite number',
          })
        );
        return false;
      }
      let ok = true;
      const minVal =
        typeof node.min === 'number'
          ? node.min
          : typeof node.min_inclusive === 'number'
            ? node.min_inclusive
            : undefined;
      const maxVal =
        typeof node.max === 'number'
          ? node.max
          : typeof node.max_inclusive === 'number'
            ? node.max_inclusive
            : undefined;
      if (minVal !== undefined && rawVal < minVal) {
        ok = false;
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: ruleId,
            invariant_id: 'INV-PROOF-009',
            target_node_id: fieldPath,
            property_path: fieldPath,
            observed_value: String(rawVal),
            expected_constraint: `>= ${minVal}`,
          })
        );
      }
      if (maxVal !== undefined && rawVal > maxVal) {
        ok = false;
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: ruleId,
            invariant_id: 'INV-PROOF-009',
            target_node_id: fieldPath,
            property_path: fieldPath,
            observed_value: String(rawVal),
            expected_constraint: `<= ${maxVal}`,
          })
        );
      }
      if (typeof node.op === 'string' && typeof node.value === 'number') {
        const target = node.value;
        const cmpOk =
          node.op === 'EQ'
            ? rawVal === target
            : node.op === 'NEQ'
              ? rawVal !== target
              : node.op === 'LT'
                ? rawVal < target
                : node.op === 'LTE'
                  ? rawVal <= target
                  : node.op === 'GT'
                    ? rawVal > target
                    : node.op === 'GTE'
                      ? rawVal >= target
                      : false;
        if (!cmpOk) {
          ok = false;
          witnesses.push(
            buildCounterexampleWitness({
              rule_id: ruleId,
              invariant_id: 'INV-PROOF-009',
              target_node_id: fieldPath,
              property_path: fieldPath,
              observed_value: String(rawVal),
              expected_constraint: `${node.op} ${target}`,
            })
          );
        }
      }
      return ok;
    }

    case 'SCHEMA_PREDICATE': {
      let ok = true;
      if (Array.isArray(node.required_fields)) {
        for (const f of node.required_fields) {
          budget.consume(1);
          const fPath = String(f);
          const v = getPathValue(payload, fPath);
          if (v === undefined || v === null) {
            ok = false;
            witnesses.push(
              buildCounterexampleWitness({
                rule_id: ruleId,
                invariant_id: 'INV-PROOF-009',
                target_node_id: fPath,
                property_path: fPath,
                observed_value: String(v),
                expected_constraint: 'required non-null field',
              })
            );
          }
        }
      }
      if (Array.isArray(node.non_empty_fields)) {
        for (const f of node.non_empty_fields) {
          budget.consume(1);
          const fPath = String(f);
          const v = getPathValue(payload, fPath);
          const isEmpty =
            v === undefined ||
            v === null ||
            (typeof v === 'string' && v.length === 0) ||
            (Array.isArray(v) && v.length === 0);
          if (isEmpty) {
            ok = false;
            witnesses.push(
              buildCounterexampleWitness({
                rule_id: ruleId,
                invariant_id: 'INV-PROOF-009',
                target_node_id: fPath,
                property_path: fPath,
                observed_value: 'EMPTY',
                expected_constraint: 'non-empty value',
              })
            );
          }
        }
      }
      const expectedMap = isPlainObject(node.equals)
        ? node.equals
        : isPlainObject(node.expected)
          ? node.expected
          : null;
      if (expectedMap) {
        for (const key of Object.keys(expectedMap).sort(compareUtf16)) {
          budget.consume(1);
          const actual = getPathValue(payload, key);
          const expected = expectedMap[key];
          if (JSON.stringify(toCanonicalAst(actual)) !== JSON.stringify(toCanonicalAst(expected))) {
            ok = false;
            witnesses.push(
              buildCounterexampleWitness({
                rule_id: ruleId,
                invariant_id: 'INV-PROOF-009',
                target_node_id: key,
                property_path: key,
                observed_value: JSON.stringify(toCanonicalAst(actual)),
                expected_constraint: `== ${JSON.stringify(toCanonicalAst(expected))}`,
              })
            );
          }
        }
      }
      if (Array.isArray(node.all)) {
        for (const sub of node.all) {
          if (isPlainObject(sub) && typeof sub.kind === 'string') {
            if (!evaluateRuleNode(ruleId, sub as ProofRuleAst, payload, budget, witnesses)) {
              ok = false;
            }
          }
        }
      }
      if (Array.isArray(node.any) && node.any.length > 0) {
        const subWitnesses: CounterexampleWitness[] = [];
        let anyPassed = false;
        for (const sub of node.any) {
          if (isPlainObject(sub) && typeof sub.kind === 'string') {
            if (evaluateRuleNode(ruleId, sub as ProofRuleAst, payload, budget, subWitnesses)) {
              anyPassed = true;
              break;
            }
          }
        }
        if (!anyPassed) {
          ok = false;
          witnesses.push(...subWitnesses);
        }
      }
      return ok;
    }
  }
}

export function registerProofRulePluginImpl(
  input: RegisterProofRuleInput,
  store: HypergraphStore,
  s02CapToken: CapabilityToken,
  registry: Map<string, RegisteredProofRuleRecord>,
  emitEvent: (event: ProofVerifierEvent) => void,
  ctx?: ContractExecutionContext,
  options?: ProofVerifierOptions
): ProofRuleRegistrationReceipt {
  authorizeProofCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-PROOF-RULE-REGISTER',
    targetCoord: ALL_LATTICE_COORD,
    evalTimeNs: input.eval_time_ns,
    ctx,
    options,
  });

  if (
    typeof input.rule_id !== 'string' ||
    input.rule_id.trim().length === 0 ||
    typeof input.semver !== 'string' ||
    input.semver.trim().length === 0 ||
    typeof input.rule_domain !== 'string' ||
    input.rule_domain.trim().length === 0
  ) {
    throwProofError(
      'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
      'RegisterProofRuleInput requires non-empty rule_id, semver, and rule_domain'
    );
  }

  if (input.severity !== 'HARD_VETO') {
    throwProofError(
      'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED',
      `ProofRuleSeverity must be HARD_VETO, got "${String(input.severity)}"`
    );
  }

  validateProofRuleAst(input.rule_ast, input.max_eval_steps);

  const rule_digest = computeProofRuleDigest({
    rule_id: input.rule_id,
    semver: input.semver,
    rule_domain: input.rule_domain,
    rule_ast: input.rule_ast,
    max_eval_steps: input.max_eval_steps,
    severity: input.severity,
    author_principal: input.author_principal,
  });

  const appendReceipt = store.AppendAssertion(
    {
      branch_id: 'trunk',
      nodes: [
        {
          node_id: `proof-rule:${input.rule_id}`,
          node_kind: 'ProofRulePlugin',
          payload: toCanonicalAst({
            rule_id: input.rule_id,
            semver: input.semver,
            rule_domain: input.rule_domain,
            rule_ast: input.rule_ast,
            max_eval_steps: input.max_eval_steps,
            severity: input.severity,
            author_principal: input.author_principal,
            rule_digest,
          }) as Record<string, unknown>,
        },
      ],
      edges: [],
      valid_window: {
        valid_from_ns: input.eval_time_ns,
        valid_to_ns: null,
      },
      lattice_coord: ALL_LATTICE_COORD,
      overlap_policy: 'REPLACE_SLICE',
      request_nonce: `reg-rule:${input.rule_id}:${rule_digest.digest_hex.slice(0, 16)}`,
      eval_time_ns: input.eval_time_ns,
      cap_token: s02CapToken,
    },
    ctx
  );

  const receipt: ProofRuleRegistrationReceipt = {
    rule_id: input.rule_id,
    rule_digest,
    tx_commit_hash: deepClone(appendReceipt.tx_commit_hash),
  };

  registry.set(input.rule_id, {
    receipt: deepClone(receipt),
    input: deepClone(input),
  });

  emitEvent({
    event_id: 'OC-EVT-PROOF-RULE-REGISTERED',
    emission_guarantee: 'exactly-once-ledger',
    payload: receipt,
  });

  return receipt;
}

export function evaluateProofRulePluginImpl(
  input: EvaluateProofRuleInput,
  registry: Map<string, RegisteredProofRuleRecord>,
  ctx?: ContractExecutionContext,
  options?: ProofVerifierOptions
): ProofRuleEvalResult {
  authorizeProofCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-PROOF-COMPILE',
    targetCoord: input.target_coord,
    evalTimeNs: input.eval_time_ns,
    ctx,
    options,
  });

  const registered = registry.get(input.rule_id);
  if (!registered) {
    throwProofError(
      'E_PROOF_RULE_NOT_FOUND',
      `Proof rule "${input.rule_id}" is not registered under OC-REG-PROOF-RULE`
    );
  }

  try {
    assertValidContentDigest(input.target_digest, 'E_PROOF_INVALID_ARTIFACT_IR');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwProofError('E_PROOF_INVALID_ARTIFACT_IR', msg);
  }

  const canonicalAst = toCanonicalAst(input.canonical_payload);
  const expectedJsonDigest = ComputeCanonicalDigest({
    alg: input.target_digest.alg,
    domain: input.target_digest.domain,
    profile: 'OC-CANON-JSON-v1',
    value: canonicalAst,
  });
  const expectedCborDigest = ComputeCanonicalDigest({
    alg: input.target_digest.alg,
    domain: input.target_digest.domain,
    profile: 'OC-CANON-CBOR-v1',
    value: canonicalAst,
  });
  if (
    !contentDigestEquals(expectedJsonDigest, input.target_digest) &&
    !contentDigestEquals(expectedCborDigest, input.target_digest)
  ) {
    throwProofError(
      'E_PROOF_INVALID_ARTIFACT_IR',
      'Target canonical_payload does not match target_digest'
    );
  }

  const budget = new StepBudget(registered.input.max_eval_steps);
  const witnesses: CounterexampleWitness[] = [];
  const passed = evaluateRuleNode(
    input.rule_id,
    registered.input.rule_ast,
    input.canonical_payload,
    budget,
    witnesses
  );

  const canonicalWitnesses = sortCounterexampleWitnesses(witnesses);
  const verdict: RuleVerdict = {
    rule_id: input.rule_id,
    passed: passed && canonicalWitnesses.length === 0,
    steps_used: budget.stepsUsed,
    witnesses: canonicalWitnesses,
  };

  const result_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'axiom-eval',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      verdict,
      target_digest: input.target_digest,
      target_coord: input.target_coord,
    }),
  });

  return {
    verdict,
    result_digest,
  };
}
