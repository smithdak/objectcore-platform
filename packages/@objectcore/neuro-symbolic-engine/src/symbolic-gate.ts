import { assertValidLatticeScope } from '@objectcore/capability-tokens';
import { isLatticeScopeRefinedBy } from '@objectcore/crypto-proofs';
import {
  SymbolicLogicDialect_VARIANTS,
  type CandidateAction,
  type SymbolicActionVerdict,
  type SymbolicGateInput,
  type SymbolicGateResult,
  type SymbolicVetoInvariant,
} from '@objectcore/decision-contracts';
import type { CanonicalMap, ResolvedProjection } from '@objectcore/graph-contracts';
import type { BlastRadiusTier } from '@objectcore/tcb-contracts';
import { buildExactLatticeScope } from './auth.js';
import { computeSymbolicGateDigest, deepClone } from './canonical.js';
import {
  throwDecideError,
  type LexicographicUtility,
  type NeuroSymbolicEngineOptions,
} from './types.js';

export const MAX_SOLVER_STEPS = 4096;

const SUPPORTED_DIALECTS = new Set<string>(SymbolicLogicDialect_VARIANTS);

const BLAST_RADIUS_RANK: Record<BlastRadiusTier, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

const FORBIDDEN_PATH_PATTERNS = [
  /^math\.random/i,
  /^date\.now/i,
  /^performance\.now/i,
  /^wall_?clock/i,
  /^rng/i,
  /^random/i,
  /^process\./i,
  /^fs\./i,
  /^fetch/i,
  /^http/i,
  /^network/i,
  /^io\./i,
  /^env\./i,
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function checkPureString(value: string): void {
  for (const pattern of FORBIDDEN_PATH_PATTERNS) {
    if (pattern.test(value)) {
      throwDecideError(
        'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
        `Impure reference "${value}" is forbidden in SymbolicVetoInvariant rule_ast`
      );
    }
  }
}

function walkAndValidateAstPurity(
  node: unknown,
  dialect: SymbolicVetoInvariant['dialect'],
  budget: { remaining: number }
): void {
  budget.remaining -= 1;
  if (budget.remaining < 0) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      `rule_ast exceeds structural node bound ${MAX_SOLVER_STEPS}`
    );
  }
  if (typeof node === 'string') {
    checkPureString(node);
    return;
  }
  if (node === null || typeof node !== 'object') {
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      walkAndValidateAstPurity(item, dialect, budget);
    }
    return;
  }
  const rec = node as Record<string, unknown>;
  if (rec.unbounded === true || rec.infinite === true || rec.non_terminating === true || rec.unstratified === true) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      'SymbolicVetoInvariant rule_ast declares unbounded/unstratified execution'
    );
  }
  if (typeof rec.kind === 'string') {
    const k = rec.kind.toUpperCase();
    if (k === 'FORALL' || k === 'EXISTS') {
      if (dialect === 'QF_LIA_SMT' || (!Array.isArray(rec.over) && typeof rec.collection !== 'string')) {
        throwDecideError(
          'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
          `Unbounded quantifier "${k}" is forbidden in ${dialect}`
        );
      }
    }
    if (dialect === 'QF_LIA_SMT' && k === 'MUL') {
      const leftConst = isConstantLinearInt(rec.left);
      const rightConst = isConstantLinearInt(rec.right);
      if (!leftConst && !rightConst) {
        throwDecideError(
          'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
          'QF_LIA_SMT forbids non-linear variable-by-variable multiplication'
        );
      }
    }
  }
  for (const key of Object.keys(rec)) {
    walkAndValidateAstPurity(rec[key], dialect, budget);
  }
}

function isConstantLinearInt(expr: unknown): boolean {
  if (typeof expr === 'number' && Number.isSafeInteger(expr)) {
    return true;
  }
  if (!isRecord(expr)) {
    return false;
  }
  if (expr.kind === 'CONST' || expr.kind === 'INT' || expr.kind === 'LITERAL') {
    return typeof expr.value === 'number' && Number.isSafeInteger(expr.value);
  }
  if (expr.kind === 'NEG' && expr.operand !== undefined) {
    return isConstantLinearInt(expr.operand);
  }
  if (expr.kind === 'ADD' || expr.kind === 'SUB') {
    if (Array.isArray(expr.operands)) {
      return expr.operands.every((op) => isConstantLinearInt(op));
    }
    return isConstantLinearInt(expr.left) && isConstantLinearInt(expr.right);
  }
  if (expr.kind === 'MUL') {
    return isConstantLinearInt(expr.left) && isConstantLinearInt(expr.right);
  }
  return false;
}

interface ParsedDatalogLiteral {
  kind: 'PRED' | 'CMP';
  pred?: string;
  args?: unknown[];
  negated?: boolean;
  op?: string;
  left?: unknown;
  right?: unknown;
}

interface ParsedDatalogRule {
  headPred: string;
  headArgs: unknown[];
  body: ParsedDatalogLiteral[];
}

function parseDatalogAtom(atom: unknown): { pred: string; args: unknown[]; negated: boolean } {
  if (typeof atom === 'string') {
    if (atom.length === 0) {
      throwDecideError(
        'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
        'Datalog predicate name must be non-empty'
      );
    }
    return { pred: atom, args: [], negated: false };
  }
  if (!isRecord(atom) || typeof atom.pred !== 'string' || atom.pred.length === 0) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      'Malformed Datalog predicate atom (missing pred string)'
    );
  }
  const args = Array.isArray(atom.args) ? atom.args : [];
  const negated = atom.negated === true || atom.not === true;
  return { pred: atom.pred, args, negated };
}

function parseDatalogRule(rule: unknown): ParsedDatalogRule {
  if (!isRecord(rule)) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      'Datalog rule must be an object'
    );
  }
  const head = parseDatalogAtom(rule.head);
  if (head.negated) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      'Datalog rule head cannot be negated'
    );
  }
  const rawBody = Array.isArray(rule.body) ? rule.body : [];
  const body: ParsedDatalogLiteral[] = [];
  for (const lit of rawBody) {
    if (isRecord(lit) && typeof lit.op === 'string' && lit.pred === undefined) {
      body.push({
        kind: 'CMP',
        op: lit.op,
        left: lit.left,
        right: lit.right,
      });
    } else if (isRecord(lit) && lit.kind === 'NOT' && lit.operand !== undefined) {
      const inner = parseDatalogAtom(lit.operand);
      body.push({
        kind: 'PRED',
        pred: inner.pred,
        args: inner.args,
        negated: !inner.negated,
      });
    } else {
      const atom = parseDatalogAtom(lit);
      body.push({
        kind: 'PRED',
        pred: atom.pred,
        args: atom.args,
        negated: atom.negated,
      });
    }
  }
  return { headPred: head.pred, headArgs: head.args, body };
}

function extractDatalogRules(ruleAst: CanonicalMap): ParsedDatalogRule[] {
  if (Array.isArray(ruleAst.rules)) {
    return ruleAst.rules.map((r) => parseDatalogRule(r));
  }
  if (ruleAst.head !== undefined) {
    return [parseDatalogRule(ruleAst)];
  }
  return [];
}

/** Compute deterministic strata or throw E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED on negative cycles. */
function computeDatalogStrata(rules: readonly ParsedDatalogRule[]): Map<string, number> {
  const predicates = new Set<string>();
  const edges: Array<{ from: string; to: string; weight: 0 | 1 }> = [];

  for (const r of rules) {
    predicates.add(r.headPred);
    for (const lit of r.body) {
      if (lit.kind === 'PRED' && lit.pred) {
        predicates.add(lit.pred);
        edges.push({
          from: r.headPred,
          to: lit.pred,
          weight: lit.negated ? 1 : 0,
        });
      }
    }
  }

  const strata = new Map<string, number>();
  for (const p of predicates) {
    strata.set(p, 0);
  }

  const maxStratum = predicates.size;
  for (let pass = 0; pass <= maxStratum; pass++) {
    let changed = false;
    for (const e of edges) {
      const sFrom = strata.get(e.from) ?? 0;
      const sTo = strata.get(e.to) ?? 0;
      const required = sTo + e.weight;
      if (required > sFrom) {
        if (required > maxStratum || pass === maxStratum) {
          throwDecideError(
            'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
            `Unstratified negation cycle detected involving "${e.from}" -> "${e.to}"`
          );
        }
        strata.set(e.from, required);
        changed = true;
      }
    }
    if (!changed) {
      break;
    }
  }

  return strata;
}

/**
 * Validates dialect stratification, purity, and solver step bounds (<= 4096)
 * for a SymbolicVetoInvariant (INV-DECIDE-002).
 */
export function validateSymbolicInvariant(invariant: SymbolicVetoInvariant): void {
  if (!invariant || typeof invariant !== 'object') {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      'Missing SymbolicVetoInvariant'
    );
  }
  if (typeof invariant.invariant_id !== 'string' || invariant.invariant_id.length === 0) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      'SymbolicVetoInvariant.invariant_id must be a non-empty string'
    );
  }
  if (typeof invariant.dialect !== 'string' || !SUPPORTED_DIALECTS.has(invariant.dialect)) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      `Unsupported symbolic logic dialect: ${String(invariant.dialect)}`
    );
  }
  if (
    !Number.isSafeInteger(invariant.max_solver_steps) ||
    invariant.max_solver_steps < 1 ||
    invariant.max_solver_steps > MAX_SOLVER_STEPS
  ) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      `max_solver_steps (${String(invariant.max_solver_steps)}) must be in [1, ${MAX_SOLVER_STEPS}]`
    );
  }
  if (typeof invariant.hard_veto_error_code !== 'string' || invariant.hard_veto_error_code.length === 0) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      'SymbolicVetoInvariant.hard_veto_error_code must be a non-empty string'
    );
  }
  if (!isRecord(invariant.rule_ast)) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      'SymbolicVetoInvariant.rule_ast must be a plain CanonicalMap object'
    );
  }

  try {
    assertValidLatticeScope(invariant.lattice_scope, 'E_TCB_AXIOM_BOUND_EXCEEDED');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwDecideError('E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED', msg);
  }

  walkAndValidateAstPurity(invariant.rule_ast, invariant.dialect, {
    remaining: MAX_SOLVER_STEPS,
  });

  if (invariant.dialect === 'STRATIFIED_DATALOG') {
    const rules = extractDatalogRules(invariant.rule_ast);
    computeDatalogStrata(rules);
  }
}

interface EvalRuntime {
  candidate: CandidateAction;
  projection: ResolvedProjection;
  evalTimeNs: number;
  stepsUsed: number;
  maxSteps: number;
}

function tickStep(rt: EvalRuntime, count = 1): void {
  rt.stepsUsed += count;
  if (rt.stepsUsed > rt.maxSteps) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      `Symbolic solver exceeded max_solver_steps (${rt.maxSteps})`
    );
  }
}

function getNestedValue(obj: unknown, parts: readonly string[]): unknown {
  let curr = obj;
  for (const p of parts) {
    if (curr === null || typeof curr !== 'object') {
      return undefined;
    }
    curr = (curr as Record<string, unknown>)[p];
  }
  return curr;
}

function resolveAttrPath(path: string, rt: EvalRuntime): unknown {
  checkPureString(path);
  if (path === 'eval_time_ns') return rt.evalTimeNs;
  if (path === 'action.action_id' || path === 'action_id') return rt.candidate.action_id;
  if (path === 'action.action_kind' || path === 'action_kind') return rt.candidate.action_kind;
  if (path === 'action.target_entity_id' || path === 'target_entity_id') {
    return rt.candidate.target_entity_id;
  }
  if (path === 'action.estimated_blast_radius' || path === 'estimated_blast_radius') {
    return rt.candidate.estimated_blast_radius;
  }
  if (path === 'action.blast_radius_rank' || path === 'blast_radius_rank') {
    return BLAST_RADIUS_RANK[rt.candidate.estimated_blast_radius];
  }
  if (path === 'action.required_claim_count' || path === 'required_claim_count') {
    return rt.candidate.required_claim_ids.length;
  }
  if (path === 'projection.node_count') {
    return rt.projection.resolved_nodes.length;
  }
  if (path === 'projection.edge_count') {
    return rt.projection.resolved_edges.length;
  }
  if (path.startsWith('payload.')) {
    return getNestedValue(rt.candidate.payload, path.slice('payload.'.length).split('.'));
  }
  if (path.startsWith('action.payload.')) {
    return getNestedValue(rt.candidate.payload, path.slice('action.payload.'.length).split('.'));
  }
  if (path.startsWith('target_coord.')) {
    return getNestedValue(rt.candidate.target_coord, path.slice('target_coord.'.length).split('.'));
  }
  if (Object.prototype.hasOwnProperty.call(rt.candidate.payload, path)) {
    return rt.candidate.payload[path];
  }
  return undefined;
}

function evalLinearIntExpr(expr: unknown, rt: EvalRuntime): number {
  tickStep(rt);
  if (typeof expr === 'number') {
    if (!Number.isSafeInteger(expr)) {
      throwDecideError(
        'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
        `Non-integer arithmetic value in QF_LIA_SMT: ${String(expr)}`
      );
    }
    return expr;
  }
  if (typeof expr === 'string') {
    const resolved = resolveAttrPath(expr, rt);
    if (typeof resolved !== 'number' || !Number.isFinite(resolved)) {
      throwDecideError(
        'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
        `Unresolved or non-numeric QF_LIA_SMT variable "${expr}"`
      );
    }
    return Math.trunc(resolved);
  }
  if (!isRecord(expr)) {
    throwDecideError(
      'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
      'Invalid QF_LIA_SMT arithmetic expression'
    );
  }
  if (expr.kind === 'CONST' || expr.kind === 'INT' || expr.kind === 'LITERAL') {
    if (typeof expr.value !== 'number' || !Number.isFinite(expr.value)) {
      throwDecideError(
        'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
        'Invalid numeric literal in QF_LIA_SMT'
      );
    }
    return Math.trunc(expr.value);
  }
  if (expr.kind === 'VAR' || typeof expr.var === 'string') {
    const path =
      typeof expr.var === 'string'
        ? expr.var
        : typeof expr.path === 'string'
          ? expr.path
          : typeof expr.name === 'string'
            ? expr.name
            : '';
    const resolved = resolveAttrPath(path, rt);
    if (typeof resolved !== 'number' || !Number.isFinite(resolved)) {
      throwDecideError(
        'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
        `Unresolved numeric variable "${path}" in QF_LIA_SMT`
      );
    }
    return Math.trunc(resolved);
  }
  if (expr.kind === 'NEG') {
    return -evalLinearIntExpr(expr.operand, rt);
  }
  if (expr.kind === 'ADD') {
    if (Array.isArray(expr.operands)) {
      let sum = 0;
      for (const op of expr.operands) {
        sum += evalLinearIntExpr(op, rt);
      }
      return sum;
    }
    return evalLinearIntExpr(expr.left, rt) + evalLinearIntExpr(expr.right, rt);
  }
  if (expr.kind === 'SUB') {
    return evalLinearIntExpr(expr.left, rt) - evalLinearIntExpr(expr.right, rt);
  }
  if (expr.kind === 'MUL') {
    const leftConst = isConstantLinearInt(expr.left);
    const rightConst = isConstantLinearInt(expr.right);
    if (!leftConst && !rightConst) {
      throwDecideError(
        'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
        'QF_LIA_SMT forbids non-linear variable multiplication'
      );
    }
    return evalLinearIntExpr(expr.left, rt) * evalLinearIntExpr(expr.right, rt);
  }
  throwDecideError(
    'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
    `Unsupported QF_LIA_SMT arithmetic expression kind: ${String(expr.kind)}`
  );
}

function evalScalarValue(expr: unknown, rt: EvalRuntime): unknown {
  if (expr === null || typeof expr === 'number' || typeof expr === 'boolean') {
    return expr;
  }
  if (typeof expr === 'string') {
    if (expr.startsWith('$')) {
      return resolveAttrPath(expr.slice(1), rt);
    }
    return expr;
  }
  if (isRecord(expr)) {
    if (expr.kind === 'VAR' || typeof expr.var === 'string') {
      const path =
        typeof expr.var === 'string'
          ? expr.var
          : typeof expr.path === 'string'
            ? expr.path
            : typeof expr.name === 'string'
              ? expr.name
              : '';
      return resolveAttrPath(path, rt);
    }
    if (expr.kind === 'LITERAL' || expr.kind === 'CONST' || expr.kind === 'INT') {
      return expr.value;
    }
    if (
      expr.kind === 'ADD' ||
      expr.kind === 'SUB' ||
      expr.kind === 'MUL' ||
      expr.kind === 'NEG'
    ) {
      return evalLinearIntExpr(expr, rt);
    }
  }
  return expr;
}

function evalComparison(op: string, left: unknown, right: unknown): boolean {
  const norm = op.toUpperCase();
  if (norm === 'EQ' || norm === '==') return left === right;
  if (norm === 'NEQ' || norm === '!=') return left !== right;
  if (typeof left === 'number' && typeof right === 'number') {
    if (norm === 'LT' || norm === '<') return left < right;
    if (norm === 'LTE' || norm === 'LE' || norm === '<=') return left <= right;
    if (norm === 'GT' || norm === '>') return left > right;
    if (norm === 'GTE' || norm === 'GE' || norm === '>=') return left >= right;
  }
  return false;
}

function evalBooleanAst(node: unknown, rt: EvalRuntime, isSmt: boolean): boolean {
  tickStep(rt);
  if (typeof node === 'boolean') {
    return node;
  }
  if (!isRecord(node)) {
    return false;
  }

  // Handle assertion list container in QF_LIA_SMT
  if (Array.isArray(node.assertions)) {
    return node.assertions.every((a) => evalBooleanAst(a, rt, isSmt));
  }
  if (node.formula !== undefined && node.kind === undefined) {
    return evalBooleanAst(node.formula, rt, isSmt);
  }
  if (node.expr !== undefined && node.kind === undefined) {
    return evalBooleanAst(node.expr, rt, isSmt);
  }

  const kind = typeof node.kind === 'string' ? node.kind.toUpperCase() : undefined;

  if (kind === 'BOOL') {
    return node.value === true;
  }
  if (kind === 'AND') {
    const children = Array.isArray(node.operands)
      ? node.operands
      : Array.isArray(node.args)
        ? node.args
        : [];
    return children.every((c) => evalBooleanAst(c, rt, isSmt));
  }
  if (kind === 'OR') {
    const children = Array.isArray(node.operands)
      ? node.operands
      : Array.isArray(node.args)
        ? node.args
        : [];
    return children.some((c) => evalBooleanAst(c, rt, isSmt));
  }
  if (kind === 'NOT') {
    return !evalBooleanAst(node.operand ?? node.arg, rt, isSmt);
  }
  if (kind === 'IMPLIES') {
    const ant = evalBooleanAst(node.left ?? node.antecedent, rt, isSmt);
    const con = evalBooleanAst(node.right ?? node.consequent, rt, isSmt);
    return !ant || con;
  }
  if (kind === 'IFF') {
    const l = evalBooleanAst(node.left, rt, isSmt);
    const r = evalBooleanAst(node.right, rt, isSmt);
    return l === r;
  }

  // Comparison nodes
  if (
    kind === 'CMP' ||
    kind === 'EQ' ||
    kind === 'NEQ' ||
    kind === 'LT' ||
    kind === 'LTE' ||
    kind === 'LE' ||
    kind === 'GT' ||
    kind === 'GTE' ||
    kind === 'GE' ||
    (kind === undefined && typeof node.op === 'string')
  ) {
    const op = typeof node.op === 'string' ? node.op : (kind ?? 'EQ');
    if (isSmt) {
      const l = evalLinearIntExpr(node.left ?? node.lhs, rt);
      const r = evalLinearIntExpr(node.right ?? node.rhs, rt);
      return evalComparison(op, l, r);
    }
    const l = evalScalarValue(node.left ?? node.lhs, rt);
    const r = evalScalarValue(node.right ?? node.rhs, rt);
    return evalComparison(op, l, r);
  }

  // Domain-specific conjunctive predicates
  if (kind === 'REQUIRE_CLAIMS_PRESENT') {
    const nodeIds = new Set(rt.projection.resolved_nodes.map((n) => n.node_id));
    return rt.candidate.required_claim_ids.every((cid) => nodeIds.has(cid));
  }
  if (kind === 'MAX_BLAST_RADIUS') {
    const maxTier = node.max as BlastRadiusTier;
    const maxRank = BLAST_RADIUS_RANK[maxTier] ?? 0;
    return BLAST_RADIUS_RANK[rt.candidate.estimated_blast_radius] <= maxRank;
  }
  if (kind === 'ACTION_KIND_IN') {
    const allowed = Array.isArray(node.allowed) ? node.allowed : [];
    return allowed.includes(rt.candidate.action_kind);
  }
  if (kind === 'ACTION_KIND_NOT_IN') {
    const forbidden = Array.isArray(node.forbidden) ? node.forbidden : [];
    return !forbidden.includes(rt.candidate.action_kind);
  }
  if (kind === 'PAYLOAD_HAS_KEYS') {
    const keys = Array.isArray(node.keys) ? node.keys : [];
    return keys.every(
      (k) => typeof k === 'string' && Object.prototype.hasOwnProperty.call(rt.candidate.payload, k)
    );
  }
  if (kind === 'PAYLOAD_MATCH' && typeof node.key === 'string') {
    const actual = rt.candidate.payload[node.key];
    const op = typeof node.op === 'string' ? node.op : 'EQ';
    return evalComparison(op, actual, node.value);
  }
  if (kind === 'PROJECTION_HAS_NODE') {
    return rt.projection.resolved_nodes.some(
      (n) =>
        (node.node_id === undefined || n.node_id === node.node_id) &&
        (node.node_kind === undefined || n.node_kind === node.node_kind)
    );
  }

  return false;
}

function evaluateConjunctivePredicate(ruleAst: CanonicalMap, rt: EvalRuntime): boolean {
  tickStep(rt);

  if (typeof ruleAst.kind === 'string') {
    return evalBooleanAst(ruleAst, rt, false);
  }

  if (Array.isArray(ruleAst.predicates)) {
    for (const pred of ruleAst.predicates) {
      if (!evalBooleanAst(pred, rt, false)) {
        return false;
      }
    }
  }
  if (Array.isArray(ruleAst.clauses)) {
    for (const clause of ruleAst.clauses) {
      if (!evalBooleanAst(clause, rt, false)) {
        return false;
      }
    }
  }

  if (ruleAst.require_claims_present === true) {
    tickStep(rt);
    const nodeIds = new Set(rt.projection.resolved_nodes.map((n) => n.node_id));
    if (!rt.candidate.required_claim_ids.every((cid) => nodeIds.has(cid))) {
      return false;
    }
  }

  if (typeof ruleAst.max_blast_radius === 'string') {
    tickStep(rt);
    const maxRank = BLAST_RADIUS_RANK[ruleAst.max_blast_radius as BlastRadiusTier] ?? 0;
    if (BLAST_RADIUS_RANK[rt.candidate.estimated_blast_radius] > maxRank) {
      return false;
    }
  }

  if (Array.isArray(ruleAst.allowed_action_kinds)) {
    tickStep(rt);
    if (!ruleAst.allowed_action_kinds.includes(rt.candidate.action_kind)) {
      return false;
    }
  }

  if (Array.isArray(ruleAst.forbidden_action_kinds)) {
    tickStep(rt);
    if (ruleAst.forbidden_action_kinds.includes(rt.candidate.action_kind)) {
      return false;
    }
  }

  if (Array.isArray(ruleAst.required_payload_keys)) {
    tickStep(rt);
    for (const k of ruleAst.required_payload_keys) {
      if (
        typeof k !== 'string' ||
        !Object.prototype.hasOwnProperty.call(rt.candidate.payload, k)
      ) {
        return false;
      }
    }
  }

  if (isRecord(ruleAst.payload_equals)) {
    for (const [k, v] of Object.entries(ruleAst.payload_equals)) {
      tickStep(rt);
      if (rt.candidate.payload[k] !== v) {
        return false;
      }
    }
  }

  if (ruleAst.require_target_entity_in_projection === true) {
    tickStep(rt);
    const exists = rt.projection.resolved_nodes.some(
      (n) => n.node_id === rt.candidate.target_entity_id
    );
    if (!exists) {
      return false;
    }
  }

  return true;
}

// --- Stratified Datalog Evaluator ---

type DatalogTerm = unknown;
type Env = Record<string, unknown>;

function extractVarName(term: DatalogTerm): string | null {
  if (typeof term === 'string' && (term.startsWith('?') || term.startsWith('$'))) {
    return term.slice(1);
  }
  if (isRecord(term) && typeof term.var === 'string') {
    return term.var;
  }
  return null;
}

function resolveDatalogTerm(term: DatalogTerm, env: Env): unknown {
  const varName = extractVarName(term);
  if (varName !== null) {
    return Object.prototype.hasOwnProperty.call(env, varName) ? env[varName] : undefined;
  }
  return term;
}

function unifyTuple(
  patternArgs: readonly DatalogTerm[],
  factArgs: readonly unknown[],
  env: Env
): Env | null {
  if (patternArgs.length !== factArgs.length) {
    return null;
  }
  let nextEnv: Env | null = null;
  for (let i = 0; i < patternArgs.length; i++) {
    const p = patternArgs[i];
    const f = factArgs[i];
    const varName = extractVarName(p);
    if (varName !== null) {
      if (Object.prototype.hasOwnProperty.call(env, varName)) {
        if (env[varName] !== f) return null;
      } else if (nextEnv && Object.prototype.hasOwnProperty.call(nextEnv, varName)) {
        if (nextEnv[varName] !== f) return null;
      } else {
        if (!nextEnv) nextEnv = { ...env };
        nextEnv[varName] = f;
      }
    } else if (p !== f) {
      return null;
    }
  }
  return nextEnv ?? env;
}

function tupleKey(args: readonly unknown[]): string {
  return JSON.stringify(args);
}

function addFact(db: Map<string, Map<string, unknown[]>>, pred: string, args: unknown[]): boolean {
  let table = db.get(pred);
  if (!table) {
    table = new Map<string, unknown[]>();
    db.set(pred, table);
  }
  const key = tupleKey(args);
  if (table.has(key)) {
    return false;
  }
  table.set(key, args);
  return true;
}

function evaluateStratifiedDatalog(ruleAst: CanonicalMap, rt: EvalRuntime): boolean {
  const rules = extractDatalogRules(ruleAst);
  const strata = computeDatalogStrata(rules);

  const db = new Map<string, Map<string, unknown[]>>();
  const c = rt.candidate;
  addFact(db, 'action', [c.action_id, c.action_kind, c.target_entity_id, c.estimated_blast_radius]);
  addFact(db, 'action_kind', [c.action_kind]);
  addFact(db, 'target_entity', [c.target_entity_id]);
  addFact(db, 'blast_radius', [c.estimated_blast_radius]);
  for (const cid of c.required_claim_ids) {
    addFact(db, 'required_claim', [cid]);
  }
  for (const [k, v] of Object.entries(c.payload)) {
    addFact(db, 'payload_kv', [k, v]);
  }
  for (const node of rt.projection.resolved_nodes) {
    addFact(db, 'node', [node.node_id, node.node_kind]);
    addFact(db, 'has_claim', [node.node_id]);
    for (const [k, v] of Object.entries(node.payload)) {
      addFact(db, 'node_attr', [node.node_id, k, v]);
    }
  }
  for (const edge of rt.projection.resolved_edges) {
    addFact(db, 'edge', [edge.edge_id, edge.edge_kind]);
    for (const [role, refs] of Object.entries(edge.participants)) {
      for (const ref of refs) {
        addFact(db, 'edge_role', [edge.edge_id, role, ref.node_id]);
      }
    }
  }
  if (Array.isArray(ruleAst.facts)) {
    for (const f of ruleAst.facts) {
      const atom = parseDatalogAtom(f);
      addFact(db, atom.pred, atom.args);
    }
  }

  let maxStratum = 0;
  for (const s of strata.values()) {
    if (s > maxStratum) maxStratum = s;
  }

  function matchBody(
    body: readonly ParsedDatalogLiteral[],
    idx: number,
    env: Env,
    onMatch: (finalEnv: Env) => void
  ): void {
    tickStep(rt);
    if (idx >= body.length) {
      onMatch(env);
      return;
    }
    const lit = body[idx];
    if (lit.kind === 'CMP') {
      const l = resolveDatalogTerm(lit.left, env);
      const r = resolveDatalogTerm(lit.right, env);
      if (evalComparison(lit.op ?? 'EQ', l, r)) {
        matchBody(body, idx + 1, env, onMatch);
      }
      return;
    }

    const table = db.get(lit.pred ?? '');
    const args = lit.args ?? [];
    if (lit.negated) {
      let matched = false;
      if (table) {
        for (const factArgs of table.values()) {
          tickStep(rt);
          if (unifyTuple(args, factArgs, env) !== null) {
            matched = true;
            break;
          }
        }
      }
      if (!matched) {
        matchBody(body, idx + 1, env, onMatch);
      }
      return;
    }

    if (!table) {
      return;
    }
    for (const factArgs of table.values()) {
      tickStep(rt);
      const nextEnv = unifyTuple(args, factArgs, env);
      if (nextEnv !== null) {
        matchBody(body, idx + 1, nextEnv, onMatch);
      }
    }
  }

  for (let s = 0; s <= maxStratum; s++) {
    const stratumRules = rules.filter((r) => (strata.get(r.headPred) ?? 0) === s);
    if (stratumRules.length === 0) continue;

    let changed = true;
    while (changed) {
      changed = false;
      for (const rule of stratumRules) {
        tickStep(rt);
        matchBody(rule.body, 0, {}, (finalEnv) => {
          const headValues = rule.headArgs.map((arg) => {
            const val = resolveDatalogTerm(arg, finalEnv);
            if (val === undefined) {
              throwDecideError(
                'E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED',
                `Datalog rule for "${rule.headPred}" has unbound head variable`
              );
            }
            return val;
          });
          if (addFact(db, rule.headPred, headValues)) {
            changed = true;
          }
        });
      }
    }
  }

  // Interpret final Datalog verdict
  if (typeof ruleAst.admit_predicate === 'string') {
    const table = db.get(ruleAst.admit_predicate);
    return table !== undefined && table.size > 0;
  }
  if (typeof ruleAst.veto_predicate === 'string') {
    const table = db.get(ruleAst.veto_predicate);
    return table === undefined || table.size === 0;
  }
  if (ruleAst.query !== undefined) {
    const q = parseDatalogAtom(ruleAst.query);
    const table = db.get(q.pred);
    let found = false;
    if (table) {
      for (const factArgs of table.values()) {
        if (q.args.length === 0 || unifyTuple(q.args, factArgs, {}) !== null) {
          found = true;
          break;
        }
      }
    }
    return q.negated ? !found : found;
  }

  for (const vetoPred of ['veto', 'violated', 'forbidden']) {
    const t = db.get(vetoPred);
    if (t && t.size > 0) {
      return false;
    }
  }
  for (const admitPred of ['admitted', 'feasible', 'allow']) {
    if (rules.some((r) => r.headPred === admitPred)) {
      const t = db.get(admitPred);
      return t !== undefined && t.size > 0;
    }
  }

  return true;
}

/**
 * Evaluate a single validated SymbolicVetoInvariant against a CandidateAction
 * and ResolvedProjection within bounded solver steps.
 */
export function evaluateSymbolicInvariantOnCandidate(params: {
  invariant: SymbolicVetoInvariant;
  candidate: CandidateAction;
  projection: ResolvedProjection;
  evalTimeNs: number;
}): { satisfied: boolean; stepsUsed: number } {
  const { invariant, candidate, projection, evalTimeNs } = params;
  validateSymbolicInvariant(invariant);

  const rt: EvalRuntime = {
    candidate,
    projection,
    evalTimeNs,
    stepsUsed: 0,
    maxSteps: invariant.max_solver_steps,
  };

  let satisfied: boolean;
  if (invariant.dialect === 'STRATIFIED_DATALOG') {
    satisfied = evaluateStratifiedDatalog(invariant.rule_ast, rt);
  } else if (invariant.dialect === 'QF_LIA_SMT') {
    satisfied = evalBooleanAst(invariant.rule_ast, rt, true);
  } else {
    satisfied = evaluateConjunctivePredicate(invariant.rule_ast, rt);
  }

  return {
    satisfied,
    stepsUsed: rt.stepsUsed,
  };
}

function isInvariantInScopeForCandidate(
  invariant: SymbolicVetoInvariant,
  candidate: CandidateAction,
  options?: NeuroSymbolicEngineOptions
): boolean {
  const candidateScope = buildExactLatticeScope(candidate.target_coord);
  if (isLatticeScopeRefinedBy(candidateScope, invariant.lattice_scope)) {
    return true;
  }
  if (options?.latticeRegistry) {
    const expanded = options.latticeRegistry.expandRequiredLatticeScope(
      candidate.target_coord,
      invariant.lattice_scope
    );
    return isLatticeScopeRefinedBy(expanded, invariant.lattice_scope);
  }
  return false;
}

/**
 * Pure symbolic gate evaluation partitioning CandidateActions into admitted_actions
 * (lexicographic_rank_flag = 1) vs vetoed_action_ids (lexicographic_rank_flag = 0).
 */
export function evaluateSymbolicGateLogic(
  input: SymbolicGateInput,
  options?: NeuroSymbolicEngineOptions
): SymbolicGateResult {
  for (const inv of input.invariants) {
    validateSymbolicInvariant(inv);
  }

  const admitted_actions: CandidateAction[] = [];
  const vetoed_action_ids: string[] = [];
  const verdicts: SymbolicActionVerdict[] = [];

  for (const candidate of input.candidates) {
    const violated_invariant_ids: string[] = [];
    let totalStepsUsed = 0;

    for (const inv of input.invariants) {
      if (!isInvariantInScopeForCandidate(inv, candidate, options)) {
        continue;
      }
      const outcome = evaluateSymbolicInvariantOnCandidate({
        invariant: inv,
        candidate,
        projection: input.projection,
        evalTimeNs: input.eval_time_ns,
      });
      totalStepsUsed += outcome.stepsUsed;
      if (!outcome.satisfied) {
        violated_invariant_ids.push(inv.invariant_id);
      }
    }

    const feasible = violated_invariant_ids.length === 0;
    const clampedSteps = Math.min(totalStepsUsed, 65535);
    verdicts.push({
      action_id: candidate.action_id,
      feasible,
      lexicographic_rank_flag: feasible ? 1 : 0,
      violated_invariant_ids,
      solver_steps_used: clampedSteps,
    });

    if (feasible) {
      admitted_actions.push(deepClone(candidate));
    } else {
      vetoed_action_ids.push(candidate.action_id);
    }
  }

  const gateBody = {
    admitted_actions,
    vetoed_action_ids,
    verdicts,
  };

  return {
    ...gateBody,
    gate_digest: computeSymbolicGateDigest(gateBody),
  };
}

/**
 * Formal lexicographic utility function V(a) from Spec 05 §1.2 (INV-DECIDE-001):
 * V(a) = (0, -Infinity) if vetoed, (1, U_causal(a)) if feasible.
 */
export function computeLexicographicUtility(
  verdict: Pick<SymbolicActionVerdict, 'feasible' | 'lexicographic_rank_flag'>,
  causalUpliftBps: number
): LexicographicUtility {
  if (!verdict.feasible || verdict.lexicographic_rank_flag === 0) {
    return { rankFlag: 0, utility: -Infinity };
  }
  return { rankFlag: 1, utility: causalUpliftBps };
}

/** Strict lexicographic comparator (f1, u1) < (f2, u2). */
export function compareLexicographicUtility(
  a: LexicographicUtility,
  b: LexicographicUtility
): number {
  if (a.rankFlag !== b.rankFlag) {
    return a.rankFlag < b.rankFlag ? -1 : 1;
  }
  if (a.utility !== b.utility) {
    return a.utility < b.utility ? -1 : 1;
  }
  return 0;
}
