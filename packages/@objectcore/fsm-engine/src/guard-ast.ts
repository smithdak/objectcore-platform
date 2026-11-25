import type { GuardAST } from '@objectcore/graph-contracts';
import type { ProofReceipt } from '@objectcore/tcb-contracts';
import { throwFsmError, type FsmErrorCode } from './types.js';

export const MAX_CUSTOM_GUARD_STEPS = 4096;

const ALLOWED_GUARD_KINDS = new Set<string>([
  'AND',
  'OR',
  'NOT',
  'CMP',
  'IN_STATE',
  'PROOF_ATTR',
  'SNAPSHOT_ATTR',
  'QUORUM_COUNT',
  'BOUNDED_QUANTIFIER',
]);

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

export interface GuardEvalContext {
  activeConfig: readonly string[];
  verifiedProofs: readonly ProofReceipt[];
  collectedSigners: readonly string[];
  stepSigners: readonly string[];
  cumulativeSigners: readonly string[];
  requiredQuorumM: number | null;
  evalTimeNs: number;
  evalTx: number;
  nowUtcMs: number;
  eventType: string;
  eventPayload: Record<string, unknown>;
  snapshotAttrs: Record<string, unknown>;
  subjectEntityId: string;
  seqNum: number;
}

export type StaticTriBool = 'TRUE' | 'FALSE' | 'UNKNOWN';

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isGuardAstNode(value: unknown): value is GuardAST {
  return isRecord(value) && typeof value.kind === 'string';
}

function extractChildList(node: Record<string, unknown>): unknown[] {
  if (Array.isArray(node.operands)) return node.operands;
  if (Array.isArray(node.args)) return node.args;
  if (Array.isArray(node.children)) return node.children;
  if (node.left !== undefined || node.right !== undefined) {
    const out: unknown[] = [];
    if (node.left !== undefined) out.push(node.left);
    if (node.right !== undefined) out.push(node.right);
    return out;
  }
  return [];
}

function extractSingleOperand(node: Record<string, unknown>): unknown {
  if (node.operand !== undefined) return node.operand;
  if (node.arg !== undefined) return node.arg;
  if (node.child !== undefined) return node.child;
  if (node.expr !== undefined) return node.expr;
  return undefined;
}

function extractAttrPath(node: Record<string, unknown>): string | undefined {
  if (typeof node.attr === 'string') return node.attr;
  if (typeof node.path === 'string') return node.path;
  if (typeof node.field === 'string') return node.field;
  if (typeof node.ref === 'string') return node.ref;
  return undefined;
}

function checkPurePath(path: string, errorCode: FsmErrorCode, declaredReadAttrs?: readonly string[]): void {
  if (path.length === 0) {
    throwFsmError(errorCode, 'GuardAST attribute path must be non-empty');
  }
  for (const pattern of FORBIDDEN_PATH_PATTERNS) {
    if (pattern.test(path)) {
      throwFsmError(errorCode, `Impure attribute reference "${path}" is forbidden in GuardAST`);
    }
  }
  if (declaredReadAttrs && declaredReadAttrs.length > 0) {
    const allowed = declaredReadAttrs.some(
      (decl) => path === decl || path.startsWith(`${decl}.`)
    );
    if (!allowed) {
      throwFsmError(
        errorCode,
        `Attribute "${path}" is not in declared_read_attributes`
      );
    }
  }
}

/**
 * Validates that a GuardAST is strictly pure (zero I/O, zero RNG, zero wall-clock,
 * zero unbounded loops) and bounded within maxSteps <= 4096.
 */
export function validatePureGuardAst(
  ast: GuardAST,
  maxSteps: number,
  errorCode: FsmErrorCode = 'E_FSM_IMPURE_CUSTOM_GUARD',
  declaredReadAttributes?: readonly string[]
): number {
  if (!Number.isSafeInteger(maxSteps) || maxSteps < 1 || maxSteps > MAX_CUSTOM_GUARD_STEPS) {
    throwFsmError(
      errorCode,
      `max_eval_steps (${String(maxSteps)}) must be an integer in [1, ${MAX_CUSTOM_GUARD_STEPS}]`
    );
  }

  let nodeCount = 0;

  function visitValueOrAst(val: unknown): void {
    if (val === null || typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
      return;
    }
    if (Array.isArray(val)) {
      for (const item of val) {
        visitValueOrAst(item);
      }
      return;
    }
    if (isRecord(val)) {
      if (typeof val.kind === 'string') {
        visitAst(val as GuardAST);
        return;
      }
      if (typeof val.ref === 'string') {
        checkPurePath(val.ref, errorCode, declaredReadAttributes);
        return;
      }
      if (typeof val.attr === 'string') {
        checkPurePath(val.attr, errorCode, declaredReadAttributes);
        return;
      }
      if ('literal' in val || 'const' in val) {
        return;
      }
      throwFsmError(errorCode, 'Unsupported non-literal object in GuardAST expression');
    }
    throwFsmError(errorCode, `Unsupported value type "${typeof val}" in GuardAST`);
  }

  function visitAst(node: GuardAST): void {
    nodeCount += 1;
    if (nodeCount > maxSteps) {
      throwFsmError(
        errorCode,
        `GuardAST node count exceeds max_eval_steps (${maxSteps})`
      );
    }
    if (!isRecord(node) || typeof node.kind !== 'string' || !ALLOWED_GUARD_KINDS.has(node.kind)) {
      throwFsmError(
        errorCode,
        `Impure or unsupported GuardAST node kind "${String((node as Record<string, unknown>)?.kind)}"`
      );
    }

    switch (node.kind) {
      case 'AND':
      case 'OR': {
        const list = extractChildList(node);
        for (const child of list) {
          if (!isGuardAstNode(child)) {
            throwFsmError(errorCode, `${node.kind} operand must be a GuardAST node`);
          }
          visitAst(child);
        }
        return;
      }
      case 'NOT': {
        const operand = extractSingleOperand(node);
        if (!isGuardAstNode(operand)) {
          throwFsmError(errorCode, 'NOT operand must be a GuardAST node');
        }
        visitAst(operand);
        return;
      }
      case 'CMP': {
        if (typeof node.op !== 'string') {
          throwFsmError(errorCode, 'CMP node requires string "op"');
        }
        if (node.left === undefined && node.right === undefined && extractAttrPath(node) === undefined) {
          throwFsmError(errorCode, 'CMP node requires left/right operands');
        }
        if (node.left !== undefined) visitValueOrAst(node.left);
        if (node.right !== undefined) visitValueOrAst(node.right);
        const path = extractAttrPath(node);
        if (path !== undefined) checkPurePath(path, errorCode, declaredReadAttributes);
        return;
      }
      case 'IN_STATE': {
        const target = node.state_id ?? node.state ?? node.target;
        if (typeof target !== 'string' || target.length === 0) {
          throwFsmError(errorCode, 'IN_STATE node requires non-empty state_id');
        }
        return;
      }
      case 'PROOF_ATTR':
      case 'SNAPSHOT_ATTR': {
        const path = extractAttrPath(node);
        if (!path) {
          throwFsmError(errorCode, `${node.kind} node requires non-empty attr/path`);
        }
        checkPurePath(path, errorCode, declaredReadAttributes);
        return;
      }
      case 'QUORUM_COUNT': {
        return;
      }
      case 'BOUNDED_QUANTIFIER': {
        const q = node.quantifier ?? node.mode ?? node.op;
        if (q !== 'FORALL' && q !== 'EXISTS') {
          throwFsmError(errorCode, 'BOUNDED_QUANTIFIER requires quantifier "FORALL" or "EXISTS"');
        }
        const over = node.over ?? node.collection;
        if (typeof over !== 'string' && !Array.isArray(over)) {
          throwFsmError(errorCode, 'BOUNDED_QUANTIFIER requires bounded "over" target or array');
        }
        if (node.max_items !== undefined) {
          if (!Number.isSafeInteger(node.max_items) || (node.max_items as number) < 0 || (node.max_items as number) > maxSteps) {
            throwFsmError(errorCode, `BOUNDED_QUANTIFIER max_items exceeds bound ${maxSteps}`);
          }
        }
        const body = node.body ?? node.predicate;
        if (!isGuardAstNode(body)) {
          throwFsmError(errorCode, 'BOUNDED_QUANTIFIER requires GuardAST body/predicate');
        }
        visitAst(body);
        return;
      }
    }
  }

  visitAst(ast);
  return nodeCount;
}

function getNestedPath(root: Record<string, unknown>, segments: readonly string[]): unknown {
  let curr: unknown = root;
  for (const seg of segments) {
    if (curr === null || typeof curr !== 'object') {
      return undefined;
    }
    curr = (curr as Record<string, unknown>)[seg];
  }
  return curr;
}

function resolveSnapshotPath(
  path: string,
  ctx: GuardEvalContext,
  bindings: ReadonlyMap<string, unknown>
): unknown {
  if (bindings.has(path)) {
    return bindings.get(path);
  }
  const dotIdx = path.indexOf('.');
  if (dotIdx > 0) {
    const head = path.slice(0, dotIdx);
    const tail = path.slice(dotIdx + 1).split('.');
    if (bindings.has(head)) {
      const bound = bindings.get(head);
      if (isRecord(bound)) {
        return getNestedPath(bound, tail);
      }
      return undefined;
    }
  }

  switch (path) {
    case 'eval_time_ns':
      return ctx.evalTimeNs;
    case 'eval_tx':
    case 'now_tx':
      return ctx.evalTx;
    case 'now_utc_ms':
      return ctx.nowUtcMs;
    case 'required_m':
    case 'required_quorum_m':
      return ctx.requiredQuorumM;
    case 'valid_distinct_approvals':
      return ctx.collectedSigners.length;
    case 'step_signers_count':
      return ctx.stepSigners.length;
    case 'cumulative_signers_count':
      return ctx.cumulativeSigners.length;
    case 'signer_not_yet_recorded': {
      if (ctx.stepSigners.length === 0) return false;
      const collected = new Set(ctx.collectedSigners);
      return ctx.stepSigners.some((s) => !collected.has(s));
    }
    case 'event_type':
      return ctx.eventType;
    case 'subject_entity_id':
      return ctx.subjectEntityId;
    case 'seq_num':
      return ctx.seqNum;
  }

  const segments = path.split('.');
  if (segments[0] === 'event_payload' || segments[0] === 'event') {
    const val = getNestedPath(ctx.eventPayload, segments.slice(1));
    if (val !== undefined) return val;
  }
  if (segments[0] === 'snapshot') {
    const val = getNestedPath(ctx.snapshotAttrs, segments.slice(1));
    if (val !== undefined) return val;
  }
  if (segments[0] === 'instance') {
    const instanceView: Record<string, unknown> = {
      seq_num: ctx.seqNum,
      subject_entity_id: ctx.subjectEntityId,
      required_quorum_m: ctx.requiredQuorumM,
      collected_signers: ctx.collectedSigners,
      active_config: ctx.activeConfig,
    };
    const val = getNestedPath(instanceView, segments.slice(1));
    if (val !== undefined) return val;
  }

  const fromSnapshot = getNestedPath(ctx.snapshotAttrs, segments);
  if (fromSnapshot !== undefined) return fromSnapshot;

  return getNestedPath(ctx.eventPayload, segments);
}

function resolveProofPath(
  path: string,
  node: Record<string, unknown>,
  ctx: GuardEvalContext
): unknown {
  const proofKind = typeof node.proof_kind === 'string' ? node.proof_kind : undefined;
  const predicateId = typeof node.predicate_id === 'string' ? node.predicate_id : undefined;

  const matching = ctx.verifiedProofs.filter(
    (p) =>
      (proofKind === undefined || p.proof_kind === proofKind) &&
      (predicateId === undefined || p.predicate_id === predicateId)
  );
  if (matching.length === 0) {
    return undefined;
  }
  const cleanPath = path.startsWith('proof.') ? path.slice('proof.'.length) : path;
  const target = matching[0];
  if (cleanPath === 'valid_until_utc_ms_ns') {
    return target.valid_until_utc_ms * 1_000_000;
  }
  const segments = cleanPath.split('.');
  return getNestedPath(target as unknown as Record<string, unknown>, segments);
}

function applyCmpOp(op: string, left: unknown, right: unknown): boolean {
  switch (op) {
    case 'EQ':
    case '==':
    case '===':
      return left === right;
    case 'NEQ':
    case 'NE':
    case '!=':
    case '!==':
      return left !== right;
    case 'LT':
    case '<':
      return typeof left === 'number' && typeof right === 'number' && left < right;
    case 'LTE':
    case 'LE':
    case '<=':
      return typeof left === 'number' && typeof right === 'number' && left <= right;
    case 'GT':
    case '>':
      return typeof left === 'number' && typeof right === 'number' && left > right;
    case 'GTE':
    case 'GE':
    case '>=':
      return typeof left === 'number' && typeof right === 'number' && left >= right;
    case 'IN':
      return Array.isArray(right) && right.includes(left);
    case 'CONTAINS':
      return Array.isArray(left) && left.includes(right);
    default:
      return false;
  }
}

/**
 * Pure bounded-step recursive GuardAST evaluator (INV-FSM-008).
 */
export function evaluateGuardAst(
  ast: GuardAST,
  ctx: GuardEvalContext,
  maxSteps: number = MAX_CUSTOM_GUARD_STEPS
): boolean {
  const effectiveMax = Math.min(Math.max(1, maxSteps), MAX_CUSTOM_GUARD_STEPS);
  let steps = 0;

  function step(): void {
    steps += 1;
    if (steps > effectiveMax) {
      throwFsmError(
        'E_FSM_GUARD_PREDICATE_FALSE',
        `GuardAST evaluation exceeded step budget (${effectiveMax})`
      );
    }
  }

  function evalValue(val: unknown, bindings: ReadonlyMap<string, unknown>): unknown {
    if (val === null || typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
      return val;
    }
    if (Array.isArray(val)) {
      return val.map((item) => evalValue(item, bindings));
    }
    if (isRecord(val)) {
      if (typeof val.kind === 'string') {
        const kind = val.kind;
        if (kind === 'PROOF_ATTR') {
          step();
          const path = extractAttrPath(val) ?? '';
          const raw = resolveProofPath(path, val, ctx);
          return typeof val.add === 'number' && typeof raw === 'number' ? raw + val.add : raw;
        }
        if (kind === 'SNAPSHOT_ATTR') {
          step();
          const path = extractAttrPath(val) ?? '';
          const raw = resolveSnapshotPath(path, ctx, bindings);
          return typeof val.add === 'number' && typeof raw === 'number' ? raw + val.add : raw;
        }
        if (kind === 'QUORUM_COUNT') {
          step();
          const includeCollected = val.include_collected !== false;
          const base = includeCollected ? ctx.cumulativeSigners.length : ctx.stepSigners.length;
          return typeof val.add === 'number' ? base + val.add : base;
        }
        return evalBool(val as GuardAST, bindings);
      }
      if (typeof val.ref === 'string') {
        const raw = resolveSnapshotPath(val.ref, ctx, bindings);
        return typeof val.add === 'number' && typeof raw === 'number' ? raw + val.add : raw;
      }
      if (typeof val.attr === 'string') {
        const raw = resolveSnapshotPath(val.attr, ctx, bindings);
        return typeof val.add === 'number' && typeof raw === 'number' ? raw + val.add : raw;
      }
      if ('literal' in val) {
        return val.literal;
      }
      if ('const' in val) {
        return val.const;
      }
    }
    return val;
  }

  function evalBool(node: GuardAST, bindings: ReadonlyMap<string, unknown>): boolean {
    step();
    switch (node.kind) {
      case 'AND': {
        const children = extractChildList(node);
        for (const child of children) {
          if (!isGuardAstNode(child) || !evalBool(child, bindings)) {
            return false;
          }
        }
        return true;
      }
      case 'OR': {
        const children = extractChildList(node);
        for (const child of children) {
          if (isGuardAstNode(child) && evalBool(child, bindings)) {
            return true;
          }
        }
        return false;
      }
      case 'NOT': {
        const operand = extractSingleOperand(node);
        if (!isGuardAstNode(operand)) return false;
        return !evalBool(operand, bindings);
      }
      case 'IN_STATE': {
        const target = node.state_id ?? node.state ?? node.target;
        return typeof target === 'string' && ctx.activeConfig.includes(target);
      }
      case 'CMP': {
        const op = String(node.op ?? '');
        const leftVal =
          node.left !== undefined
            ? evalValue(node.left, bindings)
            : resolveSnapshotPath(extractAttrPath(node) ?? '', ctx, bindings);
        const rightVal =
          node.right !== undefined ? evalValue(node.right, bindings) : node.value;
        return applyCmpOp(op, leftVal, rightVal);
      }
      case 'PROOF_ATTR': {
        const path = extractAttrPath(node) ?? '';
        const val = resolveProofPath(path, node, ctx);
        if (typeof node.op === 'string') {
          return applyCmpOp(node.op, val, evalValue(node.value, bindings));
        }
        return Boolean(val);
      }
      case 'SNAPSHOT_ATTR': {
        const path = extractAttrPath(node) ?? '';
        const val = resolveSnapshotPath(path, ctx, bindings);
        if (typeof node.op === 'string') {
          return applyCmpOp(node.op, val, evalValue(node.value, bindings));
        }
        return Boolean(val);
      }
      case 'QUORUM_COUNT': {
        const includeCollected = node.include_collected !== false;
        const count =
          (includeCollected ? ctx.cumulativeSigners.length : ctx.stepSigners.length) +
          (typeof node.add === 'number' ? node.add : 0);
        if (typeof node.min === 'number') return count >= node.min;
        if (typeof node.threshold === 'number') return count >= node.threshold;
        if (typeof node.gte === 'number') return count >= node.gte;
        if (typeof node.op === 'string') {
          return applyCmpOp(node.op, count, evalValue(node.value ?? ctx.requiredQuorumM, bindings));
        }
        if (ctx.requiredQuorumM !== null) {
          return count >= ctx.requiredQuorumM;
        }
        return count > 0;
      }
      case 'BOUNDED_QUANTIFIER': {
        const q = node.quantifier ?? node.mode ?? node.op;
        const over = node.over ?? node.collection;
        let items: unknown[] = [];
        if (Array.isArray(over)) {
          items = over;
        } else if (over === 'PROOFS') {
          items = [...ctx.verifiedProofs];
        } else if (over === 'SIGNERS' || over === 'STEP_SIGNERS') {
          items = [...ctx.stepSigners];
        } else if (over === 'COLLECTED_SIGNERS') {
          items = [...ctx.collectedSigners];
        } else if (over === 'CUMULATIVE_SIGNERS') {
          items = [...ctx.cumulativeSigners];
        } else if (over === 'STATES') {
          items = [...ctx.activeConfig];
        } else if (typeof over === 'string') {
          const resolved = resolveSnapshotPath(over, ctx, bindings);
          if (Array.isArray(resolved)) items = resolved;
        }

        const cap =
          typeof node.max_items === 'number'
            ? Math.min(node.max_items, effectiveMax)
            : effectiveMax;
        if (items.length > cap) {
          throwFsmError(
            'E_FSM_GUARD_PREDICATE_FALSE',
            `BOUNDED_QUANTIFIER collection length ${items.length} exceeds bound ${cap}`
          );
        }
        const varName = typeof node.var === 'string' && node.var.length > 0 ? node.var : 'item';
        const body = (node.body ?? node.predicate) as GuardAST;

        if (q === 'FORALL') {
          for (const item of items) {
            const nextBindings = new Map(bindings);
            nextBindings.set(varName, item);
            if (!evalBool(body, nextBindings)) return false;
          }
          return true;
        }
        if (q === 'EXISTS') {
          for (const item of items) {
            const nextBindings = new Map(bindings);
            nextBindings.set(varName, item);
            if (evalBool(body, nextBindings)) return true;
          }
          return false;
        }
        return false;
      }
      default:
        return false;
    }
  }

  return evalBool(ast, new Map());
}

/**
 * 3-valued static evaluation over configuration C for static model checking.
 * Evaluates IN_STATE constraints exactly against activeConfig while treating
 * runtime-dependent predicates as UNKNOWN.
 */
export function staticEvaluateGuardAstInConfig(
  ast: GuardAST,
  activeConfig: readonly string[]
): StaticTriBool {
  switch (ast.kind) {
    case 'IN_STATE': {
      const target = ast.state_id ?? ast.state ?? ast.target;
      if (typeof target !== 'string') return 'UNKNOWN';
      return activeConfig.includes(target) ? 'TRUE' : 'FALSE';
    }
    case 'NOT': {
      const operand = extractSingleOperand(ast);
      if (!isGuardAstNode(operand)) return 'UNKNOWN';
      const inner = staticEvaluateGuardAstInConfig(operand, activeConfig);
      if (inner === 'TRUE') return 'FALSE';
      if (inner === 'FALSE') return 'TRUE';
      return 'UNKNOWN';
    }
    case 'AND': {
      const children = extractChildList(ast);
      let anyUnknown = false;
      for (const child of children) {
        if (!isGuardAstNode(child)) {
          anyUnknown = true;
          continue;
        }
        const res = staticEvaluateGuardAstInConfig(child, activeConfig);
        if (res === 'FALSE') return 'FALSE';
        if (res === 'UNKNOWN') anyUnknown = true;
      }
      return anyUnknown ? 'UNKNOWN' : 'TRUE';
    }
    case 'OR': {
      const children = extractChildList(ast);
      let anyUnknown = false;
      for (const child of children) {
        if (!isGuardAstNode(child)) {
          anyUnknown = true;
          continue;
        }
        const res = staticEvaluateGuardAstInConfig(child, activeConfig);
        if (res === 'TRUE') return 'TRUE';
        if (res === 'UNKNOWN') anyUnknown = true;
      }
      return anyUnknown ? 'UNKNOWN' : 'FALSE';
    }
    default:
      return 'UNKNOWN';
  }
}
