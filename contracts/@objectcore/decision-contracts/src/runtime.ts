export interface ContractExecutionContext {
  readonly txTime?: string;
  readonly utcNowMs?: number;
  readonly seed?: number;
}

export class ContractError extends Error {
  readonly code: string;
  readonly retryable: boolean;

  constructor(code: string, message: string, retryable = false) {
    super(`[${code}] ${message}`);
    this.name = 'ContractError';
    this.code = code;
    this.retryable = retryable;
  }
}

/**
 * Spec 12 §4 Rule E2: Canonically elides optional fields whose values equal
 * their schema-declared defaults (including empty _preservedExtensions: {}).
 */
export function elideContractDefaults<T extends Record<string, unknown>>(
  value: T,
  defaults?: Record<string, unknown>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const keys = Object.keys(value).sort();
  for (const k of keys) {
    const v = value[k];
    if (v === undefined) continue;
    if (defaults && Object.prototype.hasOwnProperty.call(defaults, k)) {
      if (canonicalDeepEqual(v, defaults[k])) continue;
    }
    out[k] = v;
  }
  return out;
}

export function canonicalDeepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => canonicalDeepEqual(item, b[i]));
  }
  if (typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) {
    const ak = Object.keys(a as Record<string, unknown>).sort();
    const bk = Object.keys(b as Record<string, unknown>).sort();
    if (ak.length !== bk.length) return false;
    return ak.every((k, i) => k === bk[i] && canonicalDeepEqual((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]));
  }
  return false;
}

/** Deterministic FNV-1a hex digest helper for contract harness stubs */
export function deterministicHarnessHash(input: unknown): string {
  const raw = JSON.stringify(input) ?? 'null';
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  return (
    h1.toString(16).padStart(8, '0') +
    h2.toString(16).padStart(8, '0') +
    (h1 ^ h2).toString(16).padStart(8, '0') +
    ((h1 + h2) >>> 0).toString(16).padStart(8, '0')
  ).repeat(2);
}
