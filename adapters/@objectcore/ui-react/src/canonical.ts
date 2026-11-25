import { deepFreeze, toCanonicalAst } from '@objectcore/dual-compiler';
import { compareUtf16, deepClone, parseSemver } from '@objectcore/extension-registry';
import {
  elideOcCtrPlat003Defaults,
  type ReactSlotBindingEntry,
  type ReactSlotBindingMap,
} from '@objectcore/protocol-contracts';
import type { CanonicalValueAST, PreservedExtensionBag } from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';

export interface ParsedIrVersion {
  readonly raw: string;
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
}

/** Returns true iff value is a plain JSON-style object (not null, array, or built-in). */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Parses an IR schema version string such as "1.0.0", "1.0", "v1.0",
 * or "OC-SCHEMA-SURF-HumanExperienceIR@v1.0". Returns null if invalid.
 */
export function normalizeIrVersion(rawVersion: unknown): ParsedIrVersion | null {
  if (typeof rawVersion !== 'string') return null;
  const trimmed = rawVersion.trim();
  if (trimmed.length === 0) return null;

  let versionPart = trimmed;
  const atIdx = trimmed.lastIndexOf('@');
  if (atIdx !== -1) {
    const prefix = trimmed.slice(0, atIdx);
    if (prefix !== 'OC-SCHEMA-SURF-HumanExperienceIR') {
      return null;
    }
    versionPart = trimmed.slice(atIdx + 1);
  }

  if (versionPart.startsWith('v') || versionPart.startsWith('V')) {
    versionPart = versionPart.slice(1);
  }

  // Allow shorthand "1" or "1.0" alongside full semver "1.0.0"
  if (/^\d+$/.test(versionPart)) {
    versionPart = `${versionPart}.0.0`;
  } else if (/^\d+\.\d+$/.test(versionPart)) {
    versionPart = `${versionPart}.0`;
  }

  try {
    const parsed = parseSemver(versionPart);
    return {
      raw: trimmed,
      major: parsed.major,
      minor: parsed.minor,
      patch: parsed.patch,
    };
  } catch {
    return null;
  }
}

/** Canonically clones and sorts a PreservedExtensionBag into CanonicalValueAST form. */
export function normalizePreservedExtensions(
  bag: unknown
): PreservedExtensionBag | undefined {
  if (bag === undefined) return undefined;
  if (!isPlainObject(bag)) return undefined;
  const keys = Object.keys(bag).sort(compareUtf16);
  if (keys.length === 0) return undefined;
  const out: PreservedExtensionBag = {};
  for (const key of keys) {
    const val = bag[key];
    if (val !== undefined) {
      out[key.normalize('NFC')] = toCanonicalAst(val) as CanonicalValueAST;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/** Canonically sorts ReactSlotBindingEntry items by component_intent. */
export function sortSlotBindingsCanonical(
  bindings: readonly ReactSlotBindingEntry[]
): ReactSlotBindingEntry[] {
  return bindings
    .map((entry) => ({
      component_intent: entry.component_intent.trim(),
      react_module_ref: entry.react_module_ref.trim(),
      is_client_island: entry.is_client_island,
      a11y_role: entry.a11y_role.trim(),
    }))
    .sort((a, b) => compareUtf16(a.component_intent, b.component_intent));
}

/** Computes a deterministic blake3-256 hex digest over any plain JSON structure under OC-CANON-JSON-v1. */
export function computeCanonicalIrBundleDigestHex(value: unknown): string {
  const ast = toCanonicalAst(value) as CanonicalValueAST;
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: ast,
  }).digest_hex;
}

/** Computes deterministic registry_digest_hex for a ReactSlotBindingMap with Rule E2 default elision. */
export function computeRegistryDigestHex(bindingMap: ReactSlotBindingMap): string {
  const sortedBindings = sortSlotBindingsCanonical(bindingMap.bindings);
  const normalizedExt = normalizePreservedExtensions(bindingMap._preservedExtensions);
  const candidate: Record<string, unknown> = {
    registry_id: bindingMap.registry_id.trim(),
    ir_version: bindingMap.ir_version.trim(),
    bindings: sortedBindings,
    ...(normalizedExt ? { _preservedExtensions: normalizedExt } : {}),
  };
  const elided = elideOcCtrPlat003Defaults('ReactSlotBindingMap', candidate);
  return computeCanonicalIrBundleDigestHex(elided);
}

/** Deep-clones and freezes a plain object so callers cannot mutate internal adapter state. */
export function cloneAndFreeze<T>(value: T): T {
  return deepFreeze(deepClone(value));
}
