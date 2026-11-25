import { createHash } from 'node:crypto';
import { ContractError } from '@objectcore/protocol-contracts';
import type { ContentDigest, DomainKind } from '@objectcore/tcb-contracts';

const RESERVED_CUSTOM_ELEMENT_NAMES = new Set<string>([
  'annotation-xml',
  'color-profile',
  'font-face',
  'font-face-src',
  'font-face-uri',
  'font-face-format',
  'font-face-name',
  'missing-glyph',
]);

const OC_TAG_REGEX = /^oc-[a-z0-9]+(?:-[a-z0-9]+)*$/;

const PII_PATTERNS: readonly RegExp[] = [
  /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/,
  /\b\d{3}-\d{2}-\d{4}\b/,
  /\b(?:\d{1,3}\.){3}\d{1,3}\b/,
  /\bbearer\s+[a-zA-Z0-9._-]{8,}/i,
  /\b(?:email|ssn|password|secret|authorization|phone|user_id)\s*[:=]/i,
];

/**
 * Deterministic canonical JSON serialization with sorted object keys.
 */
export function canonicalSerialize(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new ContractError(
        'E_PLAT_WC_SHADOW_TREE_INVALID',
        `Non-finite numeric value cannot be canonically serialized: ${String(value)}`
      );
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value.normalize('NFC'));
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalSerialize(item === undefined ? null : item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    const parts: string[] = [];
    for (const key of keys) {
      const prop = record[key];
      if (prop === undefined) continue;
      parts.push(`${JSON.stringify(key.normalize('NFC'))}:${canonicalSerialize(prop)}`);
    }
    return `{${parts.join(',')}}`;
  }
  throw new ContractError(
    'E_PLAT_WC_SHADOW_TREE_INVALID',
    `Unsupported value type in canonical serialization: ${typeof value}`
  );
}

/**
 * Computes a deterministic 64-character lowercase SHA-256 hex digest over canonical JSON.
 */
export function computeSha256Hex(value: unknown): string {
  const serialized = canonicalSerialize(value);
  return createHash('sha256').update(serialized, 'utf8').digest('hex');
}

/**
 * Computes a domain-separated ContentDigest envelope using sha2-256.
 */
export function computeContentDigest(domain: DomainKind, value: unknown): ContentDigest {
  return {
    alg: 'sha2-256',
    domain,
    digest_hex: computeSha256Hex({ domain, value }),
  };
}

/**
 * Validates that a custom element tag name complies with HTML Custom Elements
 * and ObjectCore `oc-*` naming rules.
 */
export function validateCustomElementTag(tagName: string): string {
  if (typeof tagName !== 'string' || tagName.length === 0 || tagName.length > 128) {
    throw new ContractError(
      'E_PLAT_WC_INVALID_ELEMENT_TAG',
      `Invalid custom element tag name: ${String(tagName)}`
    );
  }
  if (RESERVED_CUSTOM_ELEMENT_NAMES.has(tagName) || !OC_TAG_REGEX.test(tagName)) {
    throw new ContractError(
      'E_PLAT_WC_INVALID_ELEMENT_TAG',
      `Custom element tag must match lowercase oc-* custom element grammar: "${tagName}"`
    );
  }
  return tagName;
}

/**
 * Deterministically derives a standards-compliant `oc-*` tag name from a canonical component_kind.
 */
export function deriveCustomElementTag(componentKind: string): string {
  if (typeof componentKind !== 'string' || componentKind.trim().length === 0) {
    throw new ContractError(
      'E_PLAT_WC_INVALID_ELEMENT_TAG',
      'Component kind must be a non-empty string to derive a custom element tag.'
    );
  }
  const kebab = componentKind
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/-{2,}/g, '-');

  const prefixed = kebab.startsWith('oc-') ? kebab : `oc-${kebab}`;
  return validateCustomElementTag(prefixed);
}

/**
 * Escapes HTML attribute values safely.
 */
export function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * Escapes HTML text content safely.
 */
export function escapeHtmlText(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * Checks whether a telemetry string appears to contain unscrubbed PII.
 */
export function containsPotentialPii(value: string): boolean {
  return PII_PATTERNS.some((pattern) => pattern.test(value));
}
