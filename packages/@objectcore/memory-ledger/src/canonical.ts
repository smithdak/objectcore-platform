import {
  elideOcCtrMem002Defaults,
  type ErasureAttestation,
  type MemoryEnvelopeRef,
  type MemoryQuotaPolicy,
  type RetrievedMemoryEntry,
} from '@objectcore/protocol-contracts';
import type { CanonicalValueAST, ContentDigest } from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';

const DISALLOWED_PII_KEYS = new Set<string>([
  'email',
  'email_address',
  'phone',
  'phone_number',
  'mobile',
  'mobile_number',
  'ssn',
  'social_security',
  'social_security_number',
  'passport',
  'passport_number',
  'drivers_license',
  'ip',
  'ip_address',
  'ipv4',
  'ipv6',
  'mac_address',
  'street_address',
  'home_address',
  'mailing_address',
  'full_name',
  'first_name',
  'last_name',
  'dob',
  'date_of_birth',
  'credit_card',
  'card_number',
  'iban',
  'bank_account',
  'user_id',
  'raw_user_id',
  'raw_email',
  'raw_phone',
  'pii',
  'raw_pii',
  'national_id',
  'tax_id',
]);

const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const SSN_PATTERN = /\b\d{3}-\d{2}-\d{4}\b/;

export function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function deepClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>)) {
    const v = (value as Record<string, unknown>)[key];
    if (v !== undefined) {
      out[key] = deepClone(v);
    }
  }
  return out as T;
}

export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
    return Object.freeze(value);
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    deepFreeze(record[key]);
  }
  return Object.freeze(value);
}

/** Convert an arbitrary JSON-compatible value into a sorted CanonicalValueAST. */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number ${String(value)} cannot be canonicalized`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalAst(item === undefined ? null : item));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareUtf16);
    const out: Record<string, CanonicalValueAST> = {};
    for (const k of keys) {
      const v = record[k];
      if (v !== undefined) {
        out[k] = toCanonicalAst(v);
      }
    }
    return out;
  }
  return String(value);
}

/** Scan arbitrary payload or context features for disallowed raw PII keys or patterns. */
export function findPiiViolation(value: unknown, path = 'payload'): string | null {
  if (typeof value === 'string') {
    if (EMAIL_PATTERN.test(value) || SSN_PATTERN.test(value)) {
      return `Raw PII pattern detected at "${path}"`;
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = findPiiViolation(value[i], `${path}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  if (value !== null && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const normalized = k.trim().toLowerCase();
      if (DISALLOWED_PII_KEYS.has(normalized)) {
        return `Disallowed raw PII field "${k}" detected at "${path}"`;
      }
      const hit = findPiiViolation(v, `${path}.${k}`);
      if (hit) return hit;
    }
  }
  return null;
}

export function computePolicyDigest(policy: Omit<MemoryQuotaPolicy, 'policy_digest'>): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'memory-trace',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(policy),
  });
}

export function computeEnvelopeDigest(envelope: MemoryEnvelopeRef): ContentDigest {
  const elided = elideOcCtrMem002Defaults(
    'MemoryEnvelopeRef',
    envelope as unknown as Record<string, unknown>
  );
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'memory-trace',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

export function computeErasureAttestationDigest(
  body: Omit<ErasureAttestation, 'attestation_digest' | 'kernel_signature'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'memory-trace',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(body),
  });
}

export function computeRetrievalResultDigest(
  entries: readonly RetrievedMemoryEntry[]
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'memory-trace',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(entries),
  });
}
