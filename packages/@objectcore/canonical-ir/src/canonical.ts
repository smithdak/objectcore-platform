import {
  ContractError,
  canonicalDeepEqual,
  elideOcCtrIr001Defaults,
  elideOcCtrIr002Defaults,
  type ComputeIRBundleHashInput,
  type ContractExecutionContext,
  type DanglingExternalRef,
  type IRAsset,
  type IRBehavioralTraceBundle,
  type IRBundle,
  type IRCanonicalValue,
  type IRCompositionNode,
  type IRCompositionTree,
  type IRDigest,
  type IREntity,
  type IRExperiencePolicy,
  type IRHostBinding,
  type IRIdentityPolicy,
  type IRRouteEntry,
  type IRRouteTable,
  type IRSchema,
  type IRSideEffect,
  type IRWorkflow,
} from '@objectcore/ir-contracts';
import { assertValidIRHashAlg, computeDomainDigest } from './hash.js';

const textEncoder = new TextEncoder();
const textDecoderFatal = new TextDecoder('utf-8', { fatal: true });

/** Smallest positive normal IEEE 754 binary64 value (2^-1022). */
const MIN_NORMAL_FLOAT64 = 2.2250738585072014e-308;

/** Validate that a string contains no unpaired UTF-16 surrogates and is Unicode NFC normalized. */
export function assertValidNfcString(value: string, context = 'string'): void {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) {
        throw new ContractError(
          'E_IR_CANONICAL_ENCODING_FAILED',
          `Unpaired high surrogate in ${context}`
        );
      }
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw new ContractError(
          'E_IR_CANONICAL_ENCODING_FAILED',
          `Unpaired high surrogate in ${context}`
        );
      }
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new ContractError(
        'E_IR_CANONICAL_ENCODING_FAILED',
        `Unpaired low surrogate in ${context}`
      );
    }
  }
  if (value.normalize('NFC') !== value) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      `Non-NFC Unicode string in ${context}`
    );
  }
}

/** Validate finite, non-subnormal number and normalize -0 to 0. */
export function normalizeCanonicalNumber(value: number): number {
  if (!Number.isFinite(value)) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      `Non-finite number (${String(value)}) is forbidden in canonical serialization`
    );
  }
  if (value !== 0 && Math.abs(value) < MIN_NORMAL_FLOAT64) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      'Subnormal float is forbidden in canonical serialization'
    );
  }
  return Object.is(value, -0) ? 0 : value;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) {
      return a[i] < b[i] ? -1 : 1;
    }
  }
  return a.length - b.length;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function normalizeAst(
  value: unknown,
  ancestors: WeakSet<object>,
  defaults?: Record<string, unknown>
): IRCanonicalValue {
  if (value === null || typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'number') {
    return normalizeCanonicalNumber(value);
  }
  if (typeof value === 'string') {
    assertValidNfcString(value, 'string value');
    return value;
  }
  if (value === undefined) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      'undefined value is forbidden in canonical serialization'
    );
  }
  if (typeof value !== 'object') {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      `Unsupported value type "${typeof value}" in canonical serialization`
    );
  }

  const objRef = value as object;
  if (ancestors.has(objRef)) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      'Cyclic reference is forbidden in canonical serialization'
    );
  }

  if (Array.isArray(value)) {
    ancestors.add(objRef);
    try {
      const out: IRCanonicalValue[] = [];
      for (let i = 0; i < value.length; i++) {
        out.push(normalizeAst(value[i], ancestors));
      }
      return out;
    } finally {
      ancestors.delete(objRef);
    }
  }

  if (!isPlainObject(value)) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      'Non-plain object is forbidden in canonical serialization'
    );
  }

  ancestors.add(objRef);
  try {
    let rawKeys: string[];
    try {
      rawKeys = Object.keys(value);
    } catch (err) {
      if (err instanceof TypeError && /duplicate/i.test(err.message)) {
        throw new ContractError(
          'E_IR_CANONICAL_ENCODING_FAILED',
          `Duplicate key in canonical object: ${err.message}`
        );
      }
      throw err;
    }

    const seen = new Set<string>();
    for (const k of rawKeys) {
      assertValidNfcString(k, `object key "${k}"`);
      if (seen.has(k)) {
        throw new ContractError(
          'E_IR_CANONICAL_ENCODING_FAILED',
          `Duplicate key "${k}" in canonical object`
        );
      }
      seen.add(k);
    }

    const sortedKeys = [...rawKeys].sort(compareUtf16);
    const out: Record<string, IRCanonicalValue> = {};
    for (const k of sortedKeys) {
      const rawVal = value[k];
      if (rawVal === undefined) continue;
      const normalizedVal = normalizeAst(rawVal, ancestors);
      if (
        defaults !== undefined &&
        Object.prototype.hasOwnProperty.call(defaults, k) &&
        canonicalDeepEqual(normalizedVal, typeof defaults[k] === 'number' && Object.is(defaults[k], -0) ? 0 : defaults[k])
      ) {
        continue;
      }
      out[k] = normalizedVal;
    }
    return out;
  } finally {
    ancestors.delete(objRef);
  }
}

/** Validate all strings and numbers in an arbitrary AST without mutating it. */
export function assertCanonicalEncoding(value: unknown): void {
  normalizeAst(value, new WeakSet<object>());
}

function serializeJsonString(str: string): string {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    switch (code) {
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += '\\\\';
        break;
      case 0x08:
        out += '\\b';
        break;
      case 0x0c:
        out += '\\f';
        break;
      case 0x0a:
        out += '\\n';
        break;
      case 0x0d:
        out += '\\r';
        break;
      case 0x09:
        out += '\\t';
        break;
      default:
        if (code < 0x20) {
          out += `\\u${code.toString(16).padStart(4, '0')}`;
        } else {
          out += str[i];
        }
    }
  }
  out += '"';
  return out;
}

function encodeCanonicalJsonNode(node: IRCanonicalValue): string {
  if (node === null) return 'null';
  if (typeof node === 'boolean') return node ? 'true' : 'false';
  if (typeof node === 'number') return node.toString(10);
  if (typeof node === 'string') return serializeJsonString(node);
  if (Array.isArray(node)) {
    return `[${node.map((item) => encodeCanonicalJsonNode(item)).join(',')}]`;
  }
  const obj = node as Record<string, IRCanonicalValue>;
  const keys = Object.keys(obj).sort(compareUtf16);
  return `{${keys.map((k) => `${serializeJsonString(k)}:${encodeCanonicalJsonNode(obj[k])}`).join(',')}}`;
}

/** Canonicalize a value into OC-CANON-JSON-v1 canonical UTF-8 text. */
export function canonicalizeJsonV1Text(
  value: unknown,
  defaults?: Record<string, unknown>
): string {
  const ast = normalizeAst(value, new WeakSet<object>(), defaults);
  return encodeCanonicalJsonNode(ast);
}

/** Canonicalize a value into OC-CANON-JSON-v1 UTF-8 bytes without BOM. */
export function canonicalizeJsonV1(
  value: unknown,
  defaults?: Record<string, unknown>
): Uint8Array {
  return textEncoder.encode(canonicalizeJsonV1Text(value, defaults));
}

function encodeCborTypeAndArg(majorType: number, arg: bigint): Uint8Array {
  const mt = majorType << 5;
  if (arg < 24n) {
    return Uint8Array.of(mt | Number(arg));
  }
  if (arg <= 0xffn) {
    return Uint8Array.of(mt | 24, Number(arg));
  }
  if (arg <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = mt | 25;
    new DataView(out.buffer).setUint16(1, Number(arg), false);
    return out;
  }
  if (arg <= 0xffffffffn) {
    const out = new Uint8Array(5);
    out[0] = mt | 26;
    new DataView(out.buffer).setUint32(1, Number(arg), false);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = mt | 27;
  new DataView(out.buffer).setBigUint64(1, arg, false);
  return out;
}

function encodeFloat16Exact(n: number): Uint8Array | null {
  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  dv.setFloat64(0, n, false);
  const hi = dv.getUint32(0, false);
  const lo = dv.getUint32(4, false);

  const sign = (hi >>> 31) & 1;
  const exp64 = ((hi >>> 20) & 0x7ff) - 1023;
  const fracHi = hi & 0xfffff;

  let bits16: number;
  if (exp64 >= -14 && exp64 <= 15) {
    if (lo !== 0 || (fracHi & 0x3ff) !== 0) {
      return null;
    }
    bits16 = (sign << 15) | ((exp64 + 15) << 10) | (fracHi >>> 10);
  } else if (exp64 >= -24 && exp64 <= -15) {
    const sig = (1n << 52n) | (BigInt(fracHi) << 32n) | BigInt(lo);
    const rshift = BigInt(42 + (-14 - exp64));
    const mask = (1n << rshift) - 1n;
    if ((sig & mask) !== 0n) {
      return null;
    }
    bits16 = (sign << 15) | Number(sig >> rshift);
  } else {
    return null;
  }

  return Uint8Array.of(0xf9, (bits16 >>> 8) & 0xff, bits16 & 0xff);
}

function encodeCanonicalCborNumber(n: number): Uint8Array {
  if (Number.isInteger(n) && n >= Number.MIN_SAFE_INTEGER && n <= Number.MAX_SAFE_INTEGER) {
    if (n >= 0) {
      return encodeCborTypeAndArg(0, BigInt(n));
    }
    return encodeCborTypeAndArg(1, BigInt(-1) - BigInt(n));
  }

  const f16 = encodeFloat16Exact(n);
  if (f16 !== null) {
    return f16;
  }

  const f32Buf = new ArrayBuffer(5);
  const f32Dv = new DataView(f32Buf);
  f32Dv.setUint8(0, 0xfa);
  f32Dv.setFloat32(1, n, false);
  if (f32Dv.getFloat32(1, false) === n) {
    return new Uint8Array(f32Buf);
  }

  const f64Buf = new ArrayBuffer(9);
  const f64Dv = new DataView(f64Buf);
  f64Dv.setUint8(0, 0xfb);
  f64Dv.setFloat64(1, n, false);
  return new Uint8Array(f64Buf);
}

function encodeCanonicalCborString(str: string): Uint8Array {
  const utf8 = textEncoder.encode(str);
  return concatBytes([encodeCborTypeAndArg(3, BigInt(utf8.length)), utf8]);
}

function encodeCanonicalCborNode(node: IRCanonicalValue): Uint8Array {
  if (node === null) return Uint8Array.of(0xf6);
  if (typeof node === 'boolean') return Uint8Array.of(node ? 0xf5 : 0xf4);
  if (typeof node === 'number') return encodeCanonicalCborNumber(node);
  if (typeof node === 'string') return encodeCanonicalCborString(node);
  if (Array.isArray(node)) {
    const parts: Uint8Array[] = [encodeCborTypeAndArg(4, BigInt(node.length))];
    for (const item of node) {
      parts.push(encodeCanonicalCborNode(item));
    }
    return concatBytes(parts);
  }

  const record = node as Record<string, IRCanonicalValue>;
  const encodedPairs = Object.keys(record).map((k) => ({
    keyBytes: encodeCanonicalCborString(k),
    valBytes: encodeCanonicalCborNode(record[k]),
  }));
  encodedPairs.sort((a, b) => compareBytes(a.keyBytes, b.keyBytes));

  const parts: Uint8Array[] = [encodeCborTypeAndArg(5, BigInt(encodedPairs.length))];
  for (const pair of encodedPairs) {
    parts.push(pair.keyBytes, pair.valBytes);
  }
  return concatBytes(parts);
}

/** Canonicalize a value into OC-CANON-CBOR-v1 deterministic CBOR bytes (RFC 8949 §4.2). */
export function canonicalizeCborV1(
  value: unknown,
  defaults?: Record<string, unknown>
): Uint8Array {
  const ast = normalizeAst(value, new WeakSet<object>(), defaults);
  return encodeCanonicalCborNode(ast);
}

/**
 * Strict JSON parser enforcing UTF-8 without BOM, NFC strings, no unpaired surrogates,
 * no duplicate keys, and finite non-subnormal numbers.
 */
export function parseCanonicalJsonV1(input: string | Uint8Array): IRCanonicalValue {
  let text: string;
  if (input instanceof Uint8Array) {
    if (input.length >= 3 && input[0] === 0xef && input[1] === 0xbb && input[2] === 0xbf) {
      throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'UTF-8 BOM is forbidden');
    }
    try {
      text = textDecoderFatal.decode(input);
    } catch {
      throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Invalid UTF-8 byte sequence');
    }
  } else if (typeof input === 'string') {
    if (input.charCodeAt(0) === 0xfeff) {
      throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'UTF-8 BOM is forbidden');
    }
    text = input;
  } else {
    throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Input must be string or Uint8Array');
  }

  let pos = 0;

  function skipWs(): void {
    while (pos < text.length) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseString(context: string): string {
    if (text.charCodeAt(pos) !== 0x22) {
      throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', `Expected string in ${context}`);
    }
    pos++;
    let out = '';
    while (pos < text.length) {
      const code = text.charCodeAt(pos++);
      if (code === 0x22) {
        assertValidNfcString(out, context);
        return out;
      }
      if (code < 0x20) {
        throw new ContractError(
          'E_IR_CANONICAL_ENCODING_FAILED',
          `Unescaped control character in ${context}`
        );
      }
      if (code === 0x5c) {
        if (pos >= text.length) {
          throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Unterminated escape');
        }
        const esc = text.charCodeAt(pos++);
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += '\\';
            break;
          case 0x2f:
            out += '/';
            break;
          case 0x62:
            out += '\b';
            break;
          case 0x66:
            out += '\f';
            break;
          case 0x6e:
            out += '\n';
            break;
          case 0x72:
            out += '\r';
            break;
          case 0x74:
            out += '\t';
            break;
          case 0x75: {
            const hex = text.slice(pos, pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new ContractError(
                'E_IR_CANONICAL_ENCODING_FAILED',
                'Invalid \\uXXXX unicode escape'
              );
            }
            pos += 4;
            out += String.fromCharCode(Number.parseInt(hex, 16));
            break;
          }
          default:
            throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Invalid JSON escape');
        }
      } else {
        out += text[pos - 1];
      }
    }
    throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Unterminated JSON string');
  }

  function parseNumber(): number {
    const start = pos;
    if (text[pos] === '-') pos++;
    if (text[pos] === '0') {
      pos++;
      if (pos < text.length && text[pos] >= '0' && text[pos] <= '9') {
        throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Leading zeros in JSON number');
      }
    } else if (pos < text.length && text[pos] >= '1' && text[pos] <= '9') {
      while (pos < text.length && text[pos] >= '0' && text[pos] <= '9') pos++;
    } else {
      throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Invalid JSON number');
    }
    if (text[pos] === '.') {
      pos++;
      if (pos >= text.length || text[pos] < '0' || text[pos] > '9') {
        throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Invalid JSON fraction');
      }
      while (pos < text.length && text[pos] >= '0' && text[pos] <= '9') pos++;
    }
    if (text[pos] === 'e' || text[pos] === 'E') {
      pos++;
      if (text[pos] === '+' || text[pos] === '-') pos++;
      if (pos >= text.length || text[pos] < '0' || text[pos] > '9') {
        throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Invalid JSON exponent');
      }
      while (pos < text.length && text[pos] >= '0' && text[pos] <= '9') pos++;
    }
    const raw = text.slice(start, pos);
    return normalizeCanonicalNumber(Number(raw));
  }

  function parseValue(): IRCanonicalValue {
    skipWs();
    if (pos >= text.length) {
      throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Unexpected end of JSON');
    }
    const ch = text[pos];
    if (ch === '{') {
      pos++;
      skipWs();
      const obj: Record<string, IRCanonicalValue> = {};
      if (text[pos] === '}') {
        pos++;
        return obj;
      }
      const seenKeys = new Set<string>();
      while (true) {
        skipWs();
        const key = parseString('object key');
        if (seenKeys.has(key)) {
          throw new ContractError(
            'E_IR_CANONICAL_ENCODING_FAILED',
            `Duplicate JSON object key "${key}"`
          );
        }
        seenKeys.add(key);
        skipWs();
        if (text[pos] !== ':') {
          throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Expected ":" after object key');
        }
        pos++;
        obj[key] = parseValue();
        skipWs();
        if (text[pos] === '}') {
          pos++;
          return obj;
        }
        if (text[pos] !== ',') {
          throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Expected "," or "}" in object');
        }
        pos++;
      }
    }
    if (ch === '[') {
      pos++;
      skipWs();
      const arr: IRCanonicalValue[] = [];
      if (text[pos] === ']') {
        pos++;
        return arr;
      }
      while (true) {
        arr.push(parseValue());
        skipWs();
        if (text[pos] === ']') {
          pos++;
          return arr;
        }
        if (text[pos] !== ',') {
          throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Expected "," or "]" in array');
        }
        pos++;
      }
    }
    if (ch === '"') {
      return parseString('string value');
    }
    if (ch === 't' && text.startsWith('true', pos)) {
      pos += 4;
      return true;
    }
    if (ch === 'f' && text.startsWith('false', pos)) {
      pos += 5;
      return false;
    }
    if (ch === 'n' && text.startsWith('null', pos)) {
      pos += 4;
      return null;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      return parseNumber();
    }
    throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', `Unexpected JSON token "${ch}"`);
  }

  const parsed = parseValue();
  skipWs();
  if (pos !== text.length) {
    throw new ContractError('E_IR_CANONICAL_ENCODING_FAILED', 'Trailing characters in JSON input');
  }
  return parsed;
}

/**
 * Compute host specificity tuple per INV-IR-007:
 * (is_exact_host DESC, non_wildcard_label_count DESC, pattern_length DESC)
 */
export function computeHostSpecificity(hostPattern: string): [number, number, number] {
  const isExactHost = hostPattern.includes('*') ? 0 : 1;
  const labels = hostPattern.split('.').filter((l) => l.length > 0);
  const nonWildcardLabelCount = labels.filter((l) => !l.includes('*')).length;
  return [isExactHost, nonWildcardLabelCount, hostPattern.length];
}

/**
 * Strict total ordering for IRRouteEntry per INV-IR-007:
 * (host_specificity DESC, exact_literal_segs DESC, param_segs ASC, wildcard_segs ASC, precedence_rank ASC, route_id ASC)
 */
export function compareRouteEntries(a: IRRouteEntry, b: IRRouteEntry): number {
  const [aExact, aLabels, aLen] = computeHostSpecificity(a.host_pattern);
  const [bExact, bLabels, bLen] = computeHostSpecificity(b.host_pattern);
  if (aExact !== bExact) return bExact - aExact;
  if (aLabels !== bLabels) return bLabels - aLabels;
  if (aLen !== bLen) return bLen - aLen;

  if (a.specificity_tuple.exact_literal_segs !== b.specificity_tuple.exact_literal_segs) {
    return b.specificity_tuple.exact_literal_segs - a.specificity_tuple.exact_literal_segs;
  }
  if (a.specificity_tuple.param_segs !== b.specificity_tuple.param_segs) {
    return a.specificity_tuple.param_segs - b.specificity_tuple.param_segs;
  }
  if (a.specificity_tuple.wildcard_segs !== b.specificity_tuple.wildcard_segs) {
    return a.specificity_tuple.wildcard_segs - b.specificity_tuple.wildcard_segs;
  }
  if (a.precedence_rank !== b.precedence_rank) {
    return a.precedence_rank - b.precedence_rank;
  }
  return compareUtf16(a.route_id, b.route_id);
}

function canonicalizeCompositionNode(node: IRCompositionNode): Record<string, unknown> {
  const sortedChildren = [...node.children]
    .sort((a, b) => (a.order_index !== b.order_index ? a.order_index - b.order_index : compareUtf16(a.node_id, b.node_id)))
    .map(canonicalizeCompositionNode);
  const sortedBindings = [...node.data_bindings].sort((a, b) => {
    const p = compareUtf16(a.target_prop, b.target_prop);
    return p !== 0 ? p : compareUtf16(a.source_field_path, b.source_field_path);
  });
  const residual = node.residual_template_ast_or_markup
    ? {
        ...node.residual_template_ast_or_markup,
        extracted_free_variables: [...node.residual_template_ast_or_markup.extracted_free_variables].sort(compareUtf16),
        side_effect_markers: [...node.residual_template_ast_or_markup.side_effect_markers].sort(compareUtf16),
      }
    : null;

  return elideOcCtrIr001Defaults('IRCompositionNode', {
    ...node,
    data_bindings: sortedBindings,
    residual_template_ast_or_markup: residual,
    children: sortedChildren,
  });
}

function canonicalizeCompositionTree(tree: IRCompositionTree): Record<string, unknown> {
  const canonicalSlots: Record<string, Record<string, unknown>[]> = {};
  for (const slotKey of Object.keys(tree.root_slots).sort(compareUtf16)) {
    canonicalSlots[slotKey] = [...tree.root_slots[slotKey]]
      .sort((a, b) => (a.order_index !== b.order_index ? a.order_index - b.order_index : compareUtf16(a.node_id, b.node_id)))
      .map(canonicalizeCompositionNode);
  }
  return {
    ...tree,
    root_slots: canonicalSlots,
  };
}

function canonicalizeSchema(schema: IRSchema): Record<string, unknown> {
  return elideOcCtrIr001Defaults('IRSchema', {
    ...schema,
    composition_mixin_ids: [...schema.composition_mixin_ids].sort(compareUtf16),
    fields: [...schema.fields].sort((a, b) => compareUtf16(a.field_name, b.field_name)),
  });
}

function canonicalizeEntity(entity: IREntity): Record<string, unknown> {
  return elideOcCtrIr001Defaults('IREntity', { ...entity });
}

function canonicalizeExperiencePolicy(policy: IRExperiencePolicy): Record<string, unknown> {
  return elideOcCtrIr001Defaults('IRExperiencePolicy', { ...policy });
}

function canonicalizeWorkflow(workflow: IRWorkflow): Record<string, unknown> {
  return elideOcCtrIr001Defaults('IRWorkflow', {
    ...workflow,
    states: [...workflow.states]
      .sort((a, b) => compareUtf16(a.state_id, b.state_id))
      .map((s) => ({ ...s, auto_actions: [...s.auto_actions].sort(compareUtf16) })),
    transitions: [...workflow.transitions]
      .sort((a, b) => compareUtf16(a.transition_id, b.transition_id))
      .map((t) => ({
        ...t,
        allowed_role_ids: [...t.allowed_role_ids].sort(compareUtf16),
        side_effect_refs: [...t.side_effect_refs].sort(compareUtf16),
      })),
    in_flight_instances: [...workflow.in_flight_instances]
      .sort((a, b) => compareUtf16(a.instance_id, b.instance_id))
      .map((inst) => ({
        ...inst,
        assigned_principal_refs: [...inst.assigned_principal_refs].sort(compareUtf16),
      })),
  });
}

function compareHostBindings(a: IRHostBinding, b: IRHostBinding): number {
  const h = compareUtf16(a.host_pattern, b.host_pattern);
  if (h !== 0) return h;
  const s = compareUtf16(a.scheme, b.scheme);
  if (s !== 0) return s;
  const pa = a.port ?? -1;
  const pb = b.port ?? -1;
  if (pa !== pb) return pa - pb;
  return compareUtf16(a.site_key, b.site_key);
}

function canonicalizeRouteTable(routes: IRRouteTable): Record<string, unknown> {
  return elideOcCtrIr001Defaults('IRRouteTable', {
    ...routes,
    host_bindings: [...routes.host_bindings].sort(compareHostBindings),
    entries: [...routes.entries].sort(compareRouteEntries),
  });
}

function canonicalizeAsset(asset: IRAsset): Record<string, unknown> {
  return elideOcCtrIr001Defaults('IRAsset', {
    ...asset,
    usage_edges: [...asset.usage_edges].sort((a, b) => {
      const s = compareUtf16(a.source_node_id, b.source_node_id);
      if (s !== 0) return s;
      const f = compareUtf16(a.field_path, b.field_path);
      if (f !== 0) return f;
      return compareUtf16(a.crop_preset ?? '', b.crop_preset ?? '');
    }),
  });
}

function canonicalizeIdentityPolicy(policy: IRIdentityPolicy): Record<string, unknown> {
  return elideOcCtrIr001Defaults('IRIdentityPolicy', {
    ...policy,
    oidc_mapping: policy.oidc_mapping
      ? {
          ...policy.oidc_mapping,
          claim_values: [...policy.oidc_mapping.claim_values].sort(compareUtf16),
        }
      : null,
    abac_rules: policy.abac_rules.map((r) => ({
      ...r,
      allowed_actions: [...r.allowed_actions].sort(compareUtf16),
    })),
  });
}

function canonicalizeSideEffect(effect: IRSideEffect): Record<string, unknown> {
  return elideOcCtrIr001Defaults('IRSideEffect', { ...effect });
}

function compareDanglingRefs(a: DanglingExternalRef, b: DanglingExternalRef): number {
  const n = compareUtf16(a.referencing_node_id, b.referencing_node_id);
  if (n !== 0) return n;
  const f = compareUtf16(a.referencing_field, b.referencing_field);
  if (f !== 0) return f;
  return compareUtf16(a.missing_target_id, b.missing_target_id);
}

/**
 * Produce the canonically sorted and default-elided IRBundle payload (excluding bundle_hash)
 * ready for OC-CANON-CBOR-v1 / OC-CANON-JSON-v1 hashing.
 */
export function buildCanonicalIRBundleBody(bundle: IRBundle): Record<string, unknown> {
  const rawRecord = { ...bundle } as Record<string, unknown>;
  delete rawRecord.bundle_hash;

  const normalized: Record<string, unknown> = {
    ...rawRecord,
    schemas: [...bundle.schemas].sort((a, b) => compareUtf16(a.schema_id, b.schema_id)).map(canonicalizeSchema),
    entities: [...bundle.entities].sort((a, b) => compareUtf16(a.entity_id, b.entity_id)).map(canonicalizeEntity),
    compositions: [...bundle.compositions].sort((a, b) => compareUtf16(a.tree_id, b.tree_id)).map(canonicalizeCompositionTree),
    experience_policies: [...bundle.experience_policies]
      .sort((a, b) => compareUtf16(a.policy_id, b.policy_id))
      .map(canonicalizeExperiencePolicy),
    workflows: [...bundle.workflows].sort((a, b) => compareUtf16(a.workflow_id, b.workflow_id)).map(canonicalizeWorkflow),
    routes: canonicalizeRouteTable(bundle.routes),
    assets: [...bundle.assets].sort((a, b) => compareUtf16(a.asset_id, b.asset_id)).map(canonicalizeAsset),
    identity_policies: [...bundle.identity_policies]
      .sort((a, b) => compareUtf16(a.policy_id, b.policy_id))
      .map(canonicalizeIdentityPolicy),
    side_effects: [...bundle.side_effects]
      .sort((a, b) => compareUtf16(a.effect_id, b.effect_id))
      .map(canonicalizeSideEffect),
    dangling_refs: [...bundle.dangling_refs].sort(compareDanglingRefs),
  };

  return elideOcCtrIr001Defaults('IRBundle', normalized);
}

/**
 * OC-CTR-IR-001 ComputeIRBundleHash:
 * Deterministically sorts all 8 domains of an IRBundle, serializes via OC-CANON-CBOR-v1,
 * and computes the length-delimited domain-separated digest (domain: "ir-bundle").
 */
export function ComputeIRBundleHash(
  input: ComputeIRBundleHashInput,
  _ctx?: ContractExecutionContext
): IRDigest {
  assertValidIRHashAlg(input.alg);
  const body = buildCanonicalIRBundleBody(input.bundle);
  const cborBytes = canonicalizeCborV1(body);
  return computeDomainDigest(input.alg, 'ir-bundle', cborBytes);
}

/**
 * Produce the canonically normalized IRBehavioralTraceBundle payload (excluding bundle_hash)
 * ready for OC-CANON-CBOR-v1 hashing.
 */
export function buildCanonicalBehavioralTraceBody(
  traceBundle: IRBehavioralTraceBundle
): Record<string, unknown> {
  const rawRecord = { ...traceBundle } as Record<string, unknown>;
  delete rawRecord.bundle_hash;

  const sortedTraces: Record<string, unknown> = {};
  for (const key of Object.keys(traceBundle.traces).sort(compareUtf16)) {
    const entry = traceBundle.traces[key];
    sortedTraces[key] = {
      ...entry,
      persona_matrix_outcomes: [...entry.persona_matrix_outcomes]
        .sort((a, b) => compareUtf16(a.persona_id, b.persona_id))
        .map((p) => ({ ...p, vary_headers: [...p.vary_headers].sort(compareUtf16) })),
      synthetic_probe_results: [...entry.synthetic_probe_results].sort((a, b) => {
        const e = compareUtf16(a.effect_id, b.effect_id);
        return e !== 0 ? e : compareUtf16(a.probe_kind, b.probe_kind);
      }),
    };
  }

  return elideOcCtrIr002Defaults('IRBehavioralTraceBundle', {
    ...rawRecord,
    traces: sortedTraces,
  });
}

/**
 * OC-CTR-IR-002 ComputeBehavioralTraceHash:
 * Computes the canonical domain-separated digest over an IRBehavioralTraceBundle
 * under OC-CANON-CBOR-v1 (domain: "ir-trace").
 */
export function ComputeBehavioralTraceHash(
  input: IRBehavioralTraceBundle,
  _ctx?: ContractExecutionContext
): IRDigest {
  const alg = input.bundle_hash?.alg ?? 'blake3-256';
  assertValidIRHashAlg(alg);
  const body = buildCanonicalBehavioralTraceBody(input);
  const cborBytes = canonicalizeCborV1(body);
  return computeDomainDigest(alg, 'ir-trace', cborBytes);
}
