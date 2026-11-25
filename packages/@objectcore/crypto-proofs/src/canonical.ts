import {
  ContractError,
  canonicalDeepEqual,
  type CanonicalValueAST,
} from '@objectcore/tcb-contracts';

const textEncoder = new TextEncoder();
const textDecoderFatal = new TextDecoder('utf-8', { fatal: true });

/** Smallest positive normal IEEE 754 binary64 value (2^-1022). */
const MIN_NORMAL_FLOAT64 = 2.2250738585072014e-308;

/** Validate that a string contains no unpaired UTF-16 surrogates and is in Unicode NFC. */
export function assertValidNfcString(value: string, context = 'string'): void {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) {
        throw new ContractError(
          'E_TCB_CANON_INVALID_ENCODING',
          `Unpaired high surrogate in ${context}`
        );
      }
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw new ContractError(
          'E_TCB_CANON_INVALID_ENCODING',
          `Unpaired high surrogate in ${context}`
        );
      }
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new ContractError(
        'E_TCB_CANON_INVALID_ENCODING',
        `Unpaired low surrogate in ${context}`
      );
    }
  }
  if (value.normalize('NFC') !== value) {
    throw new ContractError(
      'E_TCB_CANON_INVALID_ENCODING',
      `Non-NFC Unicode string in ${context}`
    );
  }
}

/** Validate and normalize a finite, non-subnormal number (-0 becomes 0). */
export function normalizeCanonicalNumber(value: number): number {
  if (!Number.isFinite(value)) {
    throw new ContractError(
      'E_TCB_CANON_NON_DETERMINISTIC',
      `Non-finite number (${String(value)}) is forbidden in canonical serialization`
    );
  }
  if (value !== 0 && Math.abs(value) < MIN_NORMAL_FLOAT64) {
    throw new ContractError(
      'E_TCB_CANON_NON_DETERMINISTIC',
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

function compareUtf16(a: string, b: string): number {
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

/**
 * Recursively validate, normalize (-0 -> 0, NFC strings), detect cycles and duplicate keys,
 * and apply top-level canonical default elision.
 */
function normalizeAst(
  value: unknown,
  ancestors: WeakSet<object>,
  defaults?: Record<string, unknown>
): CanonicalValueAST {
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
      'E_TCB_CANON_NON_DETERMINISTIC',
      'undefined value is forbidden in canonical serialization'
    );
  }
  if (typeof value !== 'object') {
    throw new ContractError(
      'E_TCB_CANON_NON_DETERMINISTIC',
      `Unsupported value type "${typeof value}" in canonical serialization`
    );
  }

  const objRef = value as object;
  if (ancestors.has(objRef)) {
    throw new ContractError(
      'E_TCB_CANON_NON_DETERMINISTIC',
      'Cyclic reference is forbidden in canonical serialization'
    );
  }

  if (Array.isArray(value)) {
    ancestors.add(objRef);
    try {
      const out: CanonicalValueAST[] = [];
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
      'E_TCB_CANON_NON_DETERMINISTIC',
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
          'E_TCB_CANON_DUPLICATE_KEY',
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
          'E_TCB_CANON_DUPLICATE_KEY',
          `Duplicate key "${k}" in canonical object`
        );
      }
      seen.add(k);
    }

    const sortedKeys = [...rawKeys].sort(compareUtf16);
    const out: Record<string, CanonicalValueAST> = {};
    for (const k of sortedKeys) {
      const rawVal = value[k];
      if (rawVal === undefined) continue;
      const normalizedVal = normalizeAst(rawVal, ancestors);
      if (
        defaults !== undefined &&
        Object.prototype.hasOwnProperty.call(defaults, k) &&
        canonicalDeepEqual(normalizedVal, normalizeAstValueForDefaultCompare(defaults[k]))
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

function normalizeAstValueForDefaultCompare(val: unknown): unknown {
  if (typeof val === 'number' && Object.is(val, -0)) return 0;
  return val;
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

function encodeCanonicalJsonNode(node: CanonicalValueAST): string {
  if (node === null) return 'null';
  if (typeof node === 'boolean') return node ? 'true' : 'false';
  if (typeof node === 'number') return node.toString(10);
  if (typeof node === 'string') return serializeJsonString(node);
  if (Array.isArray(node)) {
    const items = node.map((item) => encodeCanonicalJsonNode(item));
    return `[${items.join(',')}]`;
  }
  const keys = Object.keys(node).sort(compareUtf16);
  const parts = keys.map(
    (k) => `${serializeJsonString(k)}:${encodeCanonicalJsonNode((node as Record<string, CanonicalValueAST>)[k])}`
  );
  return `{${parts.join(',')}}`;
}

/**
 * Canonicalize a value into OC-CANON-JSON-v1 canonical UTF-8 text (RFC 8785 compatible + strict guards).
 */
export function canonicalizeJsonV1Text(
  value: unknown,
  defaults?: Record<string, unknown>
): string {
  const ast = normalizeAst(value, new WeakSet<object>(), defaults);
  return encodeCanonicalJsonNode(ast);
}

/**
 * Canonicalize a value into OC-CANON-JSON-v1 UTF-8 bytes without BOM.
 */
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

/** Encode a finite normal non-integer float into IEEE 754 binary16 if exact, else null. */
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
    const exp16 = exp64 + 15;
    const mant16 = fracHi >>> 10;
    bits16 = (sign << 15) | (exp16 << 10) | mant16;
  } else if (exp64 >= -24 && exp64 <= -15) {
    const sig = (1n << 52n) | (BigInt(fracHi) << 32n) | BigInt(lo);
    const rshift = BigInt(42 + (-14 - exp64));
    const mask = (1n << rshift) - 1n;
    if ((sig & mask) !== 0n) {
      return null;
    }
    const mant16 = Number(sig >> rshift);
    bits16 = (sign << 15) | mant16;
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

function encodeCanonicalCborNode(node: CanonicalValueAST): Uint8Array {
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

  const record = node as Record<string, CanonicalValueAST>;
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

/**
 * Canonicalize a value into OC-CANON-CBOR-v1 deterministic CBOR bytes (RFC 8949 §4.2).
 */
export function canonicalizeCborV1(
  value: unknown,
  defaults?: Record<string, unknown>
): Uint8Array {
  const ast = normalizeAst(value, new WeakSet<object>(), defaults);
  return encodeCanonicalCborNode(ast);
}

/**
 * Strict JSON parser enforcing UTF-8 without BOM, NFC strings, no unpaired surrogates,
 * no duplicate keys (E_TCB_CANON_DUPLICATE_KEY), and finite non-subnormal numbers.
 */
export function parseCanonicalJsonV1(input: string | Uint8Array): CanonicalValueAST {
  let text: string;
  if (input instanceof Uint8Array) {
    if (input.length >= 3 && input[0] === 0xef && input[1] === 0xbb && input[2] === 0xbf) {
      throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'UTF-8 BOM is forbidden');
    }
    try {
      text = textDecoderFatal.decode(input);
    } catch {
      throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Invalid UTF-8 byte sequence');
    }
  } else {
    text = input;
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
      throw new ContractError('E_TCB_CANON_INVALID_ENCODING', `Expected string in ${context}`);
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
          'E_TCB_CANON_INVALID_ENCODING',
          `Unescaped control character in ${context}`
        );
      }
      if (code === 0x5c) {
        if (pos >= text.length) {
          throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Unterminated escape');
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
                'E_TCB_CANON_INVALID_ENCODING',
                'Invalid \\uXXXX unicode escape'
              );
            }
            pos += 4;
            out += String.fromCharCode(Number.parseInt(hex, 16));
            break;
          }
          default:
            throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Invalid JSON escape');
        }
      } else {
        out += text[pos - 1];
      }
    }
    throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Unterminated JSON string');
  }

  function parseNumber(): number {
    const start = pos;
    if (text[pos] === '-') pos++;
    if (text[pos] === '0') {
      pos++;
      if (pos < text.length && text[pos] >= '0' && text[pos] <= '9') {
        throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Leading zeros in JSON number');
      }
    } else if (pos < text.length && text[pos] >= '1' && text[pos] <= '9') {
      while (pos < text.length && text[pos] >= '0' && text[pos] <= '9') pos++;
    } else {
      throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Invalid JSON number');
    }
    if (text[pos] === '.') {
      pos++;
      if (pos >= text.length || text[pos] < '0' || text[pos] > '9') {
        throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Invalid JSON fraction');
      }
      while (pos < text.length && text[pos] >= '0' && text[pos] <= '9') pos++;
    }
    if (text[pos] === 'e' || text[pos] === 'E') {
      pos++;
      if (text[pos] === '+' || text[pos] === '-') pos++;
      if (pos >= text.length || text[pos] < '0' || text[pos] > '9') {
        throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Invalid JSON exponent');
      }
      while (pos < text.length && text[pos] >= '0' && text[pos] <= '9') pos++;
    }
    const raw = text.slice(start, pos);
    return normalizeCanonicalNumber(Number(raw));
  }

  function parseValue(): CanonicalValueAST {
    skipWs();
    if (pos >= text.length) {
      throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Unexpected end of JSON input');
    }
    const ch = text[pos];
    if (ch === '{') {
      pos++;
      skipWs();
      const obj: Record<string, CanonicalValueAST> = {};
      const seen = new Set<string>();
      if (text[pos] === '}') {
        pos++;
        return obj;
      }
      while (true) {
        skipWs();
        const key = parseString('object key');
        if (seen.has(key)) {
          throw new ContractError(
            'E_TCB_CANON_DUPLICATE_KEY',
            `Duplicate JSON object key "${key}"`
          );
        }
        seen.add(key);
        skipWs();
        if (text[pos] !== ':') {
          throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Expected ":" after object key');
        }
        pos++;
        obj[key] = parseValue();
        skipWs();
        if (text[pos] === '}') {
          pos++;
          return obj;
        }
        if (text[pos] !== ',') {
          throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Expected "," or "}" in object');
        }
        pos++;
      }
    }
    if (ch === '[') {
      pos++;
      skipWs();
      const arr: CanonicalValueAST[] = [];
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
          throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Expected "," or "]" in array');
        }
        pos++;
      }
    }
    if (ch === '"') return parseString('string value');
    if (text.startsWith('true', pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith('false', pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith('null', pos)) {
      pos += 4;
      return null;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      return parseNumber();
    }
    throw new ContractError('E_TCB_CANON_INVALID_ENCODING', `Unexpected token "${ch}" in JSON`);
  }

  const root = parseValue();
  skipWs();
  if (pos !== text.length) {
    throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Trailing characters in JSON input');
  }
  return root;
}

function decodeFloat16(bits: number): number {
  const sign = (bits & 0x8000) !== 0 ? -1 : 1;
  const exp = (bits >>> 10) & 0x1f;
  const frac = bits & 0x03ff;
  if (exp === 0) {
    return sign * Math.pow(2, -14) * (frac / 1024);
  }
  if (exp === 0x1f) {
    return frac === 0 ? sign * Infinity : NaN;
  }
  return sign * Math.pow(2, exp - 15) * (1 + frac / 1024);
}

/**
 * Strict OC-CANON-CBOR-v1 decoder enforcing RFC 8949 §4.2 deterministic encoding,
 * shortest-length ints/floats, bytewise sorted map keys, no duplicate keys, and NFC UTF-8 strings.
 */
export function decodeCanonicalCborV1(bytes: Uint8Array): CanonicalValueAST {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 0;

  function ensureAvailable(n: number): void {
    if (offset + n > bytes.length) {
      throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Truncated CBOR input');
    }
  }

  function readArg(ai: number): bigint {
    if (ai < 24) return BigInt(ai);
    if (ai === 24) {
      ensureAvailable(1);
      const v = bytes[offset++];
      if (v < 24) {
        throw new ContractError('E_TCB_CANON_NON_DETERMINISTIC', 'Non-shortest CBOR integer');
      }
      return BigInt(v);
    }
    if (ai === 25) {
      ensureAvailable(2);
      const v = dv.getUint16(offset, false);
      offset += 2;
      if (v <= 0xff) {
        throw new ContractError('E_TCB_CANON_NON_DETERMINISTIC', 'Non-shortest CBOR integer');
      }
      return BigInt(v);
    }
    if (ai === 26) {
      ensureAvailable(4);
      const v = dv.getUint32(offset, false);
      offset += 4;
      if (v <= 0xffff) {
        throw new ContractError('E_TCB_CANON_NON_DETERMINISTIC', 'Non-shortest CBOR integer');
      }
      return BigInt(v);
    }
    if (ai === 27) {
      ensureAvailable(8);
      const v = dv.getBigUint64(offset, false);
      offset += 8;
      if (v <= 0xffffffffn) {
        throw new ContractError('E_TCB_CANON_NON_DETERMINISTIC', 'Non-shortest CBOR integer');
      }
      return v;
    }
    throw new ContractError(
      'E_TCB_CANON_NON_DETERMINISTIC',
      'Indefinite-length or reserved CBOR additional info is forbidden'
    );
  }

  function decodeItem(): CanonicalValueAST {
    ensureAvailable(1);
    const initial = bytes[offset++];
    const major = initial >>> 5;
    const ai = initial & 0x1f;

    if (ai === 31) {
      throw new ContractError(
        'E_TCB_CANON_NON_DETERMINISTIC',
        'Indefinite-length CBOR encoding is forbidden'
      );
    }

    switch (major) {
      case 0: {
        const arg = readArg(ai);
        if (arg > BigInt(Number.MAX_SAFE_INTEGER)) {
          throw new ContractError(
            'E_TCB_CANON_NON_DETERMINISTIC',
            'CBOR integer exceeds JS safe integer range'
          );
        }
        return Number(arg);
      }
      case 1: {
        const arg = readArg(ai);
        const signed = -1n - arg;
        if (signed < BigInt(Number.MIN_SAFE_INTEGER)) {
          throw new ContractError(
            'E_TCB_CANON_NON_DETERMINISTIC',
            'CBOR negative integer exceeds JS safe integer range'
          );
        }
        return Number(signed);
      }
      case 3: {
        const lenBig = readArg(ai);
        const len = Number(lenBig);
        ensureAvailable(len);
        const slice = bytes.subarray(offset, offset + len);
        offset += len;
        let text: string;
        try {
          text = textDecoderFatal.decode(slice);
        } catch {
          throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Invalid UTF-8 in CBOR text');
        }
        assertValidNfcString(text, 'CBOR text');
        return text;
      }
      case 4: {
        const len = Number(readArg(ai));
        const arr: CanonicalValueAST[] = [];
        for (let i = 0; i < len; i++) {
          arr.push(decodeItem());
        }
        return arr;
      }
      case 5: {
        const len = Number(readArg(ai));
        const obj: Record<string, CanonicalValueAST> = {};
        const seen = new Set<string>();
        let prevKeyRaw: Uint8Array | null = null;
        for (let i = 0; i < len; i++) {
          const keyStart = offset;
          const keyVal = decodeItem();
          if (typeof keyVal !== 'string') {
            throw new ContractError(
              'E_TCB_CANON_INVALID_ENCODING',
              'CBOR map keys must be text strings'
            );
          }
          const keyRaw = bytes.subarray(keyStart, offset);
          if (seen.has(keyVal)) {
            throw new ContractError(
              'E_TCB_CANON_DUPLICATE_KEY',
              `Duplicate CBOR map key "${keyVal}"`
            );
          }
          if (prevKeyRaw !== null && compareBytes(prevKeyRaw, keyRaw) >= 0) {
            throw new ContractError(
              'E_TCB_CANON_NON_DETERMINISTIC',
              'CBOR map keys are not in canonical bytewise sorted order'
            );
          }
          seen.add(keyVal);
          prevKeyRaw = keyRaw;
          obj[keyVal] = decodeItem();
        }
        return obj;
      }
      case 7: {
        if (ai === 20) return false;
        if (ai === 21) return true;
        if (ai === 22) return null;
        if (ai === 25) {
          ensureAvailable(2);
          const bits = dv.getUint16(offset, false);
          offset += 2;
          const num = decodeFloat16(bits);
          if (Object.is(num, -0) || Number.isInteger(num)) {
            throw new ContractError(
              'E_TCB_CANON_NON_DETERMINISTIC',
              'Non-shortest CBOR float16 encoding for integer or -0'
            );
          }
          return normalizeCanonicalNumber(num);
        }
        if (ai === 26) {
          ensureAvailable(4);
          const num = dv.getFloat32(offset, false);
          offset += 4;
          if (
            Object.is(num, -0) ||
            (Number.isInteger(num) &&
              num >= Number.MIN_SAFE_INTEGER &&
              num <= Number.MAX_SAFE_INTEGER) ||
            encodeFloat16Exact(num) !== null
          ) {
            throw new ContractError(
              'E_TCB_CANON_NON_DETERMINISTIC',
              'Non-shortest CBOR float32 encoding'
            );
          }
          return normalizeCanonicalNumber(num);
        }
        if (ai === 27) {
          ensureAvailable(8);
          const num = dv.getFloat64(offset, false);
          offset += 8;
          if (
            Object.is(num, -0) ||
            (Number.isInteger(num) &&
              num >= Number.MIN_SAFE_INTEGER &&
              num <= Number.MAX_SAFE_INTEGER) ||
            encodeFloat16Exact(num) !== null
          ) {
            throw new ContractError(
              'E_TCB_CANON_NON_DETERMINISTIC',
              'Non-shortest CBOR float64 encoding'
            );
          }
          const f32Test = new DataView(new ArrayBuffer(4));
          f32Test.setFloat32(0, num, false);
          if (f32Test.getFloat32(0, false) === num) {
            throw new ContractError(
              'E_TCB_CANON_NON_DETERMINISTIC',
              'Non-shortest CBOR float64 encoding (fits in float32)'
            );
          }
          return normalizeCanonicalNumber(num);
        }
        throw new ContractError(
          'E_TCB_CANON_NON_DETERMINISTIC',
          `Unsupported CBOR simple/float additional info ${ai}`
        );
      }
      default:
        throw new ContractError(
          'E_TCB_CANON_NON_DETERMINISTIC',
          `Unsupported CBOR major type ${major}`
        );
    }
  }

  const root = decodeItem();
  if (offset !== bytes.length) {
    throw new ContractError('E_TCB_CANON_INVALID_ENCODING', 'Trailing bytes after CBOR root');
  }
  return root;
}
