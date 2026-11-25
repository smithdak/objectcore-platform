import { createHash } from 'node:crypto';
import {
  ContractError,
  IRDigestDomain_VARIANTS,
  IRHashAlg_VARIANTS,
  type IRDigest,
  type IRDigestDomain,
  type IRHashAlg,
} from '@objectcore/ir-contracts';

const textEncoder = new TextEncoder();

const HASH_ALGS = new Set<string>(IRHashAlg_VARIANTS);
const DIGEST_DOMAINS = new Set<string>(IRDigestDomain_VARIANTS);
const HEX64_REGEX = /^[0-9a-f]{64}$/;

// Standard BLAKE3 IV constants (first 32 bits of fractional parts of sqrt(primes 2..19))
const BLAKE3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const BLAKE3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8] as const;

const CHUNK_LEN = 1024;
const BLOCK_LEN = 64;
const FLAG_CHUNK_START = 1;
const FLAG_CHUNK_END = 2;
const FLAG_PARENT = 4;
const FLAG_ROOT = 8;

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(
  state: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  mx: number,
  my: number
): void {
  state[a] = (state[a] + state[b] + mx) | 0;
  state[d] = rotr32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) | 0;
  state[b] = rotr32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b] + my) | 0;
  state[d] = rotr32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) | 0;
  state[b] = rotr32(state[b] ^ state[c], 7);
}

function blake3Round(state: Uint32Array, m: Uint32Array): void {
  // Columns
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  // Diagonals
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
}

function permuteMsgWords(m: Uint32Array, scratch: Uint32Array): void {
  for (let i = 0; i < 16; i++) {
    scratch[i] = m[BLAKE3_MSG_PERM[i]];
  }
  m.set(scratch);
}

function blake3Compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: bigint,
  blockLen: number,
  flags: number
): Uint32Array {
  const state = new Uint32Array(16);
  state[0] = cv[0];
  state[1] = cv[1];
  state[2] = cv[2];
  state[3] = cv[3];
  state[4] = cv[4];
  state[5] = cv[5];
  state[6] = cv[6];
  state[7] = cv[7];
  state[8] = BLAKE3_IV[0];
  state[9] = BLAKE3_IV[1];
  state[10] = BLAKE3_IV[2];
  state[11] = BLAKE3_IV[3];
  state[12] = Number(counter & 0xffffffffn);
  state[13] = Number((counter >> 32n) & 0xffffffffn);
  state[14] = blockLen >>> 0;
  state[15] = flags >>> 0;

  const m = new Uint32Array(blockWords);
  const scratch = new Uint32Array(16);

  for (let r = 0; r < 7; r++) {
    blake3Round(state, m);
    if (r < 6) {
      permuteMsgWords(m, scratch);
    }
  }

  for (let i = 0; i < 8; i++) {
    state[i] ^= state[i + 8];
    state[i + 8] ^= cv[i];
  }
  return state;
}

function bytesToWordsLE(block: Uint8Array): Uint32Array {
  const words = new Uint32Array(16);
  const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
  const fullWords = Math.floor(block.byteLength / 4);
  for (let i = 0; i < fullWords; i++) {
    words[i] = view.getUint32(i * 4, true);
  }
  const remStart = fullWords * 4;
  if (remStart < block.byteLength) {
    let w = 0;
    for (let i = remStart; i < block.byteLength; i++) {
      w |= block[i] << ((i - remStart) * 8);
    }
    words[fullWords] = w >>> 0;
  }
  return words;
}

function wordsToHexLE(words: Uint32Array, count = 8): string {
  const bytes = new Uint8Array(count * 4);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < count; i++) {
    view.setUint32(i * 4, words[i], true);
  }
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function first8(state: Uint32Array): Uint32Array {
  return state.slice(0, 8);
}

function parentCv(left: Uint32Array, right: Uint32Array, flags: number): Uint32Array {
  const blockWords = new Uint32Array(16);
  blockWords.set(left, 0);
  blockWords.set(right, 8);
  return first8(blake3Compress(BLAKE3_IV, blockWords, 0n, BLOCK_LEN, FLAG_PARENT | flags));
}

/**
 * Pure TypeScript BLAKE3-256 implementation (standard unkeyed mode) returning 32-byte hex digest.
 */
export function blake3_256(input: Uint8Array): string {
  const cvStack: Uint32Array[] = [];
  let cv: Uint32Array = new Uint32Array(BLAKE3_IV);
  let chunkCounter = 0n;
  let blocksCompressed = 0;
  let blockBuf = new Uint8Array(BLOCK_LEN);
  let blockLen = 0;

  const pushChunkCv = (completedCv: Uint32Array, counter: bigint): void => {
    let newCv = completedCv;
    let totalChunks = counter + 1n;
    while ((totalChunks & 1n) === 0n) {
      const left = cvStack.pop()!;
      newCv = parentCv(left, newCv, 0);
      totalChunks >>= 1n;
    }
    cvStack.push(newCv);
  };

  let offset = 0;
  while (offset < input.length) {
    // If current chunk already holds 1024 bytes, finalize it before accepting new bytes
    if (blocksCompressed * BLOCK_LEN + blockLen === CHUNK_LEN) {
      const words = bytesToWordsLE(blockBuf);
      const startFlag = blocksCompressed === 0 ? FLAG_CHUNK_START : 0;
      const completed = first8(
        blake3Compress(cv, words, chunkCounter, BLOCK_LEN, startFlag | FLAG_CHUNK_END)
      );
      pushChunkCv(completed, chunkCounter);
      chunkCounter += 1n;
      cv = new Uint32Array(BLAKE3_IV);
      blocksCompressed = 0;
      blockBuf.fill(0);
      blockLen = 0;
    }

    if (blockLen === BLOCK_LEN) {
      const words = bytesToWordsLE(blockBuf);
      const startFlag = blocksCompressed === 0 ? FLAG_CHUNK_START : 0;
      cv = first8(blake3Compress(cv, words, chunkCounter, BLOCK_LEN, startFlag));
      blocksCompressed += 1;
      blockBuf.fill(0);
      blockLen = 0;
    }

    const take = Math.min(BLOCK_LEN - blockLen, input.length - offset);
    blockBuf.set(input.subarray(offset, offset + take), blockLen);
    blockLen += take;
    offset += take;
  }

  // Finalize remaining block in current chunk
  const padded = blockBuf.subarray(0, blockLen);
  const lastWords = bytesToWordsLE(padded);
  const startFlag = blocksCompressed === 0 ? FLAG_CHUNK_START : 0;
  const lastFlags = startFlag | FLAG_CHUNK_END;

  if (cvStack.length === 0) {
    const out = blake3Compress(cv, lastWords, chunkCounter, blockLen, lastFlags | FLAG_ROOT);
    return wordsToHexLE(out, 8);
  }

  let acc = first8(blake3Compress(cv, lastWords, chunkCounter, blockLen, lastFlags));
  while (cvStack.length > 0) {
    const left = cvStack.pop()!;
    const rootFlag = cvStack.length === 0 ? FLAG_ROOT : 0;
    acc = parentCv(left, acc, rootFlag);
  }
  return wordsToHexLE(acc, 8);
}

/** Validate that a string is 64 lowercase hexadecimal characters. */
export function isValidHex64(value: unknown): value is string {
  return typeof value === 'string' && HEX64_REGEX.test(value);
}

/** Validate hash algorithm against IRHashAlg. */
export function assertValidIRHashAlg(alg: unknown): asserts alg is IRHashAlg {
  if (typeof alg !== 'string' || !HASH_ALGS.has(alg)) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      `Unsupported IRHashAlg: ${String(alg)}`
    );
  }
}

/** Validate digest domain against IRDigestDomain. */
export function assertValidIRDigestDomain(domain: unknown): asserts domain is IRDigestDomain {
  if (typeof domain !== 'string' || !DIGEST_DOMAINS.has(domain)) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      `Unsupported IRDigestDomain: ${String(domain)}`
    );
  }
}

/** Encode a non-negative safe integer as 8-byte big-endian u64be. */
export function encodeU64BE(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new ContractError(
      'E_IR_CANONICAL_ENCODING_FAILED',
      `Invalid byte length for u64be: ${length}`
    );
  }
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(length), false);
  return buf;
}

/** Hash raw preimage bytes with blake3-256 or sha2-256. */
export function hashRawPreimage(alg: IRHashAlg, preimage: Uint8Array): string {
  assertValidIRHashAlg(alg);
  if (alg === 'blake3-256') {
    return blake3_256(preimage);
  }
  return createHash('sha256').update(preimage).digest('hex');
}

/**
 * Compute length-delimited domain-separated IRDigest matching S01 Preimage semantics:
 * Preimage(domain, B) = UTF8("oc:v1:" || domain || ":") || u64be(|B|) || B
 */
export function computeDomainDigest(
  alg: IRHashAlg,
  domain: IRDigestDomain,
  canonicalBytes: Uint8Array
): IRDigest {
  assertValidIRHashAlg(alg);
  assertValidIRDigestDomain(domain);

  const prefix = textEncoder.encode(`oc:v1:${domain}:`);
  const lenBytes = encodeU64BE(canonicalBytes.length);
  const preimage = new Uint8Array(prefix.length + lenBytes.length + canonicalBytes.length);
  preimage.set(prefix, 0);
  preimage.set(lenBytes, prefix.length);
  preimage.set(canonicalBytes, prefix.length + lenBytes.length);

  return {
    alg,
    domain,
    digest_hex: hashRawPreimage(alg, preimage),
  };
}

/** Structural equality check for two IRDigest records. */
export function irDigestEquals(a: IRDigest, b: IRDigest): boolean {
  return a.alg === b.alg && a.domain === b.domain && a.digest_hex === b.digest_hex;
}
