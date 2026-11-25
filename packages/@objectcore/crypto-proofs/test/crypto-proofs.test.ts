import { createHash } from 'node:crypto';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  ContractError,
  OC_CTR_TCB_001_FIELD_DEFAULTS,
  type ContentDigest,
  type LatticeScopeDescriptor,
  type PrincipalId,
  type ProofReceipt,
  type RevocationFrontier,
  type RootKeySet,
  type TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  buildMerkleProof,
  canonicalizeCborV1,
  canonicalizeJsonV1,
  canonicalizeJsonV1Text,
  ComputeCanonicalDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeRevocationMerkleRoot,
  decodeCanonicalCborV1,
  generateEd25519Keypair,
  generateP256Keypair,
  parseCanonicalJsonV1,
  signDigestEd25519,
  signDigestP256,
  VerifyProofReceipt,
  VerifySignature,
} from '../src/index.js';

function expectContractError(fn: () => unknown, expectedCode: string): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(ContractError);
  expect((caught as ContractError).code).toBe(expectedCode);
}

const ZERO_DIGEST: ContentDigest = {
  alg: 'blake3-256',
  domain: 'root-set',
  digest_hex: '0'.repeat(64),
};

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

function createTestTrustFixture(nowUtcMs = 1_700_000_000_000) {
  const rootKeys = generateEd25519Keypair();
  const rootPrincipalUnsigned: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000001',
    key_id: 'root-key-1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKeys.publicKeyHex,
    trust_anchor_digest: ZERO_DIGEST,
  };

  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: {
      epoch: 1,
      principals: [rootPrincipalUnsigned.id],
    },
  });

  const rootPrincipal: PrincipalId = {
    ...rootPrincipalUnsigned,
    trust_anchor_digest: rootSetDigest,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootSetDigest,
    active_principals: [rootPrincipal],
    epoch: 1,
  };

  const buildFrontier = (overrides?: Partial<RevocationFrontier>): RevocationFrontier => {
    const revokedTokenDigests = overrides?.revoked_token_digests ?? [];
    const revokedMerkleRoot =
      overrides?.revoked_token_merkle_root ??
      computeRevocationMerkleRoot(revokedTokenDigests, 'blake3-256');
    const issuedAtTx = overrides?.issued_at_tx ?? 100;
    const issuedAtUtcMs = overrides?.issued_at_utc_ms ?? nowUtcMs;
    const maxStalenessMs = overrides?.max_staleness_ms ?? 300_000;
    const frontierEpoch = overrides?.frontier_epoch ?? 1;
    const revokedPrincipalIds = overrides?.revoked_principal_ids ?? [];
    const revokedKeyIds = overrides?.revoked_key_ids ?? [];
    const signerPrincipal = overrides?.signer_principal ?? rootPrincipal;

    const frontierDigest =
      overrides?.frontier_digest ??
      ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'revocation',
        profile: 'OC-CANON-JSON-v1',
        value: {
          frontier_epoch: frontierEpoch,
          issued_at_tx: issuedAtTx,
          issued_at_utc_ms: issuedAtUtcMs,
          max_staleness_ms: maxStalenessMs,
          revoked_key_ids: revokedKeyIds,
          revoked_principal_ids: revokedPrincipalIds,
          revoked_token_merkle_root: {
            alg: revokedMerkleRoot.alg,
            domain: revokedMerkleRoot.domain,
            digest_hex: revokedMerkleRoot.digest_hex,
          },
        },
      });

    const signature =
      overrides?.signature ?? signDigestEd25519(frontierDigest, signerPrincipal, rootKeys.privateKeyHex);

    return {
      frontier_epoch: frontierEpoch,
      issued_at_tx: issuedAtTx,
      issued_at_utc_ms: issuedAtUtcMs,
      max_staleness_ms: maxStalenessMs,
      revoked_token_merkle_root: revokedMerkleRoot,
      revoked_token_digests: revokedTokenDigests,
      revoked_principal_ids: revokedPrincipalIds,
      revoked_key_ids: revokedKeyIds,
      frontier_digest: frontierDigest,
      signer_principal: signerPrincipal,
      signature,
    };
  };

  return {
    nowUtcMs,
    rootKeys,
    rootPrincipal,
    rootKeySet,
    rootSetDigest,
    buildFrontier,
  };
}

describe('@objectcore/crypto-proofs', () => {
  describe('OC-CANON-JSON-v1 & OC-CANON-CBOR-v1 canonicalization', () => {
    it('sorts keys lexicographically, removes whitespace, normalizes -0, and elides defaults', () => {
      const a = canonicalizeJsonV1Text(
        {
          z: -0,
          a: 'hello\n"world"',
          m: [true, false, null, 42, 3.5],
          _preservedExtensions: {},
        },
        { _preservedExtensions: {} }
      );
      const b = canonicalizeJsonV1Text({
        m: [true, false, null, 42, 3.5],
        a: 'hello\n"world"',
        z: 0,
      });

      expect(a).toBe('{"a":"hello\\n\\"world\\"","m":[true,false,null,42,3.5],"z":0}');
      expect(a).toBe(b);

      const sigElided = canonicalizeJsonV1Text(
        {
          sig_alg: 'ed25519',
          key_id: 'k1',
          key_epoch: 1,
          signature_hex: 'aa',
          webauthn_authenticator_data_b64: null,
          webauthn_client_data_hash_hex: null,
        },
        OC_CTR_TCB_001_FIELD_DEFAULTS.SignatureEnvelope
      );
      const sigOmitted = canonicalizeJsonV1Text({
        sig_alg: 'ed25519',
        key_id: 'k1',
        key_epoch: 1,
        signature_hex: 'aa',
      });
      expect(sigElided).toBe(sigOmitted);
    });

    it('produces deterministic RFC 8949 §4.2 CBOR bytes with bytewise key ordering and shortest floats', () => {
      const input = {
        bb: 0.5, // exact float16 (0xf9 0x38 0x00)
        a: -0,
        cc: 0.1, // requires float64 (0xfb)
        arr: [1, -1, -24, -25, 9007199254740991],
        nested: { '👍': true },
      };
      const cbor1 = canonicalizeCborV1(input);
      const cbor2 = canonicalizeCborV1({
        nested: { '👍': true },
        arr: [1, -1, -24, -25, 9007199254740991],
        cc: 0.1,
        a: 0,
        bb: 0.5,
      });
      expect(Buffer.from(cbor1).toString('hex')).toBe(Buffer.from(cbor2).toString('hex'));

      const decoded = decodeCanonicalCborV1(cbor1);
      expect(decoded).toEqual({
        a: 0,
        bb: 0.5,
        cc: 0.1,
        arr: [1, -1, -24, -25, 9007199254740991],
        nested: { '👍': true },
      });

      // Verify CBOR map key ordering by encoded key byte length first ("a" < "bb" even though "a" > "b" in some encodings)
      const cborKeyOrder = canonicalizeCborV1({ b: 1, aa: 2 });
      // Map(2): 0xa2, "b" (0x61 0x62): 1 (0x01), "aa" (0x62 0x61 0x61): 2 (0x02)
      expect(Buffer.from(cborKeyOrder).toString('hex')).toBe('a261620162616102');
    });

    it('rejects non-NFC strings and unpaired surrogates with E_TCB_CANON_INVALID_ENCODING', () => {
      const nonNfc = 'cafe\u0301'; // NFD e + combining acute
      expectContractError(() => canonicalizeJsonV1({ s: nonNfc }), 'E_TCB_CANON_INVALID_ENCODING');
      expectContractError(() => canonicalizeCborV1({ [nonNfc]: 1 }), 'E_TCB_CANON_INVALID_ENCODING');
      expectContractError(() => canonicalizeJsonV1('\uD800'), 'E_TCB_CANON_INVALID_ENCODING');
      expectContractError(() => canonicalizeCborV1('\uDC00'), 'E_TCB_CANON_INVALID_ENCODING');
      expectContractError(
        () => parseCanonicalJsonV1(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])),
        'E_TCB_CANON_INVALID_ENCODING'
      );
      expectContractError(
        () => parseCanonicalJsonV1('{"a":"\\uD800"}'),
        'E_TCB_CANON_INVALID_ENCODING'
      );
    });

    it('rejects NaN, Infinity, subnormals, undefined, and cycles with E_TCB_CANON_NON_DETERMINISTIC', () => {
      expectContractError(() => canonicalizeJsonV1(Number.NaN), 'E_TCB_CANON_NON_DETERMINISTIC');
      expectContractError(() => canonicalizeJsonV1(Number.POSITIVE_INFINITY), 'E_TCB_CANON_NON_DETERMINISTIC');
      expectContractError(() => canonicalizeCborV1(Number.NEGATIVE_INFINITY), 'E_TCB_CANON_NON_DETERMINISTIC');
      expectContractError(() => canonicalizeJsonV1(1e-320), 'E_TCB_CANON_NON_DETERMINISTIC');
      expectContractError(() => canonicalizeCborV1(1e-320), 'E_TCB_CANON_NON_DETERMINISTIC');
      expectContractError(() => canonicalizeJsonV1(undefined), 'E_TCB_CANON_NON_DETERMINISTIC');
      expectContractError(() => canonicalizeCborV1([1, undefined]), 'E_TCB_CANON_NON_DETERMINISTIC');

      const cyclic: Record<string, unknown> = {};
      cyclic.self = cyclic;
      expectContractError(() => canonicalizeJsonV1(cyclic), 'E_TCB_CANON_NON_DETERMINISTIC');

      // Indefinite-length CBOR array 0x9f 0xff
      expectContractError(
        () => decodeCanonicalCborV1(new Uint8Array([0x9f, 0xff])),
        'E_TCB_CANON_NON_DETERMINISTIC'
      );
      // Unsorted CBOR map keys ("aa" before "b")
      expectContractError(
        () => decodeCanonicalCborV1(Buffer.from('a262616102616201', 'hex')),
        'E_TCB_CANON_NON_DETERMINISTIC'
      );
    });

    it('rejects duplicate keys with E_TCB_CANON_DUPLICATE_KEY', () => {
      expectContractError(() => parseCanonicalJsonV1('{"a":1,"a":2}'), 'E_TCB_CANON_DUPLICATE_KEY');
      // CBOR map(2): "a": 1, "a": 2
      expectContractError(
        () => decodeCanonicalCborV1(Buffer.from('a2616101616102', 'hex')),
        'E_TCB_CANON_DUPLICATE_KEY'
      );
      // Proxy returning duplicate ownKeys
      const dupProxy = new Proxy(
        { a: 1 },
        {
          ownKeys() {
            return ['a', 'a'];
          },
          getOwnPropertyDescriptor() {
            return { enumerable: true, configurable: true };
          },
        }
      );
      expectContractError(() => canonicalizeJsonV1(dupProxy), 'E_TCB_CANON_DUPLICATE_KEY');
    });
  });

  describe('ComputeCanonicalDigest', () => {
    it('computes exact length-delimited domain-separated blake3-256 and sha2-256 digests', () => {
      const value = { hello: 'world', n: 123 };
      const canonicalBytes = canonicalizeJsonV1(value);
      const prefix = new TextEncoder().encode('oc:v1:node:');
      const len = new Uint8Array(8);
      new DataView(len.buffer).setBigUint64(0, BigInt(canonicalBytes.length), false);
      const preimage = Buffer.concat([prefix, len, canonicalBytes]);

      const expectedBlake3 = bytesToHex(blake3(preimage));
      const expectedSha256 = createHash('sha256').update(preimage).digest('hex');

      const dBlake3 = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'node',
        profile: 'OC-CANON-JSON-v1',
        value,
      });
      const dSha256 = ComputeCanonicalDigest({
        alg: 'sha2-256',
        domain: 'node',
        profile: 'OC-CANON-JSON-v1',
        value,
      });

      expect(dBlake3).toEqual({ alg: 'blake3-256', domain: 'node', digest_hex: expectedBlake3 });
      expect(dSha256).toEqual({ alg: 'sha2-256', domain: 'node', digest_hex: expectedSha256 });
    });

    it('enforces domain separation and profile separation', () => {
      const value = { payload: 'same' };
      const dNode = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'node',
        profile: 'OC-CANON-JSON-v1',
        value,
      });
      const dEdge = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'edge',
        profile: 'OC-CANON-JSON-v1',
        value,
      });
      const dCbor = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'node',
        profile: 'OC-CANON-CBOR-v1',
        value,
      });

      expect(dNode.digest_hex).not.toBe(dEdge.digest_hex);
      expect(dNode.digest_hex).not.toBe(dCbor.digest_hex);

      expectContractError(
        () =>
          ComputeCanonicalDigest({
            alg: 'md5' as 'sha2-256',
            domain: 'node',
            profile: 'OC-CANON-JSON-v1',
            value,
          }),
        'E_TCB_UNSUPPORTED_ALGORITHM'
      );
    });
  });

  describe('VerifySignature', () => {
    it('verifies Ed25519, ECDSA-P256-SHA256, and WebAuthn-ES256 signatures', () => {
      const fixture = createTestTrustFixture();
      const frontier = fixture.buildFrontier();
      const targetDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'proposal',
        profile: 'OC-CANON-JSON-v1',
        value: { id: 'prop-1' },
      });

      // 1. Ed25519 HUMAN_ROOT
      const edSig = signDigestEd25519(
        targetDigest,
        fixture.rootPrincipal,
        fixture.rootKeys.privateKeyHex
      );
      const edRes = VerifySignature({
        digest: targetDigest,
        signature: edSig,
        signer: fixture.rootPrincipal,
        root_key_set: fixture.rootKeySet,
        revocation_frontier: frontier,
        now_utc_ms: fixture.nowUtcMs,
      });
      expect(edRes).toEqual({
        valid: true,
        signer_id: fixture.rootPrincipal.id,
        key_id: fixture.rootPrincipal.key_id,
        verified_alg: 'ed25519',
      });

      // 2. ECDSA P-256 & WebAuthn ES256 HUMAN_ROOT principals
      const p256Keys = generateP256Keypair();
      const p256Principal: PrincipalId = {
        principal_class: 'HUMAN_ROOT',
        id: 'oc:principal:human-root:00000000000000000000000000000002',
        key_id: 'p256-key-1',
        key_epoch: 1,
        public_key_alg: 'ecdsa-p256-sha256',
        public_key_hex: p256Keys.publicKeyHex,
        trust_anchor_digest: fixture.rootSetDigest,
      };
      const webauthnPrincipal: PrincipalId = {
        ...p256Principal,
        id: 'oc:principal:human-root:00000000000000000000000000000003',
        key_id: 'webauthn-key-1',
        public_key_alg: 'webauthn-es256',
      };
      const extendedRootSet: RootKeySet = {
        ...fixture.rootKeySet,
        active_principals: [fixture.rootPrincipal, p256Principal, webauthnPrincipal],
      };

      const p256Sig = signDigestP256(
        targetDigest,
        p256Principal,
        p256Keys.privateKeyHex,
        'ecdsa-p256-sha256'
      );
      expect(
        VerifySignature({
          digest: targetDigest,
          signature: p256Sig,
          signer: p256Principal,
          root_key_set: extendedRootSet,
          revocation_frontier: frontier,
          now_utc_ms: fixture.nowUtcMs,
        }).verified_alg
      ).toBe('ecdsa-p256-sha256');

      const webauthnSig = signDigestP256(
        targetDigest,
        webauthnPrincipal,
        p256Keys.privateKeyHex,
        'webauthn-es256'
      );
      expect(
        VerifySignature({
          digest: targetDigest,
          signature: webauthnSig,
          signer: webauthnPrincipal,
          root_key_set: extendedRootSet,
          revocation_frontier: frontier,
          now_utc_ms: fixture.nowUtcMs,
        }).verified_alg
      ).toBe('webauthn-es256');

      // Tampering WebAuthn clientDataHash fails
      expectContractError(
        () =>
          VerifySignature({
            digest: targetDigest,
            signature: {
              ...webauthnSig,
              webauthn_client_data_hash_hex: 'f'.repeat(64),
            },
            signer: webauthnPrincipal,
            root_key_set: extendedRootSet,
            revocation_frontier: frontier,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_SIGNATURE_INVALID'
      );
    });

    it('rejects invalid signatures, untrusted keys, revoked keys, and stale/invalid revocation frontiers', () => {
      const fixture = createTestTrustFixture();
      const frontier = fixture.buildFrontier();
      const digest = ComputeCanonicalDigest({
        alg: 'sha2-256',
        domain: 'node',
        profile: 'OC-CANON-JSON-v1',
        value: { x: 1 },
      });
      const sig = signDigestEd25519(digest, fixture.rootPrincipal, fixture.rootKeys.privateKeyHex);

      // Invalid signature
      expectContractError(
        () =>
          VerifySignature({
            digest,
            signature: {
              ...sig,
              signature_hex: (sig.signature_hex[0] === 'a' ? 'b' : 'a') + sig.signature_hex.slice(1),
            },
            signer: fixture.rootPrincipal,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_SIGNATURE_INVALID'
      );

      // Untrusted key (not in RootKeySet)
      const rogueKeys = generateEd25519Keypair();
      const roguePrincipal: PrincipalId = {
        ...fixture.rootPrincipal,
        id: 'oc:principal:human-root:99999999999999999999999999999999',
        key_id: 'rogue-key',
        public_key_hex: rogueKeys.publicKeyHex,
      };
      const rogueSig = signDigestEd25519(digest, roguePrincipal, rogueKeys.privateKeyHex);
      expectContractError(
        () =>
          VerifySignature({
            digest,
            signature: rogueSig,
            signer: roguePrincipal,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_UNTRUSTED_KEY'
      );

      // Revoked agent key
      const agentKeys = generateEd25519Keypair();
      const agentPrincipal: PrincipalId = {
        principal_class: 'AUTONOMOUS_AGENT',
        id: 'oc:principal:autonomous-agent:00000000000000000000000000000010',
        key_id: 'agent-key-revoked',
        key_epoch: 1,
        public_key_alg: 'ed25519',
        public_key_hex: agentKeys.publicKeyHex,
        trust_anchor_digest: fixture.rootSetDigest,
      };
      const agentSig = signDigestEd25519(digest, agentPrincipal, agentKeys.privateKeyHex);
      const revokingFrontier = fixture.buildFrontier({
        revoked_key_ids: ['agent-key-revoked'],
        revoked_token_digests: [digest],
      });
      expectContractError(
        () =>
          VerifySignature({
            digest,
            signature: agentSig,
            signer: agentPrincipal,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: revokingFrontier,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_KEY_REVOKED'
      );

      // Stale RevocationFrontier (fail-closed)
      expectContractError(
        () =>
          VerifySignature({
            digest,
            signature: sig,
            signer: fixture.rootPrincipal,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_utc_ms: fixture.nowUtcMs + frontier.max_staleness_ms + 1,
          }),
        'E_TCB_REVOCATION_STALE'
      );

      // Tampered Merkle root on RevocationFrontier (fail-closed)
      expectContractError(
        () =>
          VerifySignature({
            digest,
            signature: sig,
            signer: fixture.rootPrincipal,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: {
              ...revokingFrontier,
              revoked_token_merkle_root: {
                alg: 'blake3-256',
                domain: 'proof-node',
                digest_hex: '0'.repeat(64),
              },
            },
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_REVOCATION_UNAVAILABLE'
      );

      // Missing RevocationFrontier (fail-closed)
      expectContractError(
        () =>
          VerifySignature({
            digest,
            signature: sig,
            signer: fixture.rootPrincipal,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: null as unknown as RevocationFrontier,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_REVOCATION_UNAVAILABLE'
      );
    });
  });

  describe('Merkle Tree & VerifyProofReceipt', () => {
    it('prevents odd-leaf Merkle malleability and builds valid proofs for odd and even leaf counts', () => {
      const leaves = [1, 2, 3].map((i) =>
        ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'proof-leaf',
          profile: 'OC-CANON-JSON-v1',
          value: { leaf: i },
        })
      );
      const root3 = computeMerkleRoot(leaves);
      const root4Dup = computeMerkleRoot([...leaves, leaves[2]]);
      expect(root3.digest_hex).not.toBe(root4Dup.digest_hex);

      for (let i = 0; i < leaves.length; i++) {
        const proof = buildMerkleProof(leaves, i);
        expect(proof.root.digest_hex).toBe(root3.digest_hex);
      }
    });

    it('verifies a complete Merkle-committed ProofReceipt and enforces all rejection guards', () => {
      const fixture = createTestTrustFixture();
      const frontier = fixture.buildFrontier();

      const verifierKeys = generateEd25519Keypair();
      const kernelMeasurement = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'ir-bundle',
        profile: 'OC-CANON-JSON-v1',
        value: { kernel_version: '1.0.0' },
      });
      const verifierPrincipal: PrincipalId = {
        principal_class: 'SYSTEM_KERNEL',
        id: 'oc:principal:system-kernel:00000000000000000000000000000020',
        key_id: 'kernel-verifier-1',
        key_epoch: 1,
        public_key_alg: 'ed25519',
        public_key_hex: verifierKeys.publicKeyHex,
        trust_anchor_digest: fixture.rootSetDigest,
        kernel_measurement_digest: kernelMeasurement,
      };
      const proposerId = 'oc:principal:autonomous-agent:00000000000000000000000000000099';

      const artifactDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'proposal',
        profile: 'OC-CANON-JSON-v1',
        value: { artifact: 'v1' },
      });

      const receiptLattice: LatticeScopeDescriptor = {
        brand: { mode: 'EXACT_SET', values: ['acme', 'globex'] },
        region: { mode: 'ALL', values: [] },
        locale: { mode: 'EXACT_SET', values: ['en-US'] },
        channel: { mode: 'ALL', values: [] },
      };

      const expectedLattice: LatticeScopeDescriptor = {
        brand: { mode: 'EXACT_SET', values: ['acme'] },
        region: { mode: 'EXACT_SET', values: ['us-east'] },
        locale: { mode: 'EXACT_SET', values: ['en-US'] },
        channel: { mode: 'EXACT_SET', values: ['web'] },
      };

      const leafBody = {
        receipt_id: 'rcpt-001',
        proof_kind: 'STRUCTURAL_SCHEMA' as const,
        artifact_digest: artifactDigest,
        predicate_id: 'OC-PROOF-STRUCTURAL-SCHEMA',
        lattice_scope: receiptLattice,
        verifier_principal: verifierPrincipal,
        proposer_principal_id: proposerId,
        issued_at_tx: 50,
        valid_until_tx: 150,
        issued_at_utc_ms: fixture.nowUtcMs - 10_000,
        valid_until_utc_ms: fixture.nowUtcMs + 60_000,
        counterexample_digest: null,
      };

      const receiptDigest = computeProofReceiptDigest(leafBody, 'blake3-256');
      const siblingLeaf = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'proof-leaf',
        profile: 'OC-CANON-JSON-v1',
        value: { sibling: 'other-receipt' },
      });
      const thirdLeaf = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'proof-leaf',
        profile: 'OC-CANON-JSON-v1',
        value: { sibling: 'third-receipt' },
      });
      const merkleProof = buildMerkleProof([siblingLeaf, receiptDigest, thirdLeaf], 1, 'blake3-256');
      const signature = signDigestEd25519(
        receiptDigest,
        verifierPrincipal,
        verifierKeys.privateKeyHex
      );

      const receipt: ProofReceipt = {
        ...leafBody,
        merkle_root: merkleProof.root,
        merkle_leaf_index: merkleProof.leafIndex,
        merkle_inclusion_path: merkleProof.steps,
        receipt_digest: receiptDigest,
        signature,
      };

      const trustedVerifiers: TrustedVerifierRegistry = {
        registry_digest: ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'root-set',
          profile: 'OC-CANON-JSON-v1',
          value: { verifiers: [verifierPrincipal.id] },
        }),
        verifiers_by_kind: {
          STRUCTURAL_SCHEMA: [verifierPrincipal],
        },
      };

      const verified = VerifyProofReceipt({
        receipt,
        expected_artifact_digest: artifactDigest,
        expected_proof_kind: 'STRUCTURAL_SCHEMA',
        expected_lattice_scope: expectedLattice,
        committed_merkle_roots: [merkleProof.root],
        trusted_verifiers: trustedVerifiers,
        root_key_set: fixture.rootKeySet,
        revocation_frontier: frontier,
        now_tx: 100,
        now_utc_ms: fixture.nowUtcMs,
      });

      expect(verified).toEqual({
        verified: true,
        receipt_digest: receiptDigest,
        merkle_root: merkleProof.root,
        proof_kind: 'STRUCTURAL_SCHEMA',
        artifact_digest: artifactDigest,
        lattice_scope: receiptLattice,
        verifier_principal_id: verifierPrincipal.id,
        proposer_principal_id: proposerId,
        verified_at_tx: 100,
      });

      // Bound > 32 Merkle steps
      expectContractError(
        () =>
          VerifyProofReceipt({
            receipt: {
              ...receipt,
              merkle_inclusion_path: Array.from({ length: 33 }, () => ({
                sibling_digest_hex: 'a'.repeat(64),
                position: 'LEFT' as const,
              })),
            },
            expected_artifact_digest: artifactDigest,
            expected_proof_kind: 'STRUCTURAL_SCHEMA',
            expected_lattice_scope: expectedLattice,
            committed_merkle_roots: [merkleProof.root],
            trusted_verifiers: trustedVerifiers,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_tx: 100,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_AXIOM_BOUND_EXCEEDED'
      );

      // Uncovered lattice scope
      expectContractError(
        () =>
          VerifyProofReceipt({
            receipt,
            expected_artifact_digest: artifactDigest,
            expected_proof_kind: 'STRUCTURAL_SCHEMA',
            expected_lattice_scope: ALL_LATTICE_SCOPE,
            committed_merkle_roots: [merkleProof.root],
            trusted_verifiers: trustedVerifiers,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_tx: 100,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_PROOF_BINDING_MISMATCH'
      );

      // Self-attestation forbidden
      const selfBody = { ...leafBody, proposer_principal_id: verifierPrincipal.id };
      const selfDigest = computeProofReceiptDigest(selfBody, 'blake3-256');
      const selfProof = buildMerkleProof([selfDigest], 0, 'blake3-256');
      const selfReceipt: ProofReceipt = {
        ...selfBody,
        merkle_root: selfProof.root,
        merkle_leaf_index: 0,
        merkle_inclusion_path: selfProof.steps,
        receipt_digest: selfDigest,
        signature: signDigestEd25519(selfDigest, verifierPrincipal, verifierKeys.privateKeyHex),
      };
      expectContractError(
        () =>
          VerifyProofReceipt({
            receipt: selfReceipt,
            expected_artifact_digest: artifactDigest,
            expected_proof_kind: 'STRUCTURAL_SCHEMA',
            expected_lattice_scope: expectedLattice,
            committed_merkle_roots: [selfProof.root],
            trusted_verifiers: trustedVerifiers,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_tx: 100,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_SELF_ATTESTATION_FORBIDDEN'
      );

      // Untrusted verifier
      expectContractError(
        () =>
          VerifyProofReceipt({
            receipt,
            expected_artifact_digest: artifactDigest,
            expected_proof_kind: 'STRUCTURAL_SCHEMA',
            expected_lattice_scope: expectedLattice,
            committed_merkle_roots: [merkleProof.root],
            trusted_verifiers: { ...trustedVerifiers, verifiers_by_kind: {} },
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_tx: 100,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_UNTRUSTED_VERIFIER'
      );

      // Uncommitted merkle_root
      expectContractError(
        () =>
          VerifyProofReceipt({
            receipt,
            expected_artifact_digest: artifactDigest,
            expected_proof_kind: 'STRUCTURAL_SCHEMA',
            expected_lattice_scope: expectedLattice,
            committed_merkle_roots: [],
            trusted_verifiers: trustedVerifiers,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_tx: 100,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_MERKLE_INCLUSION_FAILED'
      );

      // Tampered receipt_digest
      expectContractError(
        () =>
          VerifyProofReceipt({
            receipt: {
              ...receipt,
              receipt_digest: { ...receiptDigest, digest_hex: 'b'.repeat(64) },
            },
            expected_artifact_digest: artifactDigest,
            expected_proof_kind: 'STRUCTURAL_SCHEMA',
            expected_lattice_scope: expectedLattice,
            committed_merkle_roots: [merkleProof.root],
            trusted_verifiers: trustedVerifiers,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_tx: 100,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_DIGEST_MISMATCH'
      );

      // Expired dual-clock tx
      expectContractError(
        () =>
          VerifyProofReceipt({
            receipt,
            expected_artifact_digest: artifactDigest,
            expected_proof_kind: 'STRUCTURAL_SCHEMA',
            expected_lattice_scope: expectedLattice,
            committed_merkle_roots: [merkleProof.root],
            trusted_verifiers: trustedVerifiers,
            root_key_set: fixture.rootKeySet,
            revocation_frontier: frontier,
            now_tx: 151,
            now_utc_ms: fixture.nowUtcMs,
          }),
        'E_TCB_PROOF_EXPIRED'
      );
    });
  });
});
