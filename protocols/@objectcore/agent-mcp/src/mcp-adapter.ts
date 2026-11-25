import {
  canonicalizeJsonV1Text,
  contentDigestEquals,
} from '@objectcore/crypto-proofs';
import {
  ContractError,
  type ContractExecutionContext,
  type LatticeCoord,
  type TxCommitHash,
} from '@objectcore/graph-contracts';
import {
  type ActVerbRequest,
  type BindProtocolTransportRequest,
  type CloseSessionRequest,
  type DelegateSessionCapabilityRequest,
  type ProtocolSemver,
  type ProtocolTransportSpec,
  type QueryVerbRequest,
  type SessionHandshakeRequest,
  type SimulateBranchActionRequest,
} from '@objectcore/protocol-contracts';
import {
  HashAlg_VARIANTS,
  type CapabilityToken,
  type ContentDigest,
  type HashAlg,
  type PrincipalId,
} from '@objectcore/tcb-contracts';
import {
  computeProtocolTransportSpecDigest,
  deepClone,
  extractPreservedExtensions,
  signProtocolDigest,
  toCanonicalAst,
} from './canonical.js';
import { createProtocolKernel } from './kernel.js';
import {
  isPlainObject,
  throwProtocolError,
  type JsonRpcId,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpProtocolAdapter,
  type McpProtocolAdapterOptions,
  type McpResourceDescriptor,
  type McpResourceReadResult,
  type McpResourceTemplate,
  type McpToolCallResult,
  type McpToolDefinition,
  type ParsedMcpSurfaceUri,
} from './types.js';

const HASH_ALGS = new Set<string>(HashAlg_VARIANTS);
const HEX64_REGEX = /^[0-9a-f]{64}$/;
const DEFAULT_MAX_FRAME_BYTES = 1_048_576; // 1 MiB

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const MCP_RESOURCE_URI_TEMPLATE =
  'oc://surface/{tx_hash}/{coord}/{entity_id}';

export const DEFAULT_MCP_SUPPORTED_CAP_VEC = [
  'OC-CAP-PROTO-SESSION-OPEN',
  'OC-CAP-PROTO-SESSION-CLOSE',
  'OC-CAP-PROTO-DELEGATE',
  'OC-CAP-PROTO-QUERY',
  'OC-CAP-PROTO-SIMULATE',
  'OC-CAP-PROTO-ACT',
] as const;

export const MCP_TOOL_DEFINITIONS: readonly McpToolDefinition[] = Object.freeze([
  {
    name: 'oc.query',
    description:
      'Executes a read-only deterministic bi-temporal query returning S06 AgentSurfaceIR, optional CrossSurfaceParityProof, and a signed DeterministicResponseEnvelope.',
    requiredCapability: 'OC-CAP-PROTO-QUERY',
    inputSchema: {
      type: 'object',
      required: [
        'session_id',
        'branch_id',
        'tx_time',
        'valid_time_ns',
        'lattice_coord',
        'entity_ids',
        'surface_route',
        'include_parity_proof',
        'eval_time_ns',
        'cap_token',
        'revocation_frontier',
      ],
      properties: {
        session_id: { type: 'string' },
        branch_id: { type: 'string' },
        tx_time: { oneOf: [{ type: 'integer' }, { const: 'LATEST' }] },
        valid_time_ns: { type: 'integer' },
        lattice_coord: {
          type: 'object',
          required: ['brand', 'region', 'locale', 'channel'],
          properties: {
            brand: { type: 'string' },
            region: { type: 'string' },
            locale: { type: 'string' },
            channel: { type: 'string' },
          },
        },
        entity_ids: { type: 'array', items: { type: 'string' } },
        surface_route: { type: ['string', 'null'] },
        include_parity_proof: { type: 'boolean' },
        eval_time_ns: { type: 'integer' },
        cap_token: { type: 'object' },
        revocation_frontier: { type: 'object' },
      },
      additionalProperties: true,
    },
  },
  {
    name: 'oc.simulate_branch_action',
    description:
      'Forks an isolated SpeculativeBranch, applies candidate hypergraph edits and S03 FSM transition simulations with zero trunk mutation, optionally compiles simulated AgentSurfaceIR, and returns predicted conflicts inside DeterministicResponseEnvelope.',
    requiredCapability: 'OC-CAP-PROTO-SIMULATE',
    inputSchema: {
      type: 'object',
      required: [
        'session_id',
        'base_branch_id',
        'target_branch_id',
        'valid_window_scope',
        'lattice_coord',
        'proposed_nodes',
        'proposed_edges',
        'fsm_transitions',
        'compile_agent_surface',
        'request_nonce',
        'eval_time_ns',
        'cap_token',
        'revocation_frontier',
      ],
      properties: {
        session_id: { type: 'string' },
        base_branch_id: { type: 'string' },
        target_branch_id: { type: ['string', 'null'] },
        valid_window_scope: { type: 'object' },
        lattice_coord: { type: 'object' },
        proposed_nodes: { type: 'array' },
        proposed_edges: { type: 'array' },
        fsm_transitions: { type: 'array' },
        compile_agent_surface: { type: 'boolean' },
        request_nonce: { type: 'string' },
        eval_time_ns: { type: 'integer' },
        cap_token: { type: 'object' },
        revocation_frontier: { type: 'object' },
      },
      additionalProperties: true,
    },
  },
  {
    name: 'oc.act',
    description:
      'Atomically verifies expected_tx_snapshot_hash, S01 ProofReceipts, S03 FSM transition guards, and S02 ResolveAndMerge conflict-freedom before committing state changes.',
    requiredCapability: 'OC-CAP-PROTO-ACT',
    inputSchema: {
      type: 'object',
      required: [
        'session_id',
        'expected_tx_snapshot_hash',
        'target_branch_id',
        'source_branch_id',
        'fsm_transitions',
        'proof_receipts',
        'quorum_attestations',
        'request_nonce',
        'eval_time_ns',
        'cap_token',
        'revocation_frontier',
      ],
      properties: {
        session_id: { type: 'string' },
        expected_tx_snapshot_hash: { type: 'object' },
        target_branch_id: { type: 'string' },
        source_branch_id: { type: ['string', 'null'] },
        fsm_transitions: { type: 'array' },
        proof_receipts: { type: 'array' },
        quorum_attestations: { type: 'array' },
        request_nonce: { type: 'string' },
        eval_time_ns: { type: 'integer' },
        cap_token: { type: 'object' },
        revocation_frontier: { type: 'object' },
      },
      additionalProperties: true,
    },
  },
]);

/** Formats a deterministic MCP surface resource URI: `oc://surface/<tx_hash>/<coord>/<entity_id>`. */
export function formatMcpSurfaceResourceUri(
  txCommitHash: TxCommitHash,
  coord: LatticeCoord,
  entityId: string
): string {
  const txHash = `${txCommitHash.alg}:${txCommitHash.digest_hex}`;
  const coordSlug = [
    encodeURIComponent(coord.brand),
    encodeURIComponent(coord.region),
    encodeURIComponent(coord.locale),
    encodeURIComponent(coord.channel),
  ].join(':');
  return `oc://surface/${txHash}/${coordSlug}/${encodeURIComponent(entityId)}`;
}

/** Parses an `oc://surface/<tx_hash>/<coord>/<entity_id>` resource URI into typed components. */
export function parseMcpSurfaceResourceUri(uri: string): ParsedMcpSurfaceUri {
  if (typeof uri !== 'string' || !uri.startsWith('oc://surface/')) {
    throwProtocolError(
      'E_PROTO_CAPABILITY_DENIED',
      `Invalid MCP surface resource URI "${String(uri)}"; expected oc://surface/<tx_hash>/<coord>/<entity_id>`
    );
  }
  const rest = uri.slice('oc://surface/'.length);
  const parts = rest.split('/');
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    throwProtocolError(
      'E_PROTO_CAPABILITY_DENIED',
      `Malformed MCP surface resource URI "${uri}"`
    );
  }

  const [txPart, coordPart, entityPart] = parts as [string, string, string];
  const txColonIdx = txPart.indexOf(':');
  if (txColonIdx <= 0) {
    throwProtocolError(
      'E_PROTO_CAPABILITY_DENIED',
      `Malformed tx_hash segment "${txPart}" in URI "${uri}"`
    );
  }
  const txAlg = txPart.slice(0, txColonIdx);
  const txHex = txPart.slice(txColonIdx + 1);
  if (!HASH_ALGS.has(txAlg) || !HEX64_REGEX.test(txHex)) {
    throwProtocolError(
      'E_PROTO_CAPABILITY_DENIED',
      `Invalid tx_hash "${txPart}" in URI "${uri}"`
    );
  }

  const coordParts = coordPart.split(':');
  if (coordParts.length !== 4 || coordParts.some((c) => c.length === 0)) {
    throwProtocolError(
      'E_PROTO_CAPABILITY_DENIED',
      `Malformed 4D BRLC coord "${coordPart}" in URI "${uri}"`
    );
  }

  const coord: LatticeCoord = {
    brand: decodeURIComponent(coordParts[0]!),
    region: decodeURIComponent(coordParts[1]!),
    locale: decodeURIComponent(coordParts[2]!),
    channel: decodeURIComponent(coordParts[3]!),
  };
  const entityId = decodeURIComponent(entityPart);
  if (entityId.length === 0) {
    throwProtocolError(
      'E_PROTO_CAPABILITY_DENIED',
      `Empty entity_id in URI "${uri}"`
    );
  }

  return {
    txAlg: txAlg as HashAlg,
    txHex,
    coord,
    entityId,
  };
}

/** Helper constructing a signed MCP ProtocolTransportSpec for OC-REG-PROTOCOL-TRANSPORT registration. */
export function createDefaultMcpTransportSpec(params: {
  transportId?: string;
  semver?: ProtocolSemver;
  supportedCapVec?: readonly string[];
  codecProfile?: string;
  maxFrameBytes?: number;
  manifestDigest: ContentDigest;
  authorPrincipal: PrincipalId;
  authorPrivateKey: string;
}): ProtocolTransportSpec {
  const baseSpec: Omit<ProtocolTransportSpec, 'author_signature'> = {
    transport_id: params.transportId ?? 'oc-transport-mcp-jsonrpc-v1',
    protocol_family: 'MCP',
    semver: params.semver ?? { major: 1, minor: 0, patch: 0 },
    supported_cap_vec: [...(params.supportedCapVec ?? DEFAULT_MCP_SUPPORTED_CAP_VEC)],
    codec_profile: params.codecProfile ?? 'OC-CANON-JSON-v1',
    max_frame_bytes: params.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES,
    extension_point_id: 'OC-REG-PROTOCOL-TRANSPORT',
    manifest_digest: deepClone(params.manifestDigest),
  };
  void computeProtocolTransportSpecDigest(baseSpec);
  return {
    ...baseSpec,
    author_signature: signProtocolDigest(
      baseSpec.manifest_digest,
      params.authorPrincipal,
      params.authorPrivateKey
    ),
  };
}

const JSONRPC_KNOWN_KEYS = new Set<string>(['jsonrpc', 'id', 'method', 'params']);

function jsonRpcSuccess(id: JsonRpcId, result: unknown): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

function jsonRpcError(
  id: JsonRpcId,
  code: number,
  message: string,
  data?: Record<string, unknown>
): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: data ? { code, message, data } : { code, message },
  };
}

function mapErrorToJsonRpc(id: JsonRpcId, err: unknown): JsonRpcResponse {
  if (err && typeof err === 'object' && 'code' in err && typeof (err as { code: unknown }).code === 'string') {
    const ce = err as { code: string; message?: string; retryable?: boolean };
    return jsonRpcError(id, -32000, ce.message ?? String(err), {
      code: ce.code,
      retryable: Boolean(ce.retryable),
    });
  }
  const msg = err instanceof Error ? err.message : String(err);
  return jsonRpcError(id, -32603, msg);
}

/**
 * Instantiates the S07 MCP Protocol Adapter (`@objectcore/agent-mcp`) binding
 * OC-CTR-PROTO-001 and OC-CTR-PROTO-002 onto JSON-RPC 2.0 MCP tools and `oc://surface/...` resources.
 */
export function createMcpProtocolAdapter(
  options: McpProtocolAdapterOptions = {}
): McpProtocolAdapter {
  const kernel = createProtocolKernel(options);

  const listTools = (params?: {
    session_id?: string;
    cap_token?: CapabilityToken;
  }): McpToolDefinition[] => {
    if (!params?.session_id && !params?.cap_token) {
      return MCP_TOOL_DEFINITIONS.map((t) => deepClone(t));
    }

    let allowedSessionCaps: Set<string> | null = null;
    let tokenActions: Set<string> | null = null;

    if (params.session_id) {
      const session = kernel.getSession(params.session_id);
      if (!session || session.closed) {
        throwProtocolError(
          'E_PROTO_SESSION_NOT_FOUND',
          `Session "${params.session_id}" not found or closed`
        );
      }
      allowedSessionCaps = new Set(session.effective_cap_vec);
      tokenActions = new Set(
        (params.cap_token ?? session.session_cap_token).actions
      );
    } else if (params.cap_token) {
      tokenActions = new Set(params.cap_token.actions);
    }

    return MCP_TOOL_DEFINITIONS.filter((tool) => {
      if (allowedSessionCaps && !allowedSessionCaps.has(tool.requiredCapability)) {
        return false;
      }
      if (tokenActions && !tokenActions.has(tool.requiredCapability)) {
        return false;
      }
      return true;
    }).map((t) => deepClone(t));
  };

  const callTool = (
    params: {
      name: string;
      arguments: Record<string, unknown>;
      _preservedExtensions?: Record<string, unknown>;
    },
    ctx?: ContractExecutionContext
  ): McpToolCallResult => {
    if (!isPlainObject(params) || typeof params.name !== 'string') {
      throwProtocolError(
        'E_PROTO_CAPABILITY_DENIED',
        'Invalid MCP tools/call params: missing tool name'
      );
    }
    if (!isPlainObject(params.arguments)) {
      throwProtocolError(
        'E_PROTO_CAPABILITY_DENIED',
        `Invalid MCP tools/call params for "${params.name}": missing arguments object`
      );
    }

    const mergedArgs: Record<string, unknown> = { ...params.arguments };
    if (params._preservedExtensions && isPlainObject(params._preservedExtensions)) {
      const existing = isPlainObject(mergedArgs._preservedExtensions)
        ? (mergedArgs._preservedExtensions as Record<string, unknown>)
        : {};
      mergedArgs._preservedExtensions = {
        ...params._preservedExtensions,
        ...existing,
      };
    }

    let structuredContent:
      | ReturnType<typeof kernel.ExecuteQuery>
      | ReturnType<typeof kernel.SimulateBranchAction>
      | ReturnType<typeof kernel.ExecuteAct>;

    if (params.name === 'oc.query') {
      structuredContent = kernel.ExecuteQuery(
        mergedArgs as unknown as QueryVerbRequest,
        ctx
      );
    } else if (params.name === 'oc.simulate_branch_action') {
      structuredContent = kernel.SimulateBranchAction(
        mergedArgs as unknown as SimulateBranchActionRequest,
        ctx
      );
    } else if (params.name === 'oc.act') {
      structuredContent = kernel.ExecuteAct(
        mergedArgs as unknown as ActVerbRequest,
        ctx
      );
    } else {
      throwProtocolError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        `Unknown MCP tool "${params.name}"`
      );
    }

    return {
      content: [
        {
          type: 'text',
          text: canonicalizeJsonV1Text(toCanonicalAst(structuredContent)),
        },
      ],
      structuredContent,
      isError: false,
    };
  };

  const listResourceTemplates = (): McpResourceTemplate[] => [
    {
      uriTemplate: MCP_RESOURCE_URI_TEMPLATE,
      name: 'ObjectCore AgentSurfaceIR Entity',
      description:
        'Deterministic S06 AgentSurfaceIR projection addressed by (tx_hash, 4D BRLC coord, entity_id).',
      mimeType: 'application/json',
    },
  ];

  const listResources: McpProtocolAdapter['listResources'] = (params, ctx) => {
    const queryRes = kernel.ExecuteQuery(
      {
        session_id: params.session_id,
        branch_id: params.branch_id,
        tx_time: params.tx_time,
        valid_time_ns: params.valid_time_ns,
        lattice_coord: params.lattice_coord,
        entity_ids: params.entity_ids ?? [],
        surface_route: params.surface_route ?? null,
        include_parity_proof: false,
        eval_time_ns: params.eval_time_ns,
        cap_token: params.cap_token,
        revocation_frontier: params.revocation_frontier,
      },
      ctx
    );

    const resources: McpResourceDescriptor[] = [];
    for (const surface of queryRes.agent_surfaces) {
      for (const entity of surface.canonical_entities) {
        resources.push({
          uri: formatMcpSurfaceResourceUri(
            surface.tx_commit_hash,
            surface.target_coord,
            entity.node_id
          ),
          name: entity.node_id,
          description: `${entity.node_kind} (${surface.surface_id})`,
          mimeType: 'application/json',
        });
      }
    }

    return {
      resources,
      envelope: queryRes.envelope,
    };
  };

  const resolveTxTimeForSnapshot = (params: {
    branchId: string;
    targetDigest: ContentDigest;
    validTimeNs: number;
    coord: LatticeCoord;
    evalTimeNs: number;
    capToken: CapabilityToken;
    ctx?: ContractExecutionContext;
  }): number | 'LATEST' => {
    const store = kernel.getHypergraphStore();
    const branch = store.getBranch(params.branchId);
    if (!branch) {
      throwProtocolError(
        'E_PROTO_SNAPSHOT_MISMATCH',
        `Branch "${params.branchId}" not found for resource URI`
      );
    }
    if (contentDigestEquals(branch.head_merkle_root, params.targetDigest)) {
      return 'LATEST';
    }

    const readToken =
      params.capToken.actions.includes('OC-CAP-GRAPH-READ')
        ? params.capToken
        : (options.s02CapToken ?? params.capToken);

    for (let tx = branch.base_tx_seq; tx <= branch.base_tx_seq + 10_000; tx += 1) {
      try {
        const res = store.QueryAt(
          {
            branch_id: params.branchId,
            tx_time: tx,
            valid_time_ns: params.validTimeNs,
            lattice_coord: params.coord,
            pattern: { include_inherited_lattice: true },
            eval_time_ns: params.evalTimeNs,
            cap_token: readToken,
          },
          params.ctx
        );
        if (contentDigestEquals(res.tx_commit_hash, params.targetDigest)) {
          return tx;
        }
      } catch (err) {
        if (
          err instanceof ContractError &&
          err.code === 'E_GRAPH_INVALID_TEMPORAL_COORD'
        ) {
          break;
        }
        throw err;
      }
    }

    throwProtocolError(
      'E_PROTO_SNAPSHOT_MISMATCH',
      `Snapshot ${params.targetDigest.alg}:${params.targetDigest.digest_hex} not found on branch "${params.branchId}"`
    );
  };

  const readResource: McpProtocolAdapter['readResource'] = (params, ctx) => {
    const parsed = parseMcpSurfaceResourceUri(params.uri);
    const branchId = params.branch_id ?? 'trunk';
    const targetDigest: ContentDigest = {
      alg: parsed.txAlg,
      domain: 'branch',
      digest_hex: parsed.txHex,
    };

    const txTime = resolveTxTimeForSnapshot({
      branchId,
      targetDigest,
      validTimeNs: params.valid_time_ns,
      coord: parsed.coord,
      evalTimeNs: params.eval_time_ns,
      capToken: params.cap_token,
      ctx,
    });

    const queryRes = kernel.ExecuteQuery(
      {
        session_id: params.session_id,
        branch_id: branchId,
        tx_time: txTime,
        valid_time_ns: params.valid_time_ns,
        lattice_coord: parsed.coord,
        entity_ids: parsed.entityId === '*' ? [] : [parsed.entityId],
        surface_route: params.surface_route ?? null,
        include_parity_proof: params.include_parity_proof ?? false,
        eval_time_ns: params.eval_time_ns,
        cap_token: params.cap_token,
        revocation_frontier: params.revocation_frontier,
      },
      ctx
    );

    const text = canonicalizeJsonV1Text(toCanonicalAst(queryRes));
    const result: McpResourceReadResult = {
      contents: [
        {
          uri: params.uri,
          mimeType: 'application/json',
          text,
        },
      ],
      structuredContent: queryRes,
      envelope: queryRes.envelope,
    };
    return result;
  };

  const resolveMaxFrameBytes = (transportId?: string): number => {
    if (options.maxFrameBytes !== undefined) {
      return options.maxFrameBytes;
    }
    if (transportId) {
      const bound = kernel.getBoundTransport(transportId);
      const epoch = bound?.epochs.get(bound.active_epoch);
      if (epoch) {
        return epoch.spec.max_frame_bytes;
      }
    }
    return DEFAULT_MAX_FRAME_BYTES;
  };

  const handleJsonRpc = (
    request: JsonRpcRequest,
    ctx?: ContractExecutionContext
  ): JsonRpcResponse | null => {
    const isNotification =
      !isPlainObject(request) || !Object.prototype.hasOwnProperty.call(request, 'id');
    const id: JsonRpcId =
      isPlainObject(request) &&
      (typeof request.id === 'string' ||
        typeof request.id === 'number' ||
        request.id === null)
        ? request.id
        : null;

    if (
      !isPlainObject(request) ||
      request.jsonrpc !== '2.0' ||
      typeof request.method !== 'string' ||
      request.method.length === 0
    ) {
      return jsonRpcError(id, -32600, 'Invalid JSON-RPC 2.0 Request');
    }

    const reqExtensions = extractPreservedExtensions(
      request as Record<string, unknown>,
      JSONRPC_KNOWN_KEYS
    );
    const params = request.params;

    const dispatch = (): unknown => {
      switch (request.method) {
        case 'ping': {
          return {};
        }

        case 'transport/bind': {
          if (!isPlainObject(params)) {
            throw new ContractError(
              'E_PROTO_TRANSPORT_NOT_FOUND',
              'Missing params for transport/bind'
            );
          }
          const receipt = kernel.BindProtocolTransport(
            params as unknown as BindProtocolTransportRequest,
            ctx
          );
          return { receipt };
        }

        case 'initialize': {
          if (!isPlainObject(params)) {
            throw new ContractError(
              'E_PROTO_CAPABILITY_DENIED',
              'Missing SessionHandshakeRequest params for initialize'
            );
          }
          const handshake = isPlainObject(params.handshake)
            ? (params.handshake as unknown as SessionHandshakeRequest)
            : (params as unknown as SessionHandshakeRequest);
          const session = kernel.NegotiateSession(handshake, ctx);
          return {
            protocolVersion: MCP_PROTOCOL_VERSION,
            serverInfo: {
              name: '@objectcore/agent-mcp',
              version: `${session.negotiated_version.major}.${session.negotiated_version.minor}.${session.negotiated_version.patch}`,
            },
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
            },
            session,
            ...(Object.keys(reqExtensions).length > 0
              ? { _preservedExtensions: reqExtensions }
              : {}),
          };
        }

        case 'session/delegate': {
          if (!isPlainObject(params)) {
            throw new ContractError(
              'E_PROTO_DELEGATION_VIOLATION',
              'Missing params for session/delegate'
            );
          }
          const attenuated_token = kernel.DelegateSessionCapability(
            params as unknown as DelegateSessionCapabilityRequest,
            ctx
          );
          return { attenuated_token };
        }

        case 'session/close': {
          if (!isPlainObject(params)) {
            throw new ContractError(
              'E_PROTO_SESSION_NOT_FOUND',
              'Missing params for session/close'
            );
          }
          const receipt = kernel.CloseSession(
            params as unknown as CloseSessionRequest,
            ctx
          );
          return { receipt };
        }

        case 'tools/list': {
          const tools = listTools(
            isPlainObject(params)
              ? {
                  session_id:
                    typeof params.session_id === 'string'
                      ? params.session_id
                      : undefined,
                  cap_token: isPlainObject(params.cap_token)
                    ? (params.cap_token as unknown as CapabilityToken)
                    : undefined,
                }
              : undefined
          );
          return { tools };
        }

        case 'tools/call': {
          if (!isPlainObject(params) || typeof params.name !== 'string' || !isPlainObject(params.arguments)) {
            throw new ContractError(
              'E_PROTO_CAPABILITY_DENIED',
              'Invalid tools/call params; expected { name, arguments }'
            );
          }
          return callTool(
            {
              name: params.name,
              arguments: params.arguments,
              _preservedExtensions: reqExtensions,
            },
            ctx
          );
        }

        case 'resources/templates/list': {
          return { resourceTemplates: listResourceTemplates() };
        }

        case 'resources/list': {
          if (!isPlainObject(params)) {
            throw new ContractError(
              'E_PROTO_CAPABILITY_DENIED',
              'Missing params for resources/list'
            );
          }
          return listResources(
            params as unknown as Parameters<McpProtocolAdapter['listResources']>[0],
            ctx
          );
        }

        case 'resources/read': {
          if (!isPlainObject(params) || typeof params.uri !== 'string') {
            throw new ContractError(
              'E_PROTO_CAPABILITY_DENIED',
              'Missing uri param for resources/read'
            );
          }
          return readResource(
            params as unknown as Parameters<McpProtocolAdapter['readResource']>[0],
            ctx
          );
        }

        default: {
          return Symbol.for('MCP_METHOD_NOT_FOUND');
        }
      }
    };

    try {
      const result = dispatch();
      if (result === Symbol.for('MCP_METHOD_NOT_FOUND')) {
        if (isNotification) return null;
        return jsonRpcError(
          id,
          -32601,
          `Method not found: "${request.method}"`
        );
      }
      if (isNotification) return null;
      return jsonRpcSuccess(id, result);
    } catch (err) {
      if (isNotification) return null;
      return mapErrorToJsonRpc(id, err);
    }
  };

  const handleJsonRpcText = (
    rawJson: string,
    ctx?: ContractExecutionContext
  ): string | null => {
    const byteLen = Buffer.byteLength(rawJson, 'utf8');
    const maxBytes = resolveMaxFrameBytes();
    if (byteLen > maxBytes) {
      return JSON.stringify(
        jsonRpcError(
          null,
          -32600,
          `JSON-RPC frame size ${byteLen} exceeds max_frame_bytes ${maxBytes}`
        )
      );
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      return JSON.stringify(jsonRpcError(null, -32700, 'Parse error'));
    }

    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        return JSON.stringify(jsonRpcError(null, -32600, 'Empty JSON-RPC batch'));
      }
      const responses: JsonRpcResponse[] = [];
      for (const item of parsed) {
        const res = handleJsonRpc(item as JsonRpcRequest, ctx);
        if (res !== null) {
          responses.push(res);
        }
      }
      return responses.length > 0 ? JSON.stringify(responses) : null;
    }

    const res = handleJsonRpc(parsed as JsonRpcRequest, ctx);
    return res !== null ? JSON.stringify(res) : null;
  };

  return {
    BindProtocolTransport: kernel.BindProtocolTransport,
    NegotiateSession: kernel.NegotiateSession,
    DelegateSessionCapability: kernel.DelegateSessionCapability,
    CloseSession: kernel.CloseSession,
    ExecuteQuery: kernel.ExecuteQuery,
    SimulateBranchAction: kernel.SimulateBranchAction,
    ExecuteAct: kernel.ExecuteAct,
    handleJsonRpc,
    handleJsonRpcText,
    listTools,
    callTool,
    listResources,
    readResource,
    listResourceTemplates,
    getSession: kernel.getSession,
    getBoundTransport: kernel.getBoundTransport,
    getEvents: kernel.getEvents,
    getHypergraphStore: kernel.getHypergraphStore,
    getLatticeResolver: kernel.getLatticeResolver,
    getFsmEngine: kernel.getFsmEngine,
    getDualCompiler: kernel.getDualCompiler,
    getExtensionRegistry: kernel.getExtensionRegistry,
  };
}
