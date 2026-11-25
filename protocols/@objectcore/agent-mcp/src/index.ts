export {
  assertActiveSession,
  DEFAULT_S07_RESOURCE_SCOPE,
  deriveMaxAutonomyTier,
  expandLatticeCoordToScope,
  GLOBAL_LATTICE_SCOPE,
  resolveEvalTimestamps,
  resolveTokenChainForCall,
  resolveTrustAnchors,
  verifyProtocolCapability,
  verifyProtocolSignature,
  type ResolvedTrustAnchors,
} from './auth.js';

export {
  buildDeterministicResponseEnvelope,
  compareUtf16,
  computeProtocolTransportSpecDigest,
  computeSessionHandshakeDigest,
  computeSessionServerProofDigest,
  createDefaultMcpIdentity,
  deepClone,
  deepFreeze,
  deriveDeterministicSessionUuidV7,
  extractPreservedExtensions,
  signProtocolDigest,
  toCanonicalAst,
  type DefaultMcpIdentity,
} from './canonical.js';

export {
  createProtocolKernel,
  type ProtocolKernelRuntime,
} from './kernel.js';

export {
  createDefaultMcpTransportSpec,
  createMcpProtocolAdapter,
  DEFAULT_MCP_SUPPORTED_CAP_VEC,
  formatMcpSurfaceResourceUri,
  MCP_PROTOCOL_VERSION,
  MCP_RESOURCE_URI_TEMPLATE,
  MCP_TOOL_DEFINITIONS,
  parseMcpSurfaceResourceUri,
} from './mcp-adapter.js';

export {
  isPlainObject,
  throwProtocolError,
  type BoundTransportEpoch,
  type BoundTransportRecord,
  type JsonRpcErrorObject,
  type JsonRpcErrorResponse,
  type JsonRpcId,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type JsonRpcSuccessResponse,
  type McpProtocolAdapter,
  type McpProtocolAdapterOptions,
  type McpProtocolErrorCode,
  type McpProtocolEvent,
  type McpResourceDescriptor,
  type McpResourceReadResult,
  type McpResourceTemplate,
  type McpToolCallResult,
  type McpToolDefinition,
  type McpToolName,
  type ParsedMcpSurfaceUri,
  type ProtocolSessionRecord,
} from './types.js';
