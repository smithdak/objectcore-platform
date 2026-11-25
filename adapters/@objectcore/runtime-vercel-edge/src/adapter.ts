import type {
  ExtensionBindingRecord,
  ExtensionFamily,
  ExtensionRegistrationReceipt,
  RegisterExtensionInput,
  ResolveExtensionInput,
} from '@objectcore/decision-contracts';
import {
  createExtensionRegistry,
  GLOBAL_LATTICE_SCOPE,
} from '@objectcore/extension-registry';
import type {
  ContractExecutionContext,
  EdgeDispatchDirective,
  EdgeDispatchResponse,
  EdgeHttpRequestEnvelope,
  EdgeRenderAttachment,
  EdgeStreamResult,
  NormalizedEdgeDispatchContext,
  PlatformEdgeDispatchedEvent,
} from '@objectcore/protocol-contracts';
import {
  assertEpochNotDrained,
  authorizeEdgeCapability,
  resolveDirectiveLatticeScope,
  resolveEdgeEvalTimestamps,
  resolveEdgeTrustAnchors,
  validateEdgeDispatchDirective,
  verifyDirectiveParityProof,
} from './auth.js';
import {
  assertEdgeNfcString,
  buildPopAttestationMessage,
  canonicalizeQueryParams,
  deepClone,
  inferPreferredMode,
  normalizeEdgePath,
  normalizeHeaders,
  normalizeHttpMethod,
  requireWebCrypto,
  resolveWebCryptoPopKeys,
  serializeAgentSurface,
  serializeHumanSurface,
  sha256HexWebCrypto,
  signPopWebCrypto,
  toWebCryptoArrayBuffer,
  verifyPopWebCrypto,
} from './canonical.js';
import {
  isPlainObject,
  throwEdgeError,
  type EdgeCryptoKey,
  type EdgeExecutionContext,
  type EdgeStreamDispatchBundle,
  type EdgeSubtleCrypto,
  type VercelEdgeRuntimeAdapter,
  type VercelEdgeRuntimeAdapterOptions,
} from './types.js';

const TEXT_ENCODER = new TextEncoder();
const DEFAULT_ADAPTER_ID = 'oc-runtime-vercel-edge';
const DEFAULT_POP_KEY_ID = 'oc-edge-pop-k1';
const DEFAULT_POP_SECRET_SEED = 'oc-runtime-vercel-edge-pop-hmac-v1';
const DEFAULT_STREAM_CHUNK_SIZE_BYTES = 16_384;

interface PreparedDispatch {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly bodyBytes: Uint8Array;
  readonly bodyDigestHex: string;
  readonly attachment: EdgeRenderAttachment;
}

/**
 * Instantiates the Layer-3 Vercel Edge Runtime Micro-Adapter implementing
 * OC-CTR-PLAT-001 (NormalizeEdgeRequest, DispatchEdgeEnvelope, StreamEdgeSurface),
 * Web Fetch / Web Crypto PoP attestation, S07 protocol routing, and S14 epoch binding.
 */
export function createVercelEdgeRuntimeAdapter(
  options: VercelEdgeRuntimeAdapterOptions = {}
): VercelEdgeRuntimeAdapter {
  const adapterId = options.adapterId ?? DEFAULT_ADAPTER_ID;
  const extensionFamily: ExtensionFamily =
    options.extensionFamily ?? 'OC-REG-PROTOCOL-TRANSPORT';
  const extensionId = options.extensionId ?? adapterId;
  const extensionRegistry = options.extensionRegistry ?? createExtensionRegistry();
  const drainedEpochs = new Set<number>(options.drainedEpochs ?? []);
  const events: PlatformEdgeDispatchedEvent[] = [];

  let activeEpoch = options.activeEpoch ?? 1;
  const chunkSizeBytes =
    options.streamChunkSizeBytes !== undefined &&
    Number.isInteger(options.streamChunkSizeBytes) &&
    options.streamChunkSizeBytes > 0
      ? options.streamChunkSizeBytes
      : DEFAULT_STREAM_CHUNK_SIZE_BYTES;
  const popKeyId = options.popKeyId ?? DEFAULT_POP_KEY_ID;
  const popAlg = options.popAlg ?? 'HMAC-SHA256';

  let cachedPopKeysPromise:
    | Promise<{ signingKey: EdgeCryptoKey; verifyKey: EdgeCryptoKey; alg: typeof popAlg }>
    | undefined;

  const getPopKeys = async (subtle: EdgeSubtleCrypto) => {
    if (!cachedPopKeysPromise) {
      cachedPopKeysPromise = resolveWebCryptoPopKeys({
        subtle,
        popAlg,
        popHmacSecret: options.popHmacSecret,
        popSigningKey: options.popSigningKey,
        popVerifyKey: options.popVerifyKey,
        defaultSecretSeed: `${DEFAULT_POP_SECRET_SEED}:${adapterId}`,
      });
    }
    try {
      return await cachedPopKeysPromise;
    } catch (err) {
      cachedPopKeysPromise = undefined;
      throw err;
    }
  };

  const emitDispatchedEvent = (
    directive: EdgeDispatchDirective,
    status: number,
    startedAtMs: number
  ): void => {
    const latencyMs = Math.max(0, Math.round(Date.now() - startedAtMs));
    const event: PlatformEdgeDispatchedEvent = {
      event_id: 'OC-EVT-PLAT-EDGE-DISPATCHED',
      emission_guarantee: 'best-effort-telemetry',
      payload: {
        request_id: directive.context.request_id,
        mode: directive.mode,
        status,
        latency_ms: latencyMs,
        epoch_id: directive.epoch_id,
      },
    };
    events.push(event);
    options.onEvent?.(deepClone(event));
  };

  const prepareDispatch = async (
    directive: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<PreparedDispatch> => {
    const cryptoImpl = requireWebCrypto(options.webCrypto);
    validateEdgeDispatchDirective(directive);

    assertEpochNotDrained({
      epochId: directive.epoch_id,
      drainedEpochs,
      activeEpoch,
      extensionRegistry,
      extensionFamily,
      extensionId,
      options,
      ctx,
    });

    const { surfaceDigestHex: verifiedSurfaceHex, parityProofDigestHex } =
      verifyDirectiveParityProof({ directive, options, ctx });

    let status = 200;
    let contentType = 'application/octet-stream';
    let cacheControl = 'public, max-age=0, must-revalidate';
    let bodyBytes: Uint8Array;
    let extraHeaders: Record<string, string> = {};

    if (directive.mode === 'HUMAN_EXPERIENCE') {
      bodyBytes = serializeHumanSurface(directive.human_surface!);
      contentType = 'text/html; charset=utf-8';
    } else if (directive.mode === 'AGENT_SURFACE') {
      bodyBytes = serializeAgentSurface(directive.agent_surface!);
      contentType = 'application/json; charset=utf-8';
    } else {
      cacheControl = 'no-store';
      if (options.passThroughFetcher) {
        const fetched = await options.passThroughFetcher(
          directive.pass_through_origin_url!,
          directive.context
        );
        status = fetched.status;
        extraHeaders = fetched.headers ? normalizeHeaders(fetched.headers) : {};
        contentType = extraHeaders['content-type'] ?? 'application/octet-stream';
        if (fetched.body instanceof Uint8Array) {
          bodyBytes = fetched.body;
        } else if (typeof fetched.body === 'string') {
          bodyBytes = TEXT_ENCODER.encode(fetched.body);
        } else {
          bodyBytes = new Uint8Array(0);
        }
      } else {
        contentType = 'application/json; charset=utf-8';
        bodyBytes = TEXT_ENCODER.encode(
          JSON.stringify({
            mode: 'STRANGLER_PASS_THROUGH',
            origin_url: directive.pass_through_origin_url,
            request_id: directive.context.request_id,
          })
        );
      }
      extraHeaders['x-objectcore-pass-through-origin'] =
        directive.pass_through_origin_url!;
    }

    const bodyDigestHex = await sha256HexWebCrypto(cryptoImpl.subtle, bodyBytes);
    const surfaceDigestHex =
      directive.mode === 'STRANGLER_PASS_THROUGH'
        ? bodyDigestHex
        : verifiedSurfaceHex;

    const popKeys = await getPopKeys(cryptoImpl.subtle);
    const popPayload = buildPopAttestationMessage({
      request_id: directive.context.request_id,
      mode: directive.mode,
      epoch_id: directive.epoch_id,
      surface_digest_hex: surfaceDigestHex,
      parity_proof_digest_hex: parityProofDigestHex,
      body_digest_hex: bodyDigestHex,
    });
    const popSignatureHex = await signPopWebCrypto({
      subtle: cryptoImpl.subtle,
      alg: popKeys.alg,
      signingKey: popKeys.signingKey,
      payload: popPayload,
    });

    const attachment: EdgeRenderAttachment = {
      surface_digest_hex: surfaceDigestHex,
      parity_proof_digest_hex: parityProofDigestHex,
      epoch_id: directive.epoch_id,
    };

    const headers: Record<string, string> = {
      ...extraHeaders,
      'content-type': contentType,
      'cache-control': cacheControl,
      'x-objectcore-request-id': directive.context.request_id,
      'x-objectcore-dispatch-mode': directive.mode,
      'x-objectcore-epoch-id': String(directive.epoch_id),
      'x-objectcore-surface-digest': attachment.surface_digest_hex,
      'x-objectcore-parity-proof-digest': attachment.parity_proof_digest_hex,
      'x-objectcore-body-digest': bodyDigestHex,
      'x-objectcore-pop-attestation': popSignatureHex,
      'x-objectcore-pop-alg': popKeys.alg,
      'x-objectcore-pop-key-id': popKeyId,
    };

    return {
      status,
      headers,
      bodyBytes,
      bodyDigestHex,
      attachment,
    };
  };

  const buildChunkedReadableStream = (
    bodyBytes: Uint8Array,
    ctx?: EdgeExecutionContext
  ): ReadableStream<Uint8Array> => {
    let offset = 0;
    return new ReadableStream<Uint8Array>({
      async pull(controller) {
        if (ctx?.abortSignal?.aborted) {
          controller.error(
            new Error('E_PLAT_EDGE_STREAM_ABORTED: AbortSignal triggered')
          );
          return;
        }
        if (offset >= bodyBytes.byteLength) {
          controller.close();
          return;
        }
        const nextEnd = Math.min(offset + chunkSizeBytes, bodyBytes.byteLength);
        const chunk = bodyBytes.slice(offset, nextEnd);
        offset = nextEnd;
        try {
          if (ctx?.onStreamChunk) {
            await ctx.onStreamChunk(chunk);
          }
          if (ctx?.abortSignal?.aborted) {
            controller.error(
              new Error('E_PLAT_EDGE_STREAM_ABORTED: AbortSignal triggered mid-chunk')
            );
            return;
          }
          controller.enqueue(chunk);
          if (offset >= bodyBytes.byteLength) {
            controller.close();
          }
        } catch (err) {
          controller.error(err);
        }
      },
    });
  };

  function NormalizeEdgeRequest(
    input: EdgeHttpRequestEnvelope,
    _ctx?: EdgeExecutionContext
  ): NormalizedEdgeDispatchContext {
    if (!isPlainObject(input)) {
      throwEdgeError(
        'E_PLAT_EDGE_MALFORMED_REQUEST',
        'EdgeHttpRequestEnvelope must be a plain object'
      );
    }

    const requestId = assertEdgeNfcString(input.request_id, 'request_id');
    const method = normalizeHttpMethod(input.method);
    const rawUrl = assertEdgeNfcString(input.url, 'url');
    const headers = normalizeHeaders(input.headers);

    if (input.geo_region !== null) {
      assertEdgeNfcString(input.geo_region, 'geo_region', true);
    }
    if (input.accept_language !== null) {
      assertEdgeNfcString(input.accept_language, 'accept_language', true);
    }
    if (input._preservedExtensions !== undefined && !isPlainObject(input._preservedExtensions)) {
      throwEdgeError(
        'E_PLAT_EDGE_MALFORMED_REQUEST',
        '_preservedExtensions must be a plain object when provided'
      );
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      throwEdgeError(
        'E_PLAT_EDGE_MALFORMED_REQUEST',
        `Malformed request URL "${rawUrl}"`
      );
    }

    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throwEdgeError(
        'E_PLAT_EDGE_MALFORMED_REQUEST',
        `Unsupported URL protocol "${parsedUrl.protocol}"`
      );
    }

    const normalizedHost = parsedUrl.host.toLowerCase();
    const normalizedPath = normalizeEdgePath(parsedUrl.pathname);
    const queryCanonical = canonicalizeQueryParams(parsedUrl.searchParams);
    const preferredMode = inferPreferredMode(method, headers);

    return {
      request_id: requestId,
      normalized_host: normalizedHost,
      normalized_path: normalizedPath,
      query_canonical: queryCanonical,
      preferred_mode: preferredMode,
    };
  }

  async function DispatchEdgeEnvelope(
    input: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<EdgeDispatchResponse> {
    const startedAtMs = Date.now();
    authorizeEdgeCapability({
      requiredAction: 'OC-CAP-PLAT-EDGE-DISPATCH',
      directive: input,
      ctx,
      options,
    });

    const prepared = await prepareDispatch(input, ctx);
    emitDispatchedEvent(input, prepared.status, startedAtMs);

    return {
      status: prepared.status,
      headers: prepared.headers,
      body_digest_hex: prepared.bodyDigestHex,
      attachment: prepared.attachment,
    };
  }

  async function StreamEdgeSurface(
    input: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<EdgeStreamResult> {
    const startedAtMs = Date.now();
    authorizeEdgeCapability({
      requiredAction: 'OC-CAP-PLAT-EDGE-STREAM',
      directive: input,
      ctx,
      options,
    });

    if (ctx?.abortSignal?.aborted) {
      throwEdgeError(
        'E_PLAT_EDGE_STREAM_ABORTED',
        'Edge response stream aborted before transmission started.',
        true
      );
    }

    const prepared = await prepareDispatch(input, ctx);
    const stream = buildChunkedReadableStream(prepared.bodyBytes, ctx);
    const reader = stream.getReader();
    let bytesStreamed = 0;

    try {
      while (true) {
        if (ctx?.abortSignal?.aborted) {
          await reader.cancel('aborted');
          throwEdgeError(
            'E_PLAT_EDGE_STREAM_ABORTED',
            'Edge response stream aborted prior to completion.',
            true
          );
        }
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          bytesStreamed += value.byteLength;
        }
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes('E_PLAT_EDGE_')) {
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwEdgeError(
        'E_PLAT_EDGE_STREAM_ABORTED',
        `Edge response stream terminated prior to completion: ${msg}`,
        true
      );
    }

    emitDispatchedEvent(input, prepared.status, startedAtMs);
    return {
      request_id: input.context.request_id,
      status: prepared.status,
      bytes_streamed: bytesStreamed,
      completed: bytesStreamed === prepared.bodyBytes.byteLength,
    };
  }

  function normalizeWebFetchRequest(
    request: Request,
    requestId?: string
  ): EdgeHttpRequestEnvelope {
    const headers: Record<string, string> = {};
    request.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });

    const resolvedRequestId =
      requestId ??
      headers['x-request-id'] ??
      headers['x-vercel-id'] ??
      `edge-req-${Buffer.from(request.url).toString('base64url').slice(0, 16)}`;

    const geoRegion =
      headers['x-vercel-ip-country-region'] ??
      headers['x-vercel-ip-country'] ??
      null;
    const acceptLanguage = headers['accept-language'] ?? null;

    return {
      request_id: resolvedRequestId,
      method: request.method,
      url: request.url,
      headers,
      geo_region: geoRegion,
      accept_language: acceptLanguage,
      _preservedExtensions: {},
    };
  }

  async function dispatchToWebResponse(
    directive: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<Response> {
    const startedAtMs = Date.now();
    authorizeEdgeCapability({
      requiredAction: 'OC-CAP-PLAT-EDGE-DISPATCH',
      directive,
      ctx,
      options,
    });
    const prepared = await prepareDispatch(directive, ctx);
    emitDispatchedEvent(directive, prepared.status, startedAtMs);
    return new Response(toWebCryptoArrayBuffer(prepared.bodyBytes), {
      status: prepared.status,
      headers: prepared.headers,
    });
  }

  async function createEdgeSurfaceStream(
    directive: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<EdgeStreamDispatchBundle> {
    authorizeEdgeCapability({
      requiredAction: 'OC-CAP-PLAT-EDGE-STREAM',
      directive,
      ctx,
      options,
    });
    if (ctx?.abortSignal?.aborted) {
      throwEdgeError(
        'E_PLAT_EDGE_STREAM_ABORTED',
        'Edge response stream aborted before stream initialization.',
        true
      );
    }
    const prepared = await prepareDispatch(directive, ctx);
    const stream = buildChunkedReadableStream(prepared.bodyBytes, ctx);
    return {
      stream,
      status: prepared.status,
      headers: prepared.headers,
      attachment: prepared.attachment,
      body_digest_hex: prepared.bodyDigestHex,
    };
  }

  async function streamToWebResponse(
    directive: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<Response> {
    const startedAtMs = Date.now();
    const bundle = await createEdgeSurfaceStream(directive, ctx);
    emitDispatchedEvent(directive, bundle.status, startedAtMs);
    return new Response(bundle.stream, {
      status: bundle.status,
      headers: bundle.headers,
    });
  }

  async function verifyPopHeaders(
    headers: Headers | Record<string, string>,
    descriptor: {
      request_id: string;
      mode: EdgeDispatchDirective['mode'];
      epoch_id: number;
      surface_digest_hex: string;
      parity_proof_digest_hex: string;
      body_digest_hex: string;
    }
  ): Promise<boolean> {
    const cryptoImpl = requireWebCrypto(options.webCrypto);
    const getHeader = (name: string): string | null => {
      if (headers instanceof Headers) {
        return headers.get(name);
      }
      const lower = name.toLowerCase();
      for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === lower) return v;
      }
      return null;
    };

    const sigHex = getHeader('x-objectcore-pop-attestation');
    const hdrSurface = getHeader('x-objectcore-surface-digest');
    const hdrParity = getHeader('x-objectcore-parity-proof-digest');
    const hdrBody = getHeader('x-objectcore-body-digest');
    const hdrEpoch = getHeader('x-objectcore-epoch-id');
    const hdrMode = getHeader('x-objectcore-dispatch-mode');
    const hdrReqId = getHeader('x-objectcore-request-id');

    if (
      !sigHex ||
      hdrSurface !== descriptor.surface_digest_hex ||
      hdrParity !== descriptor.parity_proof_digest_hex ||
      hdrBody !== descriptor.body_digest_hex ||
      hdrEpoch !== String(descriptor.epoch_id) ||
      hdrMode !== descriptor.mode ||
      hdrReqId !== descriptor.request_id
    ) {
      return false;
    }

    const popKeys = await getPopKeys(cryptoImpl.subtle);
    const payload = buildPopAttestationMessage(descriptor);
    return verifyPopWebCrypto({
      subtle: cryptoImpl.subtle,
      alg: popKeys.alg,
      verifyKey: popKeys.verifyKey,
      payload,
      signatureHex: sigHex,
    });
  }

  async function handleProtocolWebFetch(
    request: Request,
    ctx?: EdgeExecutionContext
  ): Promise<Response> {
    const envelope = normalizeWebFetchRequest(request);
    const ctxNormalized = NormalizeEdgeRequest(envelope, ctx);
    const bindings = options.protocolBindings;

    if (!bindings) {
      return new Response(
        JSON.stringify({
          error: 'E_PLAT_EDGE_PROTOCOL_UNBOUND',
          message: 'No S07 protocol bindings configured on Vercel Edge adapter.',
        }),
        { status: 501, headers: { 'content-type': 'application/json; charset=utf-8' } }
      );
    }

    const contentType = (envelope.headers['content-type'] ?? '').toLowerCase();
    const protocolHeader = (
      envelope.headers['x-objectcore-protocol'] ?? ''
    ).toUpperCase();

    // S07 OCAP binary CBOR frame transport
    if (
      ctxNormalized.normalized_path === '/ocap' ||
      protocolHeader === 'OCAP' ||
      contentType.includes('application/cbor') ||
      contentType.includes('application/vnd.objectcore.ocap+cbor')
    ) {
      if (!bindings.ocapServer) {
        return new Response(
          JSON.stringify({ error: 'OCAP protocol binding not configured' }),
          { status: 501, headers: { 'content-type': 'application/json; charset=utf-8' } }
        );
      }
      const reqBytes = new Uint8Array(await request.arrayBuffer());
      const resBytes = bindings.ocapServer.dispatchOcapWireBytes(reqBytes, ctx);
      return new Response(toWebCryptoArrayBuffer(resBytes), {
        status: 200,
        headers: {
          'content-type': 'application/cbor',
          'x-objectcore-protocol': 'OCAP',
          'x-objectcore-request-id': ctxNormalized.request_id,
          'x-objectcore-epoch-id': String(activeEpoch),
        },
      });
    }

    // S07 MCP JSON-RPC 2.0 transport
    if (
      ctxNormalized.normalized_path === '/mcp' ||
      protocolHeader === 'MCP' ||
      Boolean(envelope.headers['mcp-protocol-version'])
    ) {
      if (!bindings.mcpAdapter) {
        return new Response(
          JSON.stringify({ error: 'MCP protocol binding not configured' }),
          { status: 501, headers: { 'content-type': 'application/json; charset=utf-8' } }
        );
      }
      const rawJson = await request.text();
      const responseJson = bindings.mcpAdapter.handleJsonRpcText(rawJson, ctx);
      if (responseJson === null) {
        return new Response(null, {
          status: 204,
          headers: {
            'x-objectcore-protocol': 'MCP',
            'x-objectcore-request-id': ctxNormalized.request_id,
          },
        });
      }
      return new Response(responseJson, {
        status: 200,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'x-objectcore-protocol': 'MCP',
          'x-objectcore-request-id': ctxNormalized.request_id,
          'x-objectcore-epoch-id': String(activeEpoch),
        },
      });
    }

    // S07 A2A Agent Card & task delegation transport
    if (
      ctxNormalized.normalized_path === '/.well-known/agent.json' ||
      ctxNormalized.normalized_path === '/a2a/agent-card' ||
      ctxNormalized.normalized_path === '/a2a/delegate' ||
      protocolHeader === 'A2A'
    ) {
      if (!bindings.a2aAdapter) {
        return new Response(
          JSON.stringify({ error: 'A2A protocol binding not configured' }),
          { status: 501, headers: { 'content-type': 'application/json; charset=utf-8' } }
        );
      }
      if (request.method.toUpperCase() === 'GET') {
        const cards = bindings.a2aAdapter.getAgentCards();
        if (cards.length === 0) {
          return new Response(
            JSON.stringify({ error: 'No A2A AgentCard projected yet' }),
            { status: 404, headers: { 'content-type': 'application/json; charset=utf-8' } }
          );
        }
        return new Response(JSON.stringify(cards[cards.length - 1]), {
          status: 200,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'x-objectcore-protocol': 'A2A',
            'x-objectcore-request-id': ctxNormalized.request_id,
            'x-objectcore-epoch-id': String(activeEpoch),
          },
        });
      }
      if (request.method.toUpperCase() === 'POST') {
        const body = (await request.json()) as Parameters<
          typeof bindings.a2aAdapter.delegateTask
        >[0];
        const receipt = bindings.a2aAdapter.delegateTask(body, ctx);
        return new Response(JSON.stringify(receipt), {
          status: 200,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'x-objectcore-protocol': 'A2A',
            'x-objectcore-request-id': ctxNormalized.request_id,
            'x-objectcore-epoch-id': String(activeEpoch),
          },
        });
      }
    }

    return new Response(
      JSON.stringify({
        error: 'E_PLAT_EDGE_ROUTE_NOT_FOUND',
        path: ctxNormalized.normalized_path,
      }),
      { status: 404, headers: { 'content-type': 'application/json; charset=utf-8' } }
    );
  }

  function registerInExtensionRegistry(
    input: RegisterExtensionInput,
    ctx?: ContractExecutionContext
  ): ExtensionRegistrationReceipt {
    const receipt = extensionRegistry.RegisterExtension(input, ctx);
    if (
      receipt.family === extensionFamily &&
      receipt.extension_id === extensionId
    ) {
      if (receipt.epoch_id > activeEpoch) {
        drainedEpochs.add(activeEpoch);
      }
      activeEpoch = receipt.epoch_id;
    }
    return receipt;
  }

  function resolveActiveExtension(
    input: Partial<ResolveExtensionInput> = {},
    ctx?: EdgeExecutionContext
  ): ExtensionBindingRecord {
    const anchors = resolveEdgeTrustAnchors(options, ctx);
    const rootKeySet = input.root_key_set ?? anchors.rootKeySet;
    const revocationFrontier =
      input.revocation_frontier ?? anchors.revocationFrontier;
    const capTokenChain =
      input.cap_token_chain ??
      ctx?.capTokenChain ??
      options.s14CapTokenChain ??
      options.capTokenChain;

    if (!rootKeySet || !revocationFrontier || !capTokenChain) {
      throwEdgeError(
        'E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY',
        'S14 ResolveActiveExtension requires rootKeySet, revocationFrontier, and capTokenChain'
      );
    }

    const { nowTx, nowUtcMs } = resolveEdgeEvalTimestamps({
      ctx,
      revocationFrontier,
    });

    return extensionRegistry.ResolveActiveExtension(
      {
        family: input.family ?? extensionFamily,
        extension_id: input.extension_id ?? extensionId,
        requested_epoch: input.requested_epoch ?? null,
        now_tx: input.now_tx ?? nowTx,
        now_utc_ms: input.now_utc_ms ?? nowUtcMs,
        root_key_set: rootKeySet,
        revocation_frontier: revocationFrontier,
        cap_token_chain: capTokenChain,
      },
      ctx
    );
  }

  return {
    NormalizeEdgeRequest,
    DispatchEdgeEnvelope,
    StreamEdgeSurface,
    normalizeWebFetchRequest,
    dispatchToWebResponse,
    streamToWebResponse,
    createEdgeSurfaceStream,
    verifyPopHeaders,
    handleProtocolWebFetch,
    registerInExtensionRegistry,
    resolveActiveExtension,
    markEpochDrained(epochId: number): void {
      drainedEpochs.add(epochId);
    },
    setActiveEpoch(epochId: number): void {
      if (epochId > activeEpoch) {
        drainedEpochs.add(activeEpoch);
      }
      activeEpoch = epochId;
    },
    isEpochDrained(epochId: number): boolean {
      return drainedEpochs.has(epochId) || epochId < activeEpoch;
    },
    getActiveEpoch(): number {
      return activeEpoch;
    },
    getEvents(): readonly PlatformEdgeDispatchedEvent[] {
      return deepClone(events);
    },
    getExtensionRegistry() {
      return extensionRegistry;
    },
    getDualCompiler() {
      return options.dualCompiler;
    },
  };
}

export { GLOBAL_LATTICE_SCOPE, resolveDirectiveLatticeScope };
