import type {
  BRLCInferencePolicy,
  ConflictTicket,
  LiftDisposition,
  LiftPolicy,
} from '@objectcore/decision-contracts';
import {
  AxisKind_VARIANTS,
  ContractError,
  type AxisKind,
  type AxisPoset,
  type BranchId,
  type HyperEdge,
  type HyperNode,
  type LatticeCoord,
  type ValidWindow,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type {
  IRAsset,
  IRBundle,
  IRCompositionTree,
  IREntity,
  IRRouteEntry,
} from '@objectcore/ir-contracts';
import type { LatticeResolver } from '@objectcore/lattice-core';
import type { CapabilityToken, ContentDigest } from '@objectcore/tcb-contracts';
import {
  compareUtf16,
  computeLiftDigest,
  makeDeterministicId,
} from './canonical.js';
import {
  throwLiftError,
  type PendingEdgeAssertion,
  type PendingNodeAssertion,
} from './types.js';

export interface InferredBrlcContext {
  readonly defaultCoord: LatticeCoord;
  readonly entityCoords: Map<string, LatticeCoord>;
  readonly routeCoords: Map<string, LatticeCoord>;
  readonly treeCoords: Map<string, LatticeCoord>;
  readonly assetCoords: Map<string, LatticeCoord>;
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0;
}

function extractRegionFromLocale(locale: string | null | undefined): string | null {
  if (!locale || locale === '*') return null;
  const parts = locale.split(/[-_]/);
  for (let i = 1; i < parts.length; i++) {
    const part = parts[i]!;
    if (/^[A-Z]{2}$/.test(part) || /^\d{3}$/.test(part)) {
      return part;
    }
  }
  return null;
}

function extractLanguageFromLocale(locale: string | null | undefined): string | null {
  if (!locale || locale === '*') return null;
  const parts = locale.split(/[-_]/);
  if (parts.length > 1 && /^[a-z]{2,3}$/i.test(parts[0]!)) {
    return parts[0]!.toLowerCase();
  }
  return null;
}

function parseExplicitCoord(bag: Record<string, unknown> | undefined): LatticeCoord | null {
  if (!bag) return null;
  const raw = bag.brlc_coord;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  if (
    isNonEmptyString(obj.brand) &&
    isNonEmptyString(obj.region) &&
    isNonEmptyString(obj.locale) &&
    isNonEmptyString(obj.channel)
  ) {
    return {
      brand: obj.brand,
      region: obj.region,
      locale: obj.locale,
      channel: obj.channel,
    };
  }
  return null;
}

export function isPolicyDropped(
  irNodeId: string,
  domain: string,
  rules: readonly string[]
): boolean {
  for (const rule of rules) {
    if (rule === irNodeId) return true;
    if (rule === `domain:${domain}`) return true;
    if (rule.startsWith('prefix:') && irNodeId.startsWith(rule.slice(7))) return true;
  }
  return false;
}

/**
 * Infers 4D BRLC axis posets from routes, compositions, localized entities,
 * and BRLCInferencePolicy, registers them on S02 LatticeResolver (detecting cycles),
 * and computes deterministic coordinates for every IR artifact.
 */
export function inferAndRegisterBrlcContext(params: {
  bundle: IRBundle;
  brlcPolicy: BRLCInferencePolicy;
  latticeResolver: LatticeResolver;
  s02CapToken: CapabilityToken;
  evalTimeNs: number;
}): InferredBrlcContext {
  const { bundle, brlcPolicy, latticeResolver, s02CapToken, evalTimeNs } = params;

  const defaultCoord: LatticeCoord = {
    brand: brlcPolicy.default_brand || '*',
    region: brlcPolicy.default_region || '*',
    locale: brlcPolicy.default_locale || '*',
    channel: brlcPolicy.default_channel || '*',
  };

  const brandEdges: Record<string, string[]> = {};
  const regionEdges: Record<string, string[]> = {};
  const localeEdges: Record<string, string[]> = {};
  const channelEdges: Record<string, string[]> = {};

  const ensureTopEdge = (map: Record<string, string[]>, val: string) => {
    if (val === '*' || val.length === 0) return;
    if (!map[val]) {
      map[val] = ['*'];
    }
  };

  const ensureLocaleHierarchy = (loc: string) => {
    if (loc === '*' || loc.length === 0) return;
    const baseLang = extractLanguageFromLocale(loc);
    if (baseLang && baseLang !== loc) {
      localeEdges[loc] = [baseLang];
      ensureTopEdge(localeEdges, baseLang);
    } else {
      ensureTopEdge(localeEdges, loc);
    }
  };

  ensureTopEdge(brandEdges, defaultCoord.brand);
  ensureTopEdge(regionEdges, defaultCoord.region);
  ensureLocaleHierarchy(defaultCoord.locale);
  ensureTopEdge(channelEdges, defaultCoord.channel);

  const hostByPattern = new Map<string, string>();
  const hostDefaultLocale = new Map<string, string>();
  const entityRoutes = new Map<string, IRRouteEntry[]>();

  for (const hb of bundle.routes.host_bindings) {
    if (isNonEmptyString(hb.site_key)) {
      hostByPattern.set(hb.host_pattern, hb.site_key);
      ensureTopEdge(brandEdges, hb.site_key);
    }
    if (isNonEmptyString(hb.default_locale)) {
      hostDefaultLocale.set(hb.host_pattern, hb.default_locale);
      ensureLocaleHierarchy(hb.default_locale);
      const reg = extractRegionFromLocale(hb.default_locale);
      if (reg) ensureTopEdge(regionEdges, reg);
    }
  }

  const routeCoords = new Map<string, LatticeCoord>();
  for (const entry of bundle.routes.entries) {
    const brand = hostByPattern.get(entry.host_pattern) ?? defaultCoord.brand;
    const locale =
      entry.locale ?? hostDefaultLocale.get(entry.host_pattern) ?? defaultCoord.locale;
    const inferredReg = extractRegionFromLocale(locale);
    const region =
      inferredReg &&
      (brlcPolicy.allow_auto_override_from_route_rank || defaultCoord.region === '*')
        ? inferredReg
        : defaultCoord.region;
    const coord: LatticeCoord = {
      brand,
      region,
      locale,
      channel: defaultCoord.channel,
    };
    ensureTopEdge(brandEdges, coord.brand);
    ensureTopEdge(regionEdges, coord.region);
    ensureLocaleHierarchy(coord.locale);
    ensureTopEdge(channelEdges, coord.channel);
    routeCoords.set(entry.route_id, coord);

    if (entry.target_entity_id) {
      const list = entityRoutes.get(entry.target_entity_id) ?? [];
      list.push(entry);
      entityRoutes.set(entry.target_entity_id, list);
    }
  }

  const treeCoords = new Map<string, LatticeCoord>();
  for (const tree of bundle.compositions) {
    const entityRouteList = entityRoutes.get(tree.target_entity_id) ?? [];
    const firstRouteCoord =
      entityRouteList.length > 0 ? routeCoords.get(entityRouteList[0]!.route_id) : undefined;
    const locale = isNonEmptyString(tree.scope_locale)
      ? tree.scope_locale
      : (firstRouteCoord?.locale ?? defaultCoord.locale);
    const inferredReg = extractRegionFromLocale(locale);
    const coord: LatticeCoord = {
      brand: firstRouteCoord?.brand ?? defaultCoord.brand,
      region:
        inferredReg &&
        (brlcPolicy.allow_auto_override_from_route_rank || defaultCoord.region === '*')
          ? inferredReg
          : (firstRouteCoord?.region ?? defaultCoord.region),
      locale,
      channel: isNonEmptyString(tree.channel_hint)
        ? tree.channel_hint
        : defaultCoord.channel,
    };
    ensureTopEdge(brandEdges, coord.brand);
    ensureTopEdge(regionEdges, coord.region);
    ensureLocaleHierarchy(coord.locale);
    ensureTopEdge(channelEdges, coord.channel);
    treeCoords.set(tree.tree_id, coord);
  }

  const entityCoords = new Map<string, LatticeCoord>();
  for (const entity of bundle.entities) {
    const explicit = parseExplicitCoord(entity.unknown_fields as Record<string, unknown>);
    if (explicit) {
      ensureTopEdge(brandEdges, explicit.brand);
      ensureTopEdge(regionEdges, explicit.region);
      ensureLocaleHierarchy(explicit.locale);
      ensureTopEdge(channelEdges, explicit.channel);
      entityCoords.set(entity.entity_id, explicit);
      continue;
    }
    const routesForEntity = entityRoutes.get(entity.entity_id) ?? [];
    const locKeys = Object.keys(entity.localized_fields).sort(compareUtf16);
    let coord: LatticeCoord;
    if (routesForEntity.length > 0) {
      coord = { ...routeCoords.get(routesForEntity[0]!.route_id)! };
    } else if (locKeys.length === 1 && !entity.is_fallback_shared) {
      const loc = locKeys[0]!;
      const reg = extractRegionFromLocale(loc);
      coord = {
        brand: defaultCoord.brand,
        region:
          reg && (brlcPolicy.allow_auto_override_from_route_rank || defaultCoord.region === '*')
            ? reg
            : defaultCoord.region,
        locale: loc,
        channel: defaultCoord.channel,
      };
    } else {
      coord = { ...defaultCoord };
    }
    ensureTopEdge(brandEdges, coord.brand);
    ensureTopEdge(regionEdges, coord.region);
    ensureLocaleHierarchy(coord.locale);
    ensureTopEdge(channelEdges, coord.channel);
    entityCoords.set(entity.entity_id, coord);
  }

  const assetCoords = new Map<string, LatticeCoord>();
  for (const asset of bundle.assets) {
    const explicit = parseExplicitCoord(asset.unknown_fields as Record<string, unknown>);
    if (explicit) {
      ensureTopEdge(brandEdges, explicit.brand);
      ensureTopEdge(regionEdges, explicit.region);
      ensureLocaleHierarchy(explicit.locale);
      ensureTopEdge(channelEdges, explicit.channel);
      assetCoords.set(asset.asset_id, explicit);
      continue;
    }
    const locKeys = Object.keys(asset.localized_metadata).sort(compareUtf16);
    let coord = { ...defaultCoord };
    if (asset.usage_edges.length > 0) {
      const refId = asset.usage_edges[0]!.source_node_id;
      const refCoord = entityCoords.get(refId) ?? treeCoords.get(refId) ?? routeCoords.get(refId);
      if (refCoord) {
        coord = { ...refCoord };
      }
    } else if (locKeys.length === 1) {
      const loc = locKeys[0]!;
      const reg = extractRegionFromLocale(loc);
      coord = {
        brand: defaultCoord.brand,
        region: reg ?? defaultCoord.region,
        locale: loc,
        channel: defaultCoord.channel,
      };
    }
    ensureTopEdge(brandEdges, coord.brand);
    ensureTopEdge(regionEdges, coord.region);
    ensureLocaleHierarchy(coord.locale);
    ensureTopEdge(channelEdges, coord.channel);
    assetCoords.set(asset.asset_id, coord);
  }

  // Merge optional caller/bundle poset edges (supports cycle detection tests)
  const customEdgesRaw = bundle.unknown_extensions?.brlc_axis_edges;
  const axisMap: Record<AxisKind, Record<string, string[]>> = {
    B: brandEdges,
    R: regionEdges,
    L: localeEdges,
    C: channelEdges,
  };
  if (customEdgesRaw && typeof customEdgesRaw === 'object' && !Array.isArray(customEdgesRaw)) {
    const customObj = customEdgesRaw as Record<string, unknown>;
    for (const axis of AxisKind_VARIANTS) {
      const axisEdges = customObj[axis];
      if (axisEdges && typeof axisEdges === 'object' && !Array.isArray(axisEdges)) {
        for (const [child, parents] of Object.entries(axisEdges as Record<string, unknown>)) {
          if (Array.isArray(parents)) {
            axisMap[axis][child] = parents.map((p) => String(p));
          }
        }
      }
    }
  }

  // Register all 4 AxisPosets on S02 LatticeResolver via RegisterAxisPoset
  for (const axis of AxisKind_VARIANTS) {
    const poset: AxisPoset = {
      axis,
      top_element: '*',
      parent_edges: axisMap[axis],
    };
    try {
      latticeResolver.RegisterAxisPoset({
        poset,
        eval_time_ns: evalTimeNs,
        cap_token: s02CapToken,
      });
    } catch (err) {
      const code =
        err && typeof err === 'object' && 'code' in err
          ? String((err as { code: unknown }).code)
          : '';
      const message = err instanceof Error ? err.message : String(err);
      if (code === 'E_GRAPH_AXIS_CYCLE' || code === 'E_GRAPH_INVALID_TOP_ELEMENT') {
        throwLiftError(
          'E_LIFT_LATTICE_CYCLE_DETECTED',
          `Inferred BRLC axis poset "${axis}" invalid or cyclic: ${message}`
        );
      }
      throw err;
    }
  }

  return {
    defaultCoord,
    entityCoords,
    routeCoords,
    treeCoords,
    assetCoords,
  };
}

export function computeAxisLca(
  latticeResolver: LatticeResolver,
  axis: AxisKind,
  values: readonly string[]
): string {
  const unique = [...new Set(values)];
  if (unique.length === 0) return '*';
  if (unique.length === 1) return unique[0]!;

  const poset = latticeResolver.getPoset(axis);
  const getAncestors = (val: string): Set<string> => {
    const visited = new Set<string>([val]);
    const queue = [val];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      const parents = poset.parent_edges[cur] ?? (cur === '*' ? [] : ['*']);
      for (const p of parents) {
        if (!visited.has(p)) {
          visited.add(p);
          queue.push(p);
        }
      }
    }
    visited.add('*');
    return visited;
  };

  let common = getAncestors(unique[0]!);
  for (let i = 1; i < unique.length; i++) {
    const nextAnc = getAncestors(unique[i]!);
    common = new Set([...common].filter((x) => nextAnc.has(x)));
  }

  let best = '*';
  let bestDepth = -1;
  for (const cand of [...common].sort(compareUtf16)) {
    const depth = latticeResolver.getAxisDepth(axis, cand);
    if (depth > bestDepth) {
      bestDepth = depth;
      best = cand;
    }
  }
  return best;
}

export function computeCoordLca(
  latticeResolver: LatticeResolver,
  coords: readonly LatticeCoord[]
): LatticeCoord {
  if (coords.length === 0) {
    return { brand: '*', region: '*', locale: '*', channel: '*' };
  }
  return {
    brand: computeAxisLca(
      latticeResolver,
      'B',
      coords.map((c) => c.brand)
    ),
    region: computeAxisLca(
      latticeResolver,
      'R',
      coords.map((c) => c.region)
    ),
    locale: computeAxisLca(
      latticeResolver,
      'L',
      coords.map((c) => c.locale)
    ),
    channel: computeAxisLca(
      latticeResolver,
      'C',
      coords.map((c) => c.channel)
    ),
  };
}

export function coordKey(coord: LatticeCoord): string {
  return `${coord.brand}|${coord.region}|${coord.locale}|${coord.channel}`;
}

export function joinCoords(coords: readonly LatticeCoord[]): LatticeCoord {
  const pick = (vals: readonly string[]): string => {
    const concrete = [...new Set(vals.filter((v) => v !== '*'))].sort(compareUtf16);
    if (concrete.length === 0) return '*';
    if (concrete.length === 1) return concrete[0]!;
    return concrete[0]!;
  };
  return {
    brand: pick(coords.map((c) => c.brand)),
    region: pick(coords.map((c) => c.region)),
    locale: pick(coords.map((c) => c.locale)),
    channel: pick(coords.map((c) => c.channel)),
  };
}

export interface CommitAssertionsResult {
  readonly assertionIdByS02NodeId: Map<string, ContentDigest>;
  readonly committedNodes: HyperNode[];
  readonly committedEdges: HyperEdge[];
  readonly conflictTickets: ConflictTicket[];
  readonly branchCommitHash: ContentDigest;
}

/**
 * Stage 3 commit & conflict detection:
 * Commits pending HyperNodes & HyperEdges onto s02BranchId via S02::AppendAssertion,
 * ingests them into S02 LatticeResolver, and executes ResolveEffectiveGraph
 * (STRICT_FAIL_AMBIGUOUS) to surface fail-closed ConflictTickets on diamonds/overlaps.
 */
export function commitAndResolveBranchAssertions(params: {
  logicalBranchId: BranchId;
  s02BranchId: BranchId;
  pendingNodes: PendingNodeAssertion[];
  pendingEdges: PendingEdgeAssertion[];
  validWindow: ValidWindow;
  liftPolicy: LiftPolicy;
  brlcPolicy: BRLCInferencePolicy;
  hypergraphStore: HypergraphStore;
  latticeResolver: LatticeResolver;
  s02CapToken: CapabilityToken;
  evalTimeNs: number;
  noncePrefix: string;
}): CommitAssertionsResult {
  const {
    s02BranchId,
    pendingNodes,
    pendingEdges,
    validWindow,
    liftPolicy,
    brlcPolicy,
    hypergraphStore,
    latticeResolver,
    s02CapToken,
    evalTimeNs,
    noncePrefix,
  } = params;

  const assertionIdByS02NodeId = new Map<string, ContentDigest>();
  const conflictTickets: ConflictTicket[] = [];
  const irNodesByS02Id = new Map<string, string[]>();
  const coordsByS02Id = new Map<string, LatticeCoord[]>();

  for (const pn of pendingNodes) {
    const existingIr = irNodesByS02Id.get(pn.node.node_id) ?? [];
    for (const id of pn.irNodeIds) {
      if (!existingIr.includes(id)) existingIr.push(id);
    }
    irNodesByS02Id.set(pn.node.node_id, existingIr);

    const coordList = coordsByS02Id.get(pn.node.node_id) ?? [];
    coordList.push(pn.coord);
    coordsByS02Id.set(pn.node.node_id, coordList);
  }

  // Group nodes into collision-free batches by (coord, batchIndex) so duplicate node_ids in different assertions never fail a single AppendAssertion call
  const nodesByCoord = new Map<string, { coord: LatticeCoord; items: PendingNodeAssertion[] }>();
  for (const pn of pendingNodes) {
    const key = coordKey(pn.coord);
    let group = nodesByCoord.get(key);
    if (!group) {
      group = { coord: pn.coord, items: [] };
      nodesByCoord.set(key, group);
    }
    group.items.push(pn);
  }

  let batchSeq = 0;

  for (const key of [...nodesByCoord.keys()].sort(compareUtf16)) {
    const group = nodesByCoord.get(key)!;
    // Partition into batches without duplicate node_id in a single AppendAssertion
    const batches: PendingNodeAssertion[][] = [];
    for (const item of group.items) {
      let placed = false;
      for (const batch of batches) {
        if (!batch.some((b) => b.node.node_id === item.node.node_id)) {
          batch.push(item);
          placed = true;
          break;
        }
      }
      if (!placed) {
        batches.push([item]);
      }
    }

    for (const batch of batches) {
      batchSeq += 1;
      try {
        const receipt = hypergraphStore.AppendAssertion({
          branch_id: s02BranchId,
          nodes: batch.map((b) => b.node),
          edges: [],
          valid_window: validWindow,
          lattice_coord: group.coord,
          overlap_policy: liftPolicy.overlap_policy,
          request_nonce: `${noncePrefix}-nodes-${batchSeq}`,
          eval_time_ns: evalTimeNs,
          cap_token: s02CapToken,
        });

        const qr = hypergraphStore.QueryAt({
          branch_id: s02BranchId,
          tx_time: receipt.tx_seq,
          valid_time_ns: validWindow.valid_from_ns,
          lattice_coord: group.coord,
          pattern: { include_inherited_lattice: false },
          eval_time_ns: evalTimeNs,
          cap_token: s02CapToken,
        });

        const receiptDigestSet = new Set(receipt.assertion_ids.map((d) => d.digest_hex));
        for (const hn of qr.nodes) {
          if (receiptDigestSet.has(hn.assertion_id.digest_hex)) {
            assertionIdByS02NodeId.set(hn.node_id, hn.assertion_id);
            latticeResolver.ingestNode(s02BranchId, hn);
          }
        }
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_GRAPH_TEMPORAL_OVERLAP') {
          for (const conflicting of batch) {
            const existingAssertion = assertionIdByS02NodeId.get(conflicting.node.node_id);
            const syntheticCompeting = computeLiftDigest(
              { node: conflicting.node, coord: group.coord, validWindow },
              'node'
            );
            const competing = existingAssertion
              ? [existingAssertion, syntheticCompeting]
              : [syntheticCompeting];
            const conflictHash = computeLiftDigest(
              {
                kind: 'CONFLICT_TEMPORAL_OVERLAP',
                node_id: conflicting.node.node_id,
                coord: group.coord,
                competing,
              },
              'proof-node'
            );
            conflictTickets.push({
              ticket_id: makeDeterministicId('tkt-', conflictHash),
              conflict_hash: conflictHash,
              conflict_kind: 'CONFLICT_TEMPORAL_OVERLAP',
              affected_ir_nodes: [...conflicting.irNodeIds].sort(compareUtf16),
              lattice_coord: group.coord,
              competing_assertions: competing,
              status: 'OPEN',
              resolution_attestation_digest: null,
            });
          }
        } else {
          throw err;
        }
      }
    }
  }

  // Group edges by coord and commit
  const edgesByCoord = new Map<string, { coord: LatticeCoord; items: PendingEdgeAssertion[] }>();
  for (const pe of pendingEdges) {
    const key = coordKey(pe.coord);
    let group = edgesByCoord.get(key);
    if (!group) {
      group = { coord: pe.coord, items: [] };
      edgesByCoord.set(key, group);
    }
    group.items.push(pe);
  }

  for (const key of [...edgesByCoord.keys()].sort(compareUtf16)) {
    const group = edgesByCoord.get(key)!;
    const batches: PendingEdgeAssertion[][] = [];
    for (const item of group.items) {
      let placed = false;
      for (const batch of batches) {
        if (!batch.some((b) => b.edge.edge_id === item.edge.edge_id)) {
          batch.push(item);
          placed = true;
          break;
        }
      }
      if (!placed) {
        batches.push([item]);
      }
    }

    for (const batch of batches) {
      batchSeq += 1;
      const receipt = hypergraphStore.AppendAssertion({
        branch_id: s02BranchId,
        nodes: [],
        edges: batch.map((b) => b.edge),
        valid_window: validWindow,
        lattice_coord: group.coord,
        overlap_policy: liftPolicy.overlap_policy,
        request_nonce: `${noncePrefix}-edges-${batchSeq}`,
        eval_time_ns: evalTimeNs,
        cap_token: s02CapToken,
      });

      const qr = hypergraphStore.QueryAt({
        branch_id: s02BranchId,
        tx_time: receipt.tx_seq,
        valid_time_ns: validWindow.valid_from_ns,
        lattice_coord: group.coord,
        pattern: { include_inherited_lattice: false },
        eval_time_ns: evalTimeNs,
        cap_token: s02CapToken,
      });
      const receiptDigestSet = new Set(receipt.assertion_ids.map((d) => d.digest_hex));
      for (const he of qr.edges) {
        if (receiptDigestSet.has(he.assertion_id.digest_hex)) {
          latticeResolver.ingestEdge(s02BranchId, he);
        }
      }
    }
  }

  // Run ResolveEffectiveGraph (STRICT_FAIL_AMBIGUOUS) per entity with multi-coord or all target coords
  const probeTargets = new Map<string, { targetCoord: LatticeCoord; entityIds: Set<string> }>();
  for (const [s02NodeId, coords] of coordsByS02Id.entries()) {
    const targetCoord = coords.length > 1 ? joinCoords(coords) : coords[0]!;
    const tk = coordKey(targetCoord);
    let entry = probeTargets.get(tk);
    if (!entry) {
      entry = { targetCoord, entityIds: new Set() };
      probeTargets.set(tk, entry);
    }
    entry.entityIds.add(s02NodeId);
  }

  const seenTicketHashes = new Set<string>(conflictTickets.map((t) => t.conflict_hash.digest_hex));

  for (const tk of [...probeTargets.keys()].sort(compareUtf16)) {
    const { targetCoord, entityIds } = probeTargets.get(tk)!;
    const sortedEntityIds = [...entityIds].sort(compareUtf16);
    try {
      latticeResolver.ResolveEffectiveGraph({
        branch_id: s02BranchId,
        tx_time: 'LATEST',
        valid_time_ns: validWindow.valid_from_ns,
        target_coord: targetCoord,
        entity_ids: sortedEntityIds,
        merge_strategy: 'FIELD_LEVEL_OVERLAY',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: brlcPolicy.axis_priority,
        eval_time_ns: evalTimeNs,
        cap_token: s02CapToken,
      });
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND') {
        // Probe individually so every conflicting entity receives a ConflictTicket
        for (const entityId of sortedEntityIds) {
          try {
            latticeResolver.ResolveEffectiveGraph({
              branch_id: s02BranchId,
              tx_time: 'LATEST',
              valid_time_ns: validWindow.valid_from_ns,
              target_coord: targetCoord,
              entity_ids: [entityId],
              merge_strategy: 'FIELD_LEVEL_OVERLAY',
              resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
              axis_priority: brlcPolicy.axis_priority,
              eval_time_ns: evalTimeNs,
              cap_token: s02CapToken,
            });
          } catch (entityErr) {
            if (
              entityErr instanceof ContractError &&
              entityErr.code === 'E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND'
            ) {
              const detail = (
                entityErr as ContractError & {
                  detail?: {
                    entity_id?: string;
                    target_coord?: LatticeCoord;
                    competing_assertions?: ContentDigest[];
                  };
                }
              ).detail;
              const competing = detail?.competing_assertions ?? [];
              const conflictCoord = detail?.target_coord ?? targetCoord;
              const conflictHash = computeLiftDigest(
                {
                  kind: 'CONFLICT_AMBIGUOUS_DIAMOND',
                  entity_id: entityId,
                  target_coord: conflictCoord,
                  competing_assertions: competing,
                },
                'proof-node'
              );
              if (!seenTicketHashes.has(conflictHash.digest_hex)) {
                seenTicketHashes.add(conflictHash.digest_hex);
                conflictTickets.push({
                  ticket_id: makeDeterministicId('tkt-', conflictHash),
                  conflict_hash: conflictHash,
                  conflict_kind: 'CONFLICT_AMBIGUOUS_DIAMOND',
                  affected_ir_nodes: [...(irNodesByS02Id.get(entityId) ?? [entityId])].sort(
                    compareUtf16
                  ),
                  lattice_coord: conflictCoord,
                  competing_assertions: competing,
                  status: 'OPEN',
                  resolution_attestation_digest: null,
                });
              }
            } else {
              throw entityErr;
            }
          }
        }
      } else {
        throw err;
      }
    }
  }

  const branchState = hypergraphStore.getBranch(s02BranchId);
  if (!branchState) {
    throwLiftError(
      'E_LIFT_BRANCH_ISOLATION_VIOLATION',
      `Speculative branch "${s02BranchId}" disappeared during commit`
    );
  }

  return {
    assertionIdByS02NodeId,
    committedNodes: [],
    committedEdges: [],
    conflictTickets,
    branchCommitHash: branchState.head_merkle_root,
  };
}

export function inferAssetCoordForTestOrSingle(
  asset: IRAsset,
  brlcCtx: InferredBrlcContext
): LatticeCoord {
  return brlcCtx.assetCoords.get(asset.asset_id) ?? brlcCtx.defaultCoord;
}

export function inferEntityCoord(
  entity: IREntity,
  brlcCtx: InferredBrlcContext
): LatticeCoord {
  return brlcCtx.entityCoords.get(entity.entity_id) ?? brlcCtx.defaultCoord;
}

export function inferTreeCoord(
  tree: IRCompositionTree,
  brlcCtx: InferredBrlcContext
): LatticeCoord {
  return brlcCtx.treeCoords.get(tree.tree_id) ?? brlcCtx.defaultCoord;
}
