import type {
  DedupCluster,
  DedupLedger,
  LiftPolicy,
  SchemaFieldMapping,
  SchemaMergeClass,
  SchemaMergeReport,
} from '@objectcore/decision-contracts';
import type { CanonicalMap, LatticeCoord } from '@objectcore/graph-contracts';
import type {
  IRAsset,
  IRBundle,
  IRCanonicalValue,
  IREntity,
  IRFieldSpec,
  IRFieldType,
  IRRefinementPredicate,
  IRSchema,
} from '@objectcore/ir-contracts';
import type { LatticeResolver } from '@objectcore/lattice-core';
import {
  compareUtf16,
  computeLiftDigest,
  computeSourceProvenanceDigest,
  makeDeterministicId,
  makeS02EdgeId,
  makeS02NodeId,
  toCanonicalValue,
} from './canonical.js';
import {
  computeCoordLca,
  isPolicyDropped,
  type InferredBrlcContext,
} from './stage3-lattice.js';
import {
  throwLiftError,
  type PendingEdgeAssertion,
  type PendingNodeAssertion,
} from './types.js';

export interface DroppedStage2Item {
  readonly ir_node_id: string;
  readonly ir_domain: 'schemas_content' | 'assets';
  readonly source_provenance_digest: ReturnType<typeof computeSourceProvenanceDigest>;
}

export interface Stage2DedupResult {
  readonly pendingNodes: PendingNodeAssertion[];
  readonly pendingEdges: PendingEdgeAssertion[];
  readonly dedupLedger: DedupLedger;
  readonly schemaMergeReport: SchemaMergeReport;
  readonly mergedSecondaryIrIds: Set<string>;
  readonly clusterIdByIrNodeId: Map<string, string>;
  readonly canonicalS02ByIrNodeId: Map<string, string>;
  readonly droppedItems: DroppedStage2Item[];
  readonly extraReverseLinks: Map<string, { irNodeIds: string[]; relatedEdgeIds: string[] }>;
}

function getBaseFieldTypeSignature(ft: IRFieldType): string {
  if (!ft || typeof ft !== 'object') {
    throwLiftError('E_LIFT_SCHEMA_UNIFICATION_FAILED', 'Malformed IRFieldType');
  }
  switch (ft.kind) {
    case 'Refinement': {
      const base = (ft as { base?: IRFieldType }).base;
      const preds = (ft as { predicates?: IRRefinementPredicate[] }).predicates ?? [];
      validateRefinementPredicates(preds);
      if (!base) {
        throwLiftError(
          'E_LIFT_SCHEMA_UNIFICATION_FAILED',
          'RefinementFieldType missing base IRFieldType'
        );
      }
      return getBaseFieldTypeSignature(base);
    }
    case 'Primitive':
      return `Primitive:${String((ft as { primitive?: unknown; type?: unknown }).primitive ?? (ft as { type?: unknown }).type ?? 'any')}`;
    case 'Collection': {
      const elem = (ft as { element_type?: IRFieldType; item_type?: IRFieldType }).element_type ??
        (ft as { item_type?: IRFieldType }).item_type;
      return elem ? `Collection<${getBaseFieldTypeSignature(elem)}>` : 'Collection<any>';
    }
    case 'Product': {
      const fields = (ft as { fields?: Record<string, IRFieldType> }).fields;
      if (fields && typeof fields === 'object') {
        const parts = Object.keys(fields)
          .sort(compareUtf16)
          .map((k) => `${k}:${getBaseFieldTypeSignature(fields[k]!)}`);
        return `Product{${parts.join(',')}}`;
      }
      return 'Product{}';
    }
    case 'Sum': {
      const variants = (ft as { variants?: IRFieldType[] }).variants;
      if (Array.isArray(variants)) {
        return `Sum(${variants.map(getBaseFieldTypeSignature).sort(compareUtf16).join('|')})`;
      }
      return 'Sum()';
    }
    case 'UnknownType':
      return `UnknownType:${String((ft as { type_hint?: unknown }).type_hint ?? 'opaque')}`;
    default:
      return String((ft as { kind: unknown }).kind);
  }
}

function extractRefinementPredicates(ft: IRFieldType): IRRefinementPredicate[] {
  if (ft.kind !== 'Refinement') return [];
  const preds = (ft as { predicates?: IRRefinementPredicate[] }).predicates;
  return Array.isArray(preds) ? preds : [];
}

function validateRefinementPredicates(preds: readonly IRRefinementPredicate[]): void {
  let minNum = -Infinity;
  let maxNum = Infinity;
  let minLen = 0;
  let maxLen = Infinity;

  for (const p of preds) {
    if (!p || typeof p.predicate_kind !== 'string' || typeof p.expression !== 'string') {
      throwLiftError(
        'E_LIFT_SCHEMA_UNIFICATION_FAILED',
        'Malformed IRRefinementPredicate in schema'
      );
    }
    const kind = p.predicate_kind.toLowerCase();
    const num = Number(p.expression);
    if (kind === 'min' && Number.isFinite(num)) minNum = Math.max(minNum, num);
    if (kind === 'max' && Number.isFinite(num)) maxNum = Math.min(maxNum, num);
    if (kind === 'min_length' && Number.isFinite(num)) minLen = Math.max(minLen, num);
    if (kind === 'max_length' && Number.isFinite(num)) maxLen = Math.min(maxLen, num);
    if (kind === 'range') {
      const parts = p.expression.split(/\.\.|,/).map((s) => Number(s.trim()));
      if (parts.length === 2 && Number.isFinite(parts[0]) && Number.isFinite(parts[1])) {
        if (parts[0]! > parts[1]!) {
          throwLiftError(
            'E_LIFT_SCHEMA_UNIFICATION_FAILED',
            `Contradictory range refinement predicate "${p.expression}"`
          );
        }
      }
    }
  }

  if (minNum > maxNum || minLen > maxLen) {
    throwLiftError(
      'E_LIFT_SCHEMA_UNIFICATION_FAILED',
      'Contradictory numeric/length refinement predicates prevent LUB unification'
    );
  }
}

interface ResolvedSchemaField {
  spec: IRFieldSpec;
  baseSig: string;
  structuralKey: string;
  predicates: IRRefinementPredicate[];
}

function resolveSchemaFields(
  schema: IRSchema,
  schemaById: ReadonlyMap<string, IRSchema>,
  visiting: Set<string>
): ResolvedSchemaField[] {
  if (visiting.has(schema.schema_id)) {
    throwLiftError(
      'E_LIFT_SCHEMA_UNIFICATION_FAILED',
      `Schema inheritance/composition cycle involving "${schema.schema_id}"`
    );
  }
  visiting.add(schema.schema_id);

  const byFieldName = new Map<string, ResolvedSchemaField>();

  const mergeParent = (parentId: string) => {
    const parent = schemaById.get(parentId);
    if (!parent) return;
    const parentFields = resolveSchemaFields(parent, schemaById, visiting);
    for (const pf of parentFields) {
      byFieldName.set(pf.spec.field_name, pf);
    }
  };

  for (const pid of schema.inheritance_parent_ids) {
    mergeParent(pid);
  }
  for (const mid of schema.composition_mixin_ids) {
    mergeParent(mid);
  }

  for (const field of schema.fields) {
    const baseSig = getBaseFieldTypeSignature(field.field_type);
    const existing = byFieldName.get(field.field_name);
    if (existing && existing.baseSig !== baseSig) {
      throwLiftError(
        'E_LIFT_SCHEMA_UNIFICATION_FAILED',
        `Incompatible field type override on "${schema.schema_id}.${field.field_name}": ${existing.baseSig} vs ${baseSig}`
      );
    }
    const predicates = extractRefinementPredicates(field.field_type);
    const structuralKey = `${baseSig}|req=${String(field.required)}|loc=${String(field.localized)}|shared=${String(field.shared_across_versions)}`;
    byFieldName.set(field.field_name, {
      spec: field,
      baseSig,
      structuralKey,
      predicates,
    });
  }

  visiting.delete(schema.schema_id);

  return [...byFieldName.values()].sort(
    (a, b) =>
      compareUtf16(a.structuralKey, b.structuralKey) ||
      compareUtf16(a.spec.field_name, b.spec.field_name)
  );
}

function consolidateSchemas(params: {
  bundle: IRBundle;
  liftPolicy: LiftPolicy;
  defaultCoord: LatticeCoord;
}): {
  report: SchemaMergeReport;
  schemaNodes: PendingNodeAssertion[];
  consolidatedIdBySchemaId: Map<string, string>;
  droppedSchemas: DroppedStage2Item[];
} {
  const { bundle, liftPolicy, defaultCoord } = params;
  const sortedSchemas = [...bundle.schemas].sort((a, b) =>
    compareUtf16(a.schema_id, b.schema_id)
  );
  const schemaById = new Map<string, IRSchema>(
    sortedSchemas.map((s) => [s.schema_id, s])
  );

  const droppedSchemas: DroppedStage2Item[] = [];
  const activeSchemas: IRSchema[] = [];

  for (const schema of sortedSchemas) {
    if (isPolicyDropped(schema.schema_id, 'schemas_content', liftPolicy.drop_policy_rules)) {
      droppedSchemas.push({
        ir_node_id: schema.schema_id,
        ir_domain: 'schemas_content',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[schema.schema_id],
          { ir_node_id: schema.schema_id, bundle_hash: bundle.bundle_hash }
        ),
      });
    } else {
      activeSchemas.push(schema);
    }
  }

  // Partition isomorphic schemas ignoring source names
  const groups = new Map<
    string,
    Array<{ schema: IRSchema; resolvedFields: ResolvedSchemaField[] }>
  >();

  for (const schema of activeSchemas) {
    const resolvedFields = resolveSchemaFields(schema, schemaById, new Set());
    const classSig = resolvedFields.map((f) => f.structuralKey).join('||');
    let list = groups.get(classSig);
    if (!list) {
      list = [];
      groups.set(classSig, list);
    }
    list.push({ schema, resolvedFields });
  }

  const classes: SchemaMergeClass[] = [];
  const schemaNodes: PendingNodeAssertion[] = [];
  const consolidatedIdBySchemaId = new Map<string, string>();

  for (const classSig of [...groups.keys()].sort(compareUtf16)) {
    const members = groups.get(classSig)!;
    const memberIds = members.map((m) => m.schema.schema_id).sort(compareUtf16);
    const canonicalMember = members[0]!;
    const consolidatedSchemaId = makeS02NodeId('schema', {
      classSig,
      memberIds,
    });

    // Pair fields across members by matching field_name first, then structuralKey order
    const targetFields = canonicalMember.resolvedFields;
    const fieldMappings: SchemaFieldMapping[] = [];
    const lubRefinements: Array<{
      target_field_name: string;
      base_type: string;
      predicates: IRRefinementPredicate[];
    }> = targetFields.map((tf) => ({
      target_field_name: tf.spec.field_name,
      base_type: tf.baseSig,
      predicates: [...tf.predicates],
    }));

    for (const member of members) {
      consolidatedIdBySchemaId.set(member.schema.schema_id, consolidatedSchemaId);
      const usedTargetIndices = new Set<number>();

      // First pass: exact field_name + structuralKey matches
      const unmatchedSource: ResolvedSchemaField[] = [];
      for (const sf of member.resolvedFields) {
        const exactIdx = targetFields.findIndex(
          (tf, idx) =>
            !usedTargetIndices.has(idx) &&
            tf.structuralKey === sf.structuralKey &&
            tf.spec.field_name === sf.spec.field_name
        );
        if (exactIdx >= 0) {
          usedTargetIndices.add(exactIdx);
          const tf = targetFields[exactIdx]!;
          const samePreds =
            JSON.stringify(toCanonicalValue(sf.predicates)) ===
            JSON.stringify(toCanonicalValue(tf.predicates));
          fieldMappings.push({
            source_schema_id: member.schema.schema_id,
            source_field_name: sf.spec.field_name,
            target_field_name: tf.spec.field_name,
            coercion_kind: samePreds ? 'IDENTITY' : 'REFINEMENT_WIDEN',
          });
          if (!samePreds) {
            // LUB union of refinements (intersecting shared predicates or recording disjunction)
            for (const p of sf.predicates) {
              if (
                !lubRefinements[exactIdx]!.predicates.some(
                  (ep) => ep.predicate_kind === p.predicate_kind && ep.expression === p.expression
                )
              ) {
                lubRefinements[exactIdx]!.predicates.push(p);
              }
            }
          }
        } else {
          unmatchedSource.push(sf);
        }
      }

      // Second pass: isomorphic structuralKey alias matches
      for (const sf of unmatchedSource) {
        const aliasIdx = targetFields.findIndex(
          (tf, idx) =>
            !usedTargetIndices.has(idx) && tf.structuralKey === sf.structuralKey
        );
        const tf = targetFields[aliasIdx]!;
        usedTargetIndices.add(aliasIdx);
        fieldMappings.push({
          source_schema_id: member.schema.schema_id,
          source_field_name: sf.spec.field_name,
          target_field_name: tf.spec.field_name,
          coercion_kind: 'NAME_ALIAS',
        });
      }
    }

    fieldMappings.sort(
      (a, b) =>
        compareUtf16(a.source_schema_id, b.source_schema_id) ||
        compareUtf16(a.source_field_name, b.source_field_name)
    );

    classes.push({
      consolidated_schema_id: consolidatedSchemaId,
      member_ir_schema_ids: memberIds,
      field_mappings: fieldMappings,
    });

    schemaNodes.push({
      node: {
        node_id: consolidatedSchemaId,
        node_kind: 'ConsolidatedSchema',
        payload: toCanonicalValue({
          member_ir_schema_ids: memberIds,
          class_signature: classSig,
          lub_fields: lubRefinements,
          field_mappings: fieldMappings,
        }) as CanonicalMap,
      },
      coord: defaultCoord,
      irNodeIds: memberIds,
      irDomain: 'schemas_content',
    });
  }

  classes.sort((a, b) =>
    compareUtf16(a.consolidated_schema_id, b.consolidated_schema_id)
  );

  return {
    report: {
      input_schema_count: activeSchemas.length,
      consolidated_schema_count: classes.length,
      classes,
    },
    schemaNodes,
    consolidatedIdBySchemaId,
    droppedSchemas,
  };
}

function hammingDistanceHex64(aHex: string, bHex: string): number {
  const xor = BigInt(`0x${aHex}`) ^ BigInt(`0x${bHex}`);
  let count = 0;
  let v = xor;
  while (v > 0n) {
    v &= v - 1n;
    count += 1;
  }
  return count;
}

function areAspectRatiosCompatible(a: IRAsset, b: IRAsset): boolean {
  if (
    a.width_px === null ||
    a.height_px === null ||
    b.width_px === null ||
    b.height_px === null ||
    a.height_px <= 0 ||
    b.height_px <= 0
  ) {
    return true;
  }
  const arA = a.width_px / a.height_px;
  const arB = b.width_px / b.height_px;
  const maxAr = Math.max(arA, arB);
  if (maxAr <= 0) return true;
  return Math.abs(arA - arB) / maxAr <= 0.25;
}

function tokenizeValue(prefix: string, val: IRCanonicalValue, out: Map<string, number>): void {
  if (val === null) return;
  if (typeof val === 'boolean' || typeof val === 'number') {
    const key = `${prefix}=${String(val)}`;
    out.set(key, (out.get(key) ?? 0) + 1);
    return;
  }
  if (typeof val === 'string') {
    const tokens = val
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length > 0);
    if (tokens.length === 0) {
      const key = `${prefix}=`;
      out.set(key, (out.get(key) ?? 0) + 1);
    } else {
      for (const t of tokens) {
        const key = `${prefix}:${t}`;
        out.set(key, (out.get(key) ?? 0) + 1);
      }
    }
    return;
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      tokenizeValue(prefix, item, out);
    }
    return;
  }
  if (typeof val === 'object') {
    for (const k of Object.keys(val).sort(compareUtf16)) {
      tokenizeValue(`${prefix}.${k}`, (val as Record<string, IRCanonicalValue>)[k]!, out);
    }
  }
}

function buildEntityFeatureVector(entity: IREntity): Map<string, number> {
  const vec = new Map<string, number>();
  for (const k of Object.keys(entity.shared_fields).sort(compareUtf16)) {
    tokenizeValue(`shared.${k}`, entity.shared_fields[k]!, vec);
  }
  for (const loc of Object.keys(entity.localized_fields).sort(compareUtf16)) {
    const locMap = entity.localized_fields[loc]!;
    for (const k of Object.keys(locMap).sort(compareUtf16)) {
      tokenizeValue(`loc.${k}`, locMap[k]!, vec);
    }
  }
  return vec;
}

function cosineSimilarity(a: ReadonlyMap<string, number>, b: ReadonlyMap<string, number>): number {
  if (a.size === 0 && b.size === 0) return 1.0;
  if (a.size === 0 || b.size === 0) return 0.0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (const [k, v] of a.entries()) {
    normA += v * v;
    const bv = b.get(k);
    if (bv !== undefined) dot += v * bv;
  }
  for (const v of b.values()) {
    normB += v * v;
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom > 0 ? dot / denom : 0;
}

/**
 * Stage 2 — Schema Consolidation & 3-Tier Content/Media Deduplication (R2-F12, INV-LIFT-004).
 */
export function runStage2Dedup(params: {
  bundle: IRBundle;
  liftPolicy: LiftPolicy;
  brlcCtx: InferredBrlcContext;
  latticeResolver: LatticeResolver;
}): Stage2DedupResult {
  const { bundle, liftPolicy, brlcCtx, latticeResolver } = params;

  const pendingNodes: PendingNodeAssertion[] = [];
  const pendingEdges: PendingEdgeAssertion[] = [];
  const clusters: DedupCluster[] = [];
  const mergedSecondaryIrIds = new Set<string>();
  const clusterIdByIrNodeId = new Map<string, string>();
  const canonicalS02ByIrNodeId = new Map<string, string>();
  const droppedItems: DroppedStage2Item[] = [];
  const extraReverseLinks = new Map<string, { irNodeIds: string[]; relatedEdgeIds: string[] }>();

  const addReverseLink = (s02NodeId: string, irNodeId: string, edgeId?: string) => {
    let entry = extraReverseLinks.get(s02NodeId);
    if (!entry) {
      entry = { irNodeIds: [], relatedEdgeIds: [] };
      extraReverseLinks.set(s02NodeId, entry);
    }
    if (!entry.irNodeIds.includes(irNodeId)) entry.irNodeIds.push(irNodeId);
    if (edgeId && !entry.relatedEdgeIds.includes(edgeId)) entry.relatedEdgeIds.push(edgeId);
  };

  // 1. LUB Schema Consolidation
  const schemaResult = consolidateSchemas({
    bundle,
    liftPolicy,
    defaultCoord: brlcCtx.defaultCoord,
  });
  pendingNodes.push(...schemaResult.schemaNodes);
  droppedItems.push(...schemaResult.droppedSchemas);
  for (const cls of schemaResult.report.classes) {
    for (let i = 0; i < cls.member_ir_schema_ids.length; i++) {
      const sid = cls.member_ir_schema_ids[i]!;
      canonicalS02ByIrNodeId.set(sid, cls.consolidated_schema_id);
      if (i > 0) mergedSecondaryIrIds.add(sid);
    }
  }

  // 2. Media Asset Deduplication (Tier 1: EXACT_SHA256, Tier 2: PERCEPTUAL_PHASH)
  const sortedAssets = [...bundle.assets].sort((a, b) =>
    compareUtf16(a.asset_id, b.asset_id)
  );
  const activeAssets: IRAsset[] = [];
  for (const asset of sortedAssets) {
    if (isPolicyDropped(asset.asset_id, 'assets', liftPolicy.drop_policy_rules)) {
      droppedItems.push({
        ir_node_id: asset.asset_id,
        ir_domain: 'assets',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[asset.asset_id],
          { ir_node_id: asset.asset_id, bundle_hash: bundle.bundle_hash }
        ),
      });
    } else {
      activeAssets.push(asset);
    }
  }

  // Tier 1: EXACT_SHA256
  const assetsBySha = new Map<string, IRAsset[]>();
  for (const asset of activeAssets) {
    const list = assetsBySha.get(asset.sha256_hex) ?? [];
    list.push(asset);
    assetsBySha.set(asset.sha256_hex, list);
  }

  const tier1HandledAssetIds = new Set<string>();
  const remainingForPhash: IRAsset[] = [];

  for (const sha of [...assetsBySha.keys()].sort(compareUtf16)) {
    const group = assetsBySha.get(sha)!;
    if (group.length >= 2) {
      const primary = group[0]!;
      const memberIds = group.map((a) => a.asset_id).sort(compareUtf16);
      const canonicalNodeId = makeS02NodeId('asset', { tier: 'sha256', sha });
      const clusterId = makeDeterministicId('clu-', {
        tier: 'EXACT_SHA256',
        memberIds,
      });
      const coords = group.map(
        (a) => brlcCtx.assetCoords.get(a.asset_id) ?? brlcCtx.defaultCoord
      );
      const lcaCoord = computeCoordLca(latticeResolver, coords);

      pendingNodes.push({
        node: {
          node_id: canonicalNodeId,
          node_kind: 'MediaAsset',
          payload: toCanonicalValue({
            canonical_asset_id: primary.asset_id,
            merged_ir_node_ids: memberIds,
            sha256_hex: primary.sha256_hex,
            phash_hex: primary.phash_hex,
            byte_length: primary.byte_length,
            mime_type: primary.mime_type,
            width_px: primary.width_px,
            height_px: primary.height_px,
            focal_rect: primary.focal_rect,
            content_blob_ref: primary.content_blob_ref,
            localized_metadata: primary.localized_metadata,
          }) as CanonicalMap,
        },
        coord: lcaCoord,
        irNodeIds: memberIds,
        irDomain: 'assets',
        dedupClusterId: clusterId,
      });

      clusters.push({
        cluster_id: clusterId,
        canonical_node_id: canonicalNodeId,
        lca_coord: lcaCoord,
        merged_ir_node_ids: memberIds,
        match_tier: 'EXACT_SHA256',
        similarity_score: 1.0,
        delta_node_ids: [],
        delta_edge_ids: [],
        lossless_reconstructible: true,
      });

      for (let i = 0; i < memberIds.length; i++) {
        const aid = memberIds[i]!;
        tier1HandledAssetIds.add(aid);
        clusterIdByIrNodeId.set(aid, clusterId);
        canonicalS02ByIrNodeId.set(aid, canonicalNodeId);
        if (i > 0) mergedSecondaryIrIds.add(aid);
      }
    } else {
      remainingForPhash.push(group[0]!);
    }
  }

  // Tier 2: PERCEPTUAL_PHASH
  const phashClaimed = new Set<string>();
  const phashRegex = /^[0-9a-f]{16}$/i;

  for (let i = 0; i < remainingForPhash.length; i++) {
    const seed = remainingForPhash[i]!;
    if (phashClaimed.has(seed.asset_id)) continue;

    if (seed.phash_hex && phashRegex.test(seed.phash_hex)) {
      const group: Array<{ asset: IRAsset; dist: number }> = [{ asset: seed, dist: 0 }];
      for (let j = i + 1; j < remainingForPhash.length; j++) {
        const cand = remainingForPhash[j]!;
        if (phashClaimed.has(cand.asset_id)) continue;
        if (!cand.phash_hex || !phashRegex.test(cand.phash_hex)) continue;
        if (!areAspectRatiosCompatible(seed, cand)) continue;
        const dist = hammingDistanceHex64(seed.phash_hex, cand.phash_hex);
        if (dist <= liftPolicy.dedup_phash_max_hamming) {
          group.push({ asset: cand, dist });
        }
      }

      if (group.length >= 2) {
        const memberIds = group.map((g) => g.asset.asset_id).sort(compareUtf16);
        const canonicalNodeId = makeS02NodeId('asset', {
          tier: 'phash',
          memberIds,
        });
        const clusterId = makeDeterministicId('clu-', {
          tier: 'PERCEPTUAL_PHASH',
          memberIds,
        });
        const coords = group.map(
          (g) => brlcCtx.assetCoords.get(g.asset.asset_id) ?? brlcCtx.defaultCoord
        );
        const lcaCoord = computeCoordLca(latticeResolver, coords);
        const maxDist = Math.max(...group.map((g) => g.dist));
        const similarityScore = Number((1 - maxDist / 64).toFixed(6));

        pendingNodes.push({
          node: {
            node_id: canonicalNodeId,
            node_kind: 'MediaAsset',
            payload: toCanonicalValue({
              canonical_asset_id: seed.asset_id,
              merged_ir_node_ids: memberIds,
              sha256_hex: seed.sha256_hex,
              phash_hex: seed.phash_hex,
              mime_type: seed.mime_type,
              width_px: seed.width_px,
              height_px: seed.height_px,
              focal_rect: seed.focal_rect,
              content_blob_ref: seed.content_blob_ref,
            }) as CanonicalMap,
          },
          coord: lcaCoord,
          irNodeIds: memberIds,
          irDomain: 'assets',
          dedupClusterId: clusterId,
        });

        const deltaNodeIds: string[] = [];
        const deltaEdgeIds: string[] = [];

        for (const { asset } of group) {
          phashClaimed.add(asset.asset_id);
          const assetCoord = brlcCtx.assetCoords.get(asset.asset_id) ?? brlcCtx.defaultCoord;
          const renditionNodeId = makeS02NodeId('rendition', {
            clusterId,
            assetId: asset.asset_id,
          });
          const derivEdgeId = makeS02EdgeId('derivation', {
            canonicalNodeId,
            renditionNodeId,
          });

          pendingNodes.push({
            node: {
              node_id: renditionNodeId,
              node_kind: 'AssetRendition',
              payload: toCanonicalValue({
                ir_node_id: asset.asset_id,
                canonical_node_id: canonicalNodeId,
                sha256_hex: asset.sha256_hex,
                phash_hex: asset.phash_hex,
                byte_length: asset.byte_length,
                mime_type: asset.mime_type,
                filename: asset.filename,
                width_px: asset.width_px,
                height_px: asset.height_px,
                focal_rect: asset.focal_rect,
                localized_metadata: asset.localized_metadata,
                content_blob_ref: asset.content_blob_ref,
              }) as CanonicalMap,
            },
            coord: assetCoord,
            irNodeIds: [asset.asset_id],
            irDomain: 'assets',
            dedupClusterId: clusterId,
          });

          pendingEdges.push({
            edge: {
              edge_id: derivEdgeId,
              edge_kind: 'DerivationEdge',
              participants: {
                canonical: [{ node_id: canonicalNodeId, pinned_assertion_id: null }],
                rendition: [{ node_id: renditionNodeId, pinned_assertion_id: null }],
              },
              attributes: toCanonicalValue({
                match_tier: 'PERCEPTUAL_PHASH',
                focal_rect: asset.focal_rect,
                width_px: asset.width_px,
                height_px: asset.height_px,
              }) as CanonicalMap,
            },
            coord: assetCoord,
            relatedS02NodeIds: [canonicalNodeId, renditionNodeId],
          });

          deltaNodeIds.push(renditionNodeId);
          deltaEdgeIds.push(derivEdgeId);
          addReverseLink(canonicalNodeId, asset.asset_id, derivEdgeId);
          addReverseLink(renditionNodeId, asset.asset_id, derivEdgeId);
        }

        deltaNodeIds.sort(compareUtf16);
        deltaEdgeIds.sort(compareUtf16);

        clusters.push({
          cluster_id: clusterId,
          canonical_node_id: canonicalNodeId,
          lca_coord: lcaCoord,
          merged_ir_node_ids: memberIds,
          match_tier: 'PERCEPTUAL_PHASH',
          similarity_score: similarityScore,
          delta_node_ids: deltaNodeIds,
          delta_edge_ids: deltaEdgeIds,
          lossless_reconstructible: true,
        });

        for (let k = 0; k < memberIds.length; k++) {
          const aid = memberIds[k]!;
          clusterIdByIrNodeId.set(aid, clusterId);
          canonicalS02ByIrNodeId.set(aid, canonicalNodeId);
          if (k > 0) mergedSecondaryIrIds.add(aid);
        }
        continue;
      }
    }

    // Singleton asset
    phashClaimed.add(seed.asset_id);
    const assetNodeId = makeS02NodeId('asset', seed.asset_id);
    const assetCoord = brlcCtx.assetCoords.get(seed.asset_id) ?? brlcCtx.defaultCoord;
    pendingNodes.push({
      node: {
        node_id: assetNodeId,
        node_kind: 'MediaAsset',
        payload: toCanonicalValue({
          ir_node_id: seed.asset_id,
          sha256_hex: seed.sha256_hex,
          phash_hex: seed.phash_hex,
          byte_length: seed.byte_length,
          mime_type: seed.mime_type,
          filename: seed.filename,
          width_px: seed.width_px,
          height_px: seed.height_px,
          duration_ms: seed.duration_ms,
          focal_rect: seed.focal_rect,
          localized_metadata: seed.localized_metadata,
          content_blob_ref: seed.content_blob_ref,
          usage_edges: seed.usage_edges,
          unknown_fields: seed.unknown_fields,
        }) as CanonicalMap,
      },
      coord: assetCoord,
      irNodeIds: [seed.asset_id],
      irDomain: 'assets',
    });
    canonicalS02ByIrNodeId.set(seed.asset_id, assetNodeId);
  }

  // 3. Tier 3: SEMANTIC_CLUSTER across IREntities sharing consolidated LUB schema
  const sortedEntities = [...bundle.entities].sort((a, b) =>
    compareUtf16(a.entity_id, b.entity_id)
  );
  const activeEntities: IREntity[] = [];
  for (const entity of sortedEntities) {
    if (isPolicyDropped(entity.entity_id, 'schemas_content', liftPolicy.drop_policy_rules)) {
      droppedItems.push({
        ir_node_id: entity.entity_id,
        ir_domain: 'schemas_content',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[entity.entity_id],
          { ir_node_id: entity.entity_id, bundle_hash: bundle.bundle_hash }
        ),
      });
    } else {
      activeEntities.push(entity);
    }
  }

  const entitiesBySchemaClass = new Map<string, IREntity[]>();
  for (const entity of activeEntities) {
    const classKey =
      schemaResult.consolidatedIdBySchemaId.get(entity.schema_id) ?? entity.schema_id;
    const list = entitiesBySchemaClass.get(classKey) ?? [];
    list.push(entity);
    entitiesBySchemaClass.set(classKey, list);
  }

  const entityVecs = new Map<string, Map<string, number>>();
  for (const e of activeEntities) {
    entityVecs.set(e.entity_id, buildEntityFeatureVector(e));
  }

  for (const classKey of [...entitiesBySchemaClass.keys()].sort(compareUtf16)) {
    const bucket = entitiesBySchemaClass.get(classKey)!;
    const claimed = new Set<string>();

    for (let i = 0; i < bucket.length; i++) {
      const seed = bucket[i]!;
      if (claimed.has(seed.entity_id)) continue;

      const group: Array<{ entity: IREntity; sim: number }> = [{ entity: seed, sim: 1.0 }];
      const seedVec = entityVecs.get(seed.entity_id)!;

      for (let j = i + 1; j < bucket.length; j++) {
        const cand = bucket[j]!;
        if (claimed.has(cand.entity_id)) continue;
        const sim = cosineSimilarity(seedVec, entityVecs.get(cand.entity_id)!);
        if (sim >= liftPolicy.dedup_semantic_min_cosine) {
          group.push({ entity: cand, sim });
        }
      }

      if (group.length >= 2) {
        const memberIds = group.map((g) => g.entity.entity_id).sort(compareUtf16);
        const canonicalNodeId = makeS02NodeId('entity-cluster', {
          classKey,
          memberIds,
        });
        const clusterId = makeDeterministicId('clu-', {
          tier: 'SEMANTIC_CLUSTER',
          memberIds,
        });
        const coords = group.map(
          (g) => brlcCtx.entityCoords.get(g.entity.entity_id) ?? brlcCtx.defaultCoord
        );
        const lcaCoord = computeCoordLca(latticeResolver, coords);
        const minSim = Math.min(...group.map((g) => g.sim));

        // Extract shared invariant fields identical across all cluster members
        const invariantSharedFields: Record<string, IRCanonicalValue> = {};
        const firstShared = group[0]!.entity.shared_fields;
        for (const fk of Object.keys(firstShared).sort(compareUtf16)) {
          const valCanon = JSON.stringify(toCanonicalValue(firstShared[fk]));
          const allMatch = group.every(
            (g) =>
              Object.prototype.hasOwnProperty.call(g.entity.shared_fields, fk) &&
              JSON.stringify(toCanonicalValue(g.entity.shared_fields[fk])) === valCanon
          );
          if (allMatch) {
            invariantSharedFields[fk] = firstShared[fk]!;
          }
        }

        pendingNodes.push({
          node: {
            node_id: canonicalNodeId,
            node_kind: 'ContentEntity',
            payload: toCanonicalValue({
              consolidated_schema_id: classKey,
              merged_ir_node_ids: memberIds,
              shared_invariants: invariantSharedFields,
            }) as CanonicalMap,
          },
          coord: lcaCoord,
          irNodeIds: memberIds,
          irDomain: 'schemas_content',
          dedupClusterId: clusterId,
        });

        const deltaNodeIds: string[] = [];
        const deltaEdgeIds: string[] = [];

        for (const { entity } of group) {
          claimed.add(entity.entity_id);
          const eCoord = brlcCtx.entityCoords.get(entity.entity_id) ?? brlcCtx.defaultCoord;
          const deltaNodeId = makeS02NodeId('entity-delta', {
            clusterId,
            entityId: entity.entity_id,
          });
          const deltaEdgeId = makeS02EdgeId('delta-overlay', {
            canonicalNodeId,
            deltaNodeId,
          });

          const sparseSharedDelta: Record<string, IRCanonicalValue> = {};
          for (const fk of Object.keys(entity.shared_fields).sort(compareUtf16)) {
            if (!Object.prototype.hasOwnProperty.call(invariantSharedFields, fk)) {
              sparseSharedDelta[fk] = entity.shared_fields[fk]!;
            }
          }

          pendingNodes.push({
            node: {
              node_id: deltaNodeId,
              node_kind: 'ContentDeltaOverlay',
              payload: toCanonicalValue({
                ir_node_id: entity.entity_id,
                canonical_node_id: canonicalNodeId,
                schema_id: entity.schema_id,
                canonical_slug: entity.canonical_slug,
                version_id: entity.version_id,
                lifecycle_state_ref: entity.lifecycle_state_ref,
                is_fallback_shared: entity.is_fallback_shared,
                sparse_shared_fields: sparseSharedDelta,
                localized_fields: entity.localized_fields,
                parent_entity_id: entity.parent_entity_id,
                unknown_fields: entity.unknown_fields,
              }) as CanonicalMap,
            },
            coord: eCoord,
            irNodeIds: [entity.entity_id],
            irDomain: 'schemas_content',
            dedupClusterId: clusterId,
          });

          pendingEdges.push({
            edge: {
              edge_id: deltaEdgeId,
              edge_kind: 'DeltaOverlayEdge',
              participants: {
                lca_base: [{ node_id: canonicalNodeId, pinned_assertion_id: null }],
                delta_overlay: [{ node_id: deltaNodeId, pinned_assertion_id: null }],
              },
              attributes: toCanonicalValue({
                ir_node_id: entity.entity_id,
                lca_coord: lcaCoord,
                member_coord: eCoord,
              }) as CanonicalMap,
            },
            coord: eCoord,
            relatedS02NodeIds: [canonicalNodeId, deltaNodeId],
          });

          deltaNodeIds.push(deltaNodeId);
          deltaEdgeIds.push(deltaEdgeId);
          addReverseLink(canonicalNodeId, entity.entity_id, deltaEdgeId);
          addReverseLink(deltaNodeId, entity.entity_id, deltaEdgeId);
        }

        deltaNodeIds.sort(compareUtf16);
        deltaEdgeIds.sort(compareUtf16);

        clusters.push({
          cluster_id: clusterId,
          canonical_node_id: canonicalNodeId,
          lca_coord: lcaCoord,
          merged_ir_node_ids: memberIds,
          match_tier: 'SEMANTIC_CLUSTER',
          similarity_score: Number(minSim.toFixed(6)),
          delta_node_ids: deltaNodeIds,
          delta_edge_ids: deltaEdgeIds,
          lossless_reconstructible: true,
        });

        for (let k = 0; k < memberIds.length; k++) {
          const eid = memberIds[k]!;
          clusterIdByIrNodeId.set(eid, clusterId);
          canonicalS02ByIrNodeId.set(eid, canonicalNodeId);
          if (k > 0) mergedSecondaryIrIds.add(eid);
        }
      } else {
        // Singleton entity
        claimed.add(seed.entity_id);
        const eCoord = brlcCtx.entityCoords.get(seed.entity_id) ?? brlcCtx.defaultCoord;
        const explicitNodeId =
          typeof (seed.unknown_fields as Record<string, unknown>)?.s02_target_node_id === 'string'
            ? String((seed.unknown_fields as Record<string, unknown>).s02_target_node_id)
            : makeS02NodeId('entity', seed.entity_id);
        pendingNodes.push({
          node: {
            node_id: explicitNodeId,
            node_kind: 'ContentEntity',
            payload: toCanonicalValue({
              ir_node_id: seed.entity_id,
              schema_id: seed.schema_id,
              consolidated_schema_id: classKey,
              canonical_slug: seed.canonical_slug,
              version_id: seed.version_id,
              lifecycle_state_ref: seed.lifecycle_state_ref,
              is_fallback_shared: seed.is_fallback_shared,
              shared_fields: seed.shared_fields,
              localized_fields: seed.localized_fields,
              parent_entity_id: seed.parent_entity_id,
              unknown_fields: seed.unknown_fields,
            }) as CanonicalMap,
          },
          coord: eCoord,
          irNodeIds: [seed.entity_id],
          irDomain: 'schemas_content',
        });
        canonicalS02ByIrNodeId.set(seed.entity_id, explicitNodeId);
      }
    }
  }

  clusters.sort((a, b) => compareUtf16(a.cluster_id, b.cluster_id));

  const totalInputItems =
    schemaResult.report.input_schema_count + activeAssets.length + activeEntities.length;
  const mergedReduction = clusters.reduce(
    (acc, c) => acc + Math.max(0, c.merged_ir_node_ids.length - 1),
    0
  ) + schemaResult.report.classes.reduce(
    (acc, c) => acc + Math.max(0, c.member_ir_schema_ids.length - 1),
    0
  );
  const totalCanonicalNodes = Math.max(0, totalInputItems - mergedReduction);
  const compressionRatio =
    totalCanonicalNodes > 0
      ? Number((totalInputItems / totalCanonicalNodes).toFixed(6))
      : 1.0;

  const ledgerBody = {
    clusters,
    total_input_items: totalInputItems,
    total_canonical_nodes: totalCanonicalNodes,
    compression_ratio: compressionRatio,
  };

  const dedupLedger: DedupLedger = {
    ledger_digest: computeLiftDigest(ledgerBody, 'proof-node'),
    ...ledgerBody,
  };

  return {
    pendingNodes,
    pendingEdges,
    dedupLedger,
    schemaMergeReport: schemaResult.report,
    mergedSecondaryIrIds,
    clusterIdByIrNodeId,
    canonicalS02ByIrNodeId,
    droppedItems,
    extraReverseLinks,
  };
}
