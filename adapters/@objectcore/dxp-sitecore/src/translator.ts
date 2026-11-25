import {
  ComputeBehavioralTraceHash,
  ComputeIRBundleHash,
  canonicalizeCborV1,
  compareRouteEntries,
  compareUtf16,
  computeDomainDigest,
} from '@objectcore/canonical-ir';
import type {
  BehavioralTraceEntry,
  BlobRef,
  DanglingExternalRef,
  ExperienceAction,
  IRAsset,
  IRBehavioralTraceBundle,
  IRBundle,
  IRCanonicalValue,
  IRCompositionNode,
  IRCompositionTree,
  IRDecisionTree,
  IRDeltaEvent,
  IRDigest,
  IRDomainKind,
  IREntity,
  IRExperiencePolicy,
  IRFieldSpec,
  IRFieldType,
  IRHostBinding,
  IRIdentityPolicy,
  IRNodeId,
  IRPredicate,
  IRRouteEntry,
  IRRouteTable,
  IRSchema,
  IRSideEffect,
  IRTypedValue,
  IRWorkflow,
  OpaqueFragment,
  RouteProbeSet,
  RouteSpecificityTuple,
  ScopeFilter,
  SourceProvenance,
  TimestampUTC,
} from '@objectcore/ir-contracts';
import type { SitecoreAdapterConfig } from '@objectcore/protocol-contracts';
import type {
  SitecoreDeltaEventSpec,
  SitecoreFieldSpec,
  SitecoreFieldTypeKind,
  SitecoreItemSpec,
  SitecoreMediaAssetSpec,
  SitecoreRenderingInstance,
  SitecoreRuleAction,
  SitecoreRuleCondition,
  SitecoreRuleSetSpec,
  SitecoreSourceCorpus,
  SitecoreTemplateSpec,
} from './types.js';

const textEncoder = new TextEncoder();

export function makeSitecoreIrNodeId(domainSlug: string, seed: string): IRNodeId {
  const digest = computeDomainDigest(
    'blake3-256',
    'ir-blob',
    textEncoder.encode(`sitecore:${domainSlug}:${seed}`),
  );
  return `oc:ir:${domainSlug}:${digest.digest_hex.slice(0, 32)}`;
}

export function makeBlobDigest(content: string): IRDigest {
  return computeDomainDigest('sha2-256', 'ir-blob', textEncoder.encode(content));
}

export function makeOpaqueFragment(
  dialectHint: string,
  rawSource: string,
  freeVariables: string[] = [],
  sideEffectMarkers: string[] = [],
  liftableConfidence = 0.25,
): OpaqueFragment {
  const bytes = textEncoder.encode(rawSource);
  const digest = computeDomainDigest('sha2-256', 'ir-blob', bytes);
  const blobRef: BlobRef = {
    blob_id: `blob-${digest.digest_hex.slice(0, 16)}`,
    content_digest: digest,
    byte_length: bytes.byteLength,
    media_type: 'text/plain',
    storage_scheme: 'cas-blob',
  };
  return {
    fragment_hash: digest,
    media_type: 'text/plain',
    source_dialect_hint: dialectHint,
    raw_payload_ref: blobRef,
    extracted_free_variables: [...freeVariables].sort(compareUtf16),
    side_effect_markers: [...sideEffectMarkers].sort(compareUtf16),
    liftable_confidence: liftableConfidence,
  };
}

function makeProvenance(
  locator: string,
  revision: string | null,
  ts: TimestampUTC,
  corpus: SitecoreSourceCorpus,
  notes: string[],
): SourceProvenance {
  return {
    source_system_kind: 'sitecore',
    source_locator: locator,
    source_revision: revision,
    source_hash: computeDomainDigest(
      'blake3-256',
      'ir-blob',
      textEncoder.encode(`${locator}@${revision ?? 'head'}`),
    ),
    extracted_at: ts,
    fidelity_tier: corpus.fidelityTier,
    confidence_score: 1,
    extraction_notes: notes,
  };
}

function mapSitecoreFieldType(field: SitecoreFieldSpec): IRFieldType {
  const baseMap: Record<SitecoreFieldTypeKind, IRFieldType> = {
    'Single-Line Text': { kind: 'Primitive', primitive: 'string' },
    'Rich Text': { kind: 'Primitive', primitive: 'string' },
    'Multi-Line Text': { kind: 'Primitive', primitive: 'string' },
    Integer: { kind: 'Primitive', primitive: 'integer' },
    Number: { kind: 'Primitive', primitive: 'number' },
    Checkbox: { kind: 'Primitive', primitive: 'boolean' },
    Datetime: { kind: 'Primitive', primitive: 'string' },
    Droplink: { kind: 'Primitive', primitive: 'string' },
    Multilist: {
      kind: 'Collection',
      collection: 'list',
      element: { kind: 'Primitive', primitive: 'string' },
    },
    'General Link': { kind: 'Primitive', primitive: 'string' },
    Image: { kind: 'Primitive', primitive: 'string' },
    File: { kind: 'Primitive', primitive: 'string' },
  };

  const base = baseMap[field.type] ?? { kind: 'Primitive', primitive: 'string' };
  const predicates: Array<{ predicate_kind: string; expression: string; error_message: string | null }> = [];

  if (field.regexPattern) {
    predicates.push({
      predicate_kind: 'regex',
      expression: field.regexPattern,
      error_message: `${field.name} must match pattern`,
    });
  }
  if (field.minLength !== undefined || field.maxLength !== undefined) {
    predicates.push({
      predicate_kind: 'length_bounds',
      expression: `${field.minLength ?? 0}..${field.maxLength ?? 'unbounded'}`,
      error_message: `${field.name} length out of bounds`,
    });
  }
  if (field.minValue !== undefined || field.maxValue !== undefined) {
    predicates.push({
      predicate_kind: 'numeric_range',
      expression: `${field.minValue ?? '-inf'}..${field.maxValue ?? '+inf'}`,
      error_message: `${field.name} value out of range`,
    });
  }

  if (predicates.length === 0) {
    return base;
  }
  return {
    kind: 'Refinement',
    base,
    predicates,
  };
}

function mapFieldSpec(field: SitecoreFieldSpec): IRFieldSpec {
  return {
    field_name: field.name,
    field_type: mapSitecoreFieldType(field),
    required: field.required,
    localized: !field.shared && !field.unversioned,
    shared_across_versions: field.shared || field.unversioned,
    default_value: field.standardValue,
    deprecation_note: field.deprecationNote ?? null,
  };
}

function translateRuleCondition(cond: SitecoreRuleCondition, seedPrefix: string): IRPredicate {
  switch (cond.kind) {
    case 'geo_country':
      return { kind: 'GeoFence', country: cond.country };
    case 'audience_segment':
      return { kind: 'AudienceSegmentRef', segment_id: cond.segmentId };
    case 'context_compare':
      return { kind: 'ContextCompare', key: cond.key, operator: cond.op, value: cond.value };
    case 'temporal_window':
      return { kind: 'TemporalWindow', start_iso: cond.startIso, end_iso: cond.endIso };
    case 'and':
      return {
        kind: 'And',
        operands: cond.children.map((c, idx) => translateRuleCondition(c, `${seedPrefix}-and-${idx}`)),
      };
    case 'or':
      return {
        kind: 'Or',
        operands: cond.children.map((c, idx) => translateRuleCondition(c, `${seedPrefix}-or-${idx}`)),
      };
    case 'not':
      return {
        kind: 'Not',
        operand: translateRuleCondition(cond.child, `${seedPrefix}-not`),
      };
    case 'imperative_custom':
      return {
        predicate_id: makeSitecoreIrNodeId('experience_policies', `opaque-pred:${seedPrefix}:${cond.ruleClassName}`),
        fragment_ref: makeOpaqueFragment(
          'sitecore-rule-condition',
          `${cond.ruleClassName}: ${cond.rawExpression}`,
          [],
          ['custom_rule_eval'],
          0.15,
        ),
        fallback_result: cond.fallbackResult,
        eval_timeout_ms: cond.timeoutMs ?? 25,
      };
  }
}

function translateRuleAction(
  action: SitecoreRuleAction,
  itemIdMap: ReadonlyMap<string, IRNodeId>,
): ExperienceAction {
  switch (action.kind) {
    case 'render_variant':
      return {
        kind: 'RenderVariant',
        variant_key: action.variantKey,
        ...(action.datasourceItemId && itemIdMap.has(action.datasourceItemId)
          ? { datasource_entity_id: itemIdMap.get(action.datasourceItemId)! }
          : {}),
      };
    case 'hide_node':
      return { kind: 'HideNode' };
    case 'redirect':
      return { kind: 'RedirectAction', url: action.url, status_code: action.statusCode };
    case 'set_context_attr':
      return { kind: 'SetContextAttribute', key: action.key, value: action.value };
    case 'no_op':
      return { kind: 'NoOp' };
  }
}

function computeSpecificityTuple(pathPattern: string): RouteSpecificityTuple {
  const segments = pathPattern.split('/').filter((s) => s.length > 0);
  let exact_literal_segs = 0;
  let param_segs = 0;
  let wildcard_segs = 0;

  for (const seg of segments) {
    if (seg === '*' || seg === '**') {
      wildcard_segs++;
    } else if (seg.startsWith(':') || (seg.startsWith('{') && seg.endsWith('}'))) {
      param_segs++;
    } else {
      exact_literal_segs++;
    }
  }
  return { exact_literal_segs, param_segs, wildcard_segs };
}

function mergeLayoutRenderings(
  shared: readonly SitecoreRenderingInstance[],
  finalDelta: readonly SitecoreRenderingInstance[],
  includeFinalLayoutDelta: boolean,
): { merged: SitecoreRenderingInstance[]; appliedDelta: boolean } {
  if (!includeFinalLayoutDelta || finalDelta.length === 0) {
    return { merged: [...shared], appliedDelta: false };
  }

  const byUid = new Map<string, SitecoreRenderingInstance>();
  for (const r of shared) {
    byUid.set(r.instanceUid, r);
  }
  for (const r of finalDelta) {
    byUid.set(r.instanceUid, r);
  }
  return { merged: [...byUid.values()], appliedDelta: true };
}

function resolveTemplateClosure(
  seedTemplates: readonly string[],
  templateById: ReadonlyMap<string, SitecoreTemplateSpec>,
): SitecoreTemplateSpec[] {
  const visited = new Set<string>();
  const queue = [...seedTemplates];
  const result: SitecoreTemplateSpec[] = [];

  while (queue.length > 0) {
    const tid = queue.shift()!;
    if (visited.has(tid)) continue;
    visited.add(tid);
    const tpl = templateById.get(tid);
    if (!tpl) continue;
    result.push(tpl);
    for (const baseId of tpl.baseTemplateIds) queue.push(baseId);
    for (const mixinId of tpl.mixinTemplateIds) queue.push(mixinId);
  }

  return result.sort((a, b) => compareUtf16(a.templateId, b.templateId));
}

export interface TranslatedChunkBuildOptions {
  adapterId: string;
  irVersion?: string;
  config: SitecoreAdapterConfig;
  scope: ScopeFilter;
  ts: TimestampUTC;
}

/**
 * Deterministically translates a SitecoreSourceCorpus into one or more self-contained,
 * referentially closed S10 IRBundles partitioned according to `scope.max_items_per_chunk`.
 */
export function translateSitecoreCorpusToBundles(
  corpus: SitecoreSourceCorpus,
  options: TranslatedChunkBuildOptions,
): IRBundle[] {
  const { adapterId, config, scope, ts } = options;
  const irVersion = options.irVersion ?? '1.0.0';
  const includeDomains = new Set<IRDomainKind>(
    scope.include_domains.length > 0
      ? scope.include_domains
      : [
          'schemas_content',
          'compositions',
          'experience_policies',
          'workflows',
          'routes',
          'assets',
          'identity_policies',
          'side_effects',
        ],
  );

  const templateById = new Map(corpus.templates.map((t) => [t.templateId, t]));
  const schemaIdMap = new Map<string, IRNodeId>();
  for (const tpl of corpus.templates) {
    schemaIdMap.set(tpl.templateId, makeSitecoreIrNodeId('schemas_content', `tpl:${tpl.templateId}`));
  }

  const itemIdMap = new Map<string, IRNodeId>();
  for (const item of corpus.items) {
    itemIdMap.set(item.itemId, makeSitecoreIrNodeId('schemas_content', `item:${item.itemId}`));
  }

  const compNodeIdMap = new Map<string, IRNodeId>();
  for (const layout of corpus.layouts) {
    for (const r of [...layout.sharedRenderings, ...layout.finalLayoutDeltaRenderings]) {
      compNodeIdMap.set(
        r.instanceUid,
        makeSitecoreIrNodeId('compositions', `rendering:${layout.itemId}:${r.instanceUid}`),
      );
    }
  }

  const policyIdMap = new Map<string, IRNodeId>();
  for (const rs of corpus.ruleSets) {
    policyIdMap.set(rs.ruleSetId, makeSitecoreIrNodeId('experience_policies', `ruleset:${rs.ruleSetId}`));
  }

  const roleIdMap = new Map<string, IRNodeId>();
  for (const role of corpus.securityRoles) {
    roleIdMap.set(role.roleId, makeSitecoreIrNodeId('identity_policies', `role:${role.roleId}`));
  }

  const wfIdMap = new Map<string, IRNodeId>();
  const wfStateIdMap = new Map<string, IRNodeId>();
  for (const wf of corpus.workflows) {
    wfIdMap.set(wf.workflowId, makeSitecoreIrNodeId('workflows', `wf:${wf.workflowId}`));
    for (const st of wf.states) {
      wfStateIdMap.set(st.stateId, makeSitecoreIrNodeId('workflows', `state:${wf.workflowId}:${st.stateId}`));
    }
  }

  // Filter items by scope.modified_after and scope.path_prefixes if applicable
  const sortedItems = [...corpus.items]
    .filter((item) => {
      if (scope.modified_after !== null) {
        const updatedMs = Date.parse(item.updatedIso);
        if (Number.isFinite(updatedMs) && updatedMs < scope.modified_after.epoch_ms) {
          return false;
        }
      }
      if (scope.path_prefixes.length > 0 && !scope.path_prefixes.includes('/')) {
        return scope.path_prefixes.some((p) => item.canonicalSlug.startsWith(p));
      }
      return true;
    })
    .sort((a, b) => {
      const pgA = a.partitionGroup ?? 0;
      const pgB = b.partitionGroup ?? 0;
      if (pgA !== pgB) return pgA - pgB;
      return compareUtf16(a.itemId, b.itemId);
    });

  const effectiveItems = sortedItems.length > 0 ? sortedItems : [...corpus.items];
  const chunkLimit = Math.max(1, scope.max_items_per_chunk);
  const itemBatches: SitecoreItemSpec[][] = [];

  if (effectiveItems.length === 0) {
    itemBatches.push([]);
  } else {
    for (let i = 0; i < effectiveItems.length; i += chunkLimit) {
      itemBatches.push(effectiveItems.slice(i, i + chunkLimit));
    }
  }

  return itemBatches.map((batchItems, batchIndex) => {
    const isPrimaryChunk = batchIndex === 0;
    const batchItemIds = new Set(batchItems.map((i) => i.itemId));
    const batchEntityIrIds = new Set(batchItems.map((i) => itemIdMap.get(i.itemId)!));
    const provenanceIndex: Record<string, SourceProvenance> = {};
    const danglingRefs: DanglingExternalRef[] = [];

    // 1. Schemas & Content
    const schemas: IRSchema[] = [];
    const entities: IREntity[] = [];
    const batchTemplates = resolveTemplateClosure(
      batchItems.map((i) => i.templateId),
      templateById,
    );

    if (includeDomains.has('schemas_content')) {
      for (const tpl of batchTemplates) {
        const schemaId = schemaIdMap.get(tpl.templateId)!;
        const sectionSummary: Record<string, string[]> = {};
        for (const f of tpl.fields) {
          if (!sectionSummary[f.sectionName]) sectionSummary[f.sectionName] = [];
          sectionSummary[f.sectionName]!.push(f.name);
        }

        const parentIds: IRNodeId[] = [];
        for (const pid of tpl.baseTemplateIds) {
          const mapped = schemaIdMap.get(pid);
          if (mapped) {
            parentIds.push(mapped);
          } else {
            const missingId = makeSitecoreIrNodeId('schemas_content', `missing-tpl:${pid}`);
            parentIds.push(missingId);
            danglingRefs.push({
              referencing_node_id: schemaId,
              referencing_field: 'inheritance_parent_ids',
              missing_target_id: missingId,
              source_locator_hint: `template-guid:${pid}`,
              severity: 'WARN',
            });
          }
        }

        const mixinIds: IRNodeId[] = [];
        for (const mid of tpl.mixinTemplateIds) {
          const mapped = schemaIdMap.get(mid);
          if (mapped) {
            mixinIds.push(mapped);
          } else {
            const missingId = makeSitecoreIrNodeId('schemas_content', `missing-mixin:${mid}`);
            mixinIds.push(missingId);
            danglingRefs.push({
              referencing_node_id: schemaId,
              referencing_field: 'composition_mixin_ids',
              missing_target_id: missingId,
              source_locator_hint: `mixin-guid:${mid}`,
              severity: 'WARN',
            });
          }
        }

        schemas.push({
          schema_id: schemaId,
          logical_name: tpl.logicalName,
          version: tpl.version,
          inheritance_parent_ids: parentIds.sort(compareUtf16),
          composition_mixin_ids: mixinIds.sort(compareUtf16),
          fields: tpl.fields.map(mapFieldSpec),
          unknown_fields: {
            template_sections: sectionSummary,
            has_standard_values: tpl.fields.some((f) => f.standardValue !== null),
          },
        });

        provenanceIndex[schemaId] = makeProvenance(
          `sitecore://${config.database_scope}${tpl.path}`,
          tpl.version,
          ts,
          corpus,
          [`template_guid=${tpl.templateId}`],
        );
      }

      for (const item of batchItems) {
        const entityId = itemIdMap.get(item.itemId)!;
        const schemaId =
          schemaIdMap.get(item.templateId) ??
          makeSitecoreIrNodeId('schemas_content', `missing-tpl:${item.templateId}`);
        if (!schemaIdMap.has(item.templateId)) {
          danglingRefs.push({
            referencing_node_id: entityId,
            referencing_field: 'schema_id',
            missing_target_id: schemaId,
            source_locator_hint: `template-guid:${item.templateId}`,
            severity: 'WARN',
          });
        }

        let parentEntityId: IRNodeId | null = null;
        if (item.parentItemId !== null) {
          if (batchItemIds.has(item.parentItemId)) {
            parentEntityId = itemIdMap.get(item.parentItemId)!;
          } else {
            const missingParentId =
              itemIdMap.get(item.parentItemId) ??
              makeSitecoreIrNodeId('schemas_content', `item:${item.parentItemId}`);
            parentEntityId = missingParentId;
            danglingRefs.push({
              referencing_node_id: entityId,
              referencing_field: 'parent_entity_id',
              missing_target_id: missingParentId,
              source_locator_hint: `parent-item-guid:${item.parentItemId}`,
              severity: 'WARN',
            });
          }
        }

        const localizedFields: Record<string, Record<string, IRCanonicalValue>> = {};
        for (const [loc, vals] of Object.entries(item.localizedFields)) {
          if (scope.locales.length === 0 || scope.locales.includes(loc) || item.isFallbackShared) {
            localizedFields[loc] = vals;
          }
        }
        if (Object.keys(localizedFields).length === 0 && item.localizedFields[item.locale]) {
          localizedFields[item.locale] = item.localizedFields[item.locale]!;
        }

        const lifecycleRef =
          (item.workflowStateId && wfStateIdMap.get(item.workflowStateId)) ?? 'published';

        entities.push({
          entity_id: entityId,
          schema_id: schemaId,
          canonical_slug: item.canonicalSlug,
          version_id: `v${item.version}`,
          lifecycle_state_ref: lifecycleRef,
          is_fallback_shared: item.isFallbackShared,
          localized_fields: localizedFields,
          shared_fields: item.sharedFields,
          parent_entity_id: parentEntityId,
          unknown_fields: {
            sort_order: item.sortOrder,
            insert_option_count: item.insertOptionTemplateIds.length,
          },
        });

        provenanceIndex[entityId] = makeProvenance(
          `sitecore://${config.database_scope}${item.path}`,
          item.revisionId,
          ts,
          corpus,
          [`item_guid=${item.itemId}`, `topology=${config.topology_mode}`],
        );
      }
    }

    // 2. Layout Composition (`compositions`) & 3. Personalization (`experience_policies`)
    const compositions: IRCompositionTree[] = [];
    const experiencePolicies: IRExperiencePolicy[] = [];
    const batchLayouts = corpus.layouts.filter((l) => batchItemIds.has(l.itemId));
    const referencedRuleSetIds = new Set<string>();

    if (includeDomains.has('compositions')) {
      for (const layout of batchLayouts) {
        const treeId = makeSitecoreIrNodeId('compositions', `tree:${layout.layoutId}`);
        const targetEntityId = itemIdMap.get(layout.itemId)!;
        const { merged, appliedDelta } = mergeLayoutRenderings(
          layout.sharedRenderings,
          layout.finalLayoutDeltaRenderings,
          config.include_final_layout_delta,
        );

        const rootSlots: Record<string, IRCompositionNode[]> = {};
        for (const slotKey of layout.placeholderSettingsKeys) {
          rootSlots[slotKey] = [];
        }

        const sortedRenderings = [...merged].sort((a, b) => {
          const p = compareUtf16(a.placeholderKey, b.placeholderKey);
          if (p !== 0) return p;
          if (a.orderIndex !== b.orderIndex) return a.orderIndex - b.orderIndex;
          return compareUtf16(a.instanceUid, b.instanceUid);
        });

        for (const rendering of sortedRenderings) {
          const nodeId = compNodeIdMap.get(rendering.instanceUid)!;
          if (!rootSlots[rendering.placeholderKey]) {
            rootSlots[rendering.placeholderKey] = [];
          }

          const props: Record<string, IRTypedValue> = {};
          for (const [k, v] of Object.entries(rendering.parameters)) {
            props[k] = { value_type: v.valueType, value: v.value };
          }

          let purity: IRCompositionNode['purity'] = 'pure_data';
          let residual: OpaqueFragment | null = null;
          if (rendering.kind === 'razor_view') {
            purity = 'hybrid';
            residual = makeOpaqueFragment(
              'sitecore-razor-view',
              rendering.residualSourceCode ?? `@* ${rendering.componentName} *@`,
              rendering.extractedFreeVariables ?? [],
              rendering.sideEffectMarkers ?? [],
              0.65,
            );
          } else if (rendering.kind === 'mvc_controller') {
            purity = 'opaque_imperative';
            residual = makeOpaqueFragment(
              'sitecore-mvc-pipeline',
              rendering.residualSourceCode ?? `// MVC Controller ${rendering.componentName}`,
              rendering.extractedFreeVariables ?? [],
              rendering.sideEffectMarkers ?? ['mvc_pipeline'],
              0.2,
            );
          }

          const policyRef =
            includeDomains.has('experience_policies') &&
            rendering.personalizationRuleSetId &&
            policyIdMap.has(rendering.personalizationRuleSetId)
              ? policyIdMap.get(rendering.personalizationRuleSetId)!
              : null;
          if (policyRef && rendering.personalizationRuleSetId) {
            referencedRuleSetIds.add(rendering.personalizationRuleSetId);
          }

          const itemForLayout = batchItems.find((i) => i.itemId === layout.itemId);
          const propSchemaRef =
            includeDomains.has('schemas_content') && itemForLayout
              ? (schemaIdMap.get(itemForLayout.templateId) ?? null)
              : null;

          const dataBindings = rendering.dataBindings.map((db) => {
            let sourceEntityId: IRNodeId | null = null;
            if (db.sourceItemId !== null && includeDomains.has('schemas_content')) {
              if (batchItemIds.has(db.sourceItemId)) {
                sourceEntityId = itemIdMap.get(db.sourceItemId)!;
              } else {
                sourceEntityId =
                  itemIdMap.get(db.sourceItemId) ??
                  makeSitecoreIrNodeId('schemas_content', `item:${db.sourceItemId}`);
                danglingRefs.push({
                  referencing_node_id: nodeId,
                  referencing_field: 'data_bindings.source_entity_id',
                  missing_target_id: sourceEntityId,
                  source_locator_hint: `datasource-guid:${db.sourceItemId}`,
                  severity: 'WARN',
                });
              }
            }
            return {
              target_prop: db.targetProp,
              source_entity_id: sourceEntityId,
              source_field_path: db.sourceFieldPath,
              transform_expr: db.transformExpr,
            };
          });

          const compNode: IRCompositionNode = {
            node_id: nodeId,
            slot_name: rendering.placeholderKey,
            order_index: rendering.orderIndex,
            component_intent: {
              component_name: rendering.componentName,
              intent_category: rendering.intentCategory,
              prop_schema_ref: propSchemaRef,
            },
            props,
            data_bindings: dataBindings,
            purity,
            residual_template_ast_or_markup: residual,
            children: [],
            personalization_policy_ref: policyRef,
            unknown_fields: {
              rendering_kind: rendering.kind,
              rendering_instance_uid: rendering.instanceUid,
              rendering_definition_id: rendering.renderingId,
              applied_final_layout_delta: appliedDelta,
              placeholder_settings_keys: layout.placeholderSettingsKeys,
              caching_vary_by_data: rendering.caching.varyByData,
              caching_vary_by_user: rendering.caching.varyByUser,
            },
          };

          rootSlots[rendering.placeholderKey]!.push(compNode);
        }

        // Remove empty placeholder slots only if not declared; keep declared placeholder slots deterministic
        const normalizedSlots: Record<string, IRCompositionNode[]> = {};
        for (const slotName of Object.keys(rootSlots).sort(compareUtf16)) {
          normalizedSlots[slotName] = rootSlots[slotName]!;
        }

        let resolvedTargetEntityId = targetEntityId;
        if (!includeDomains.has('schemas_content')) {
          danglingRefs.push({
            referencing_node_id: treeId,
            referencing_field: 'target_entity_id',
            missing_target_id: resolvedTargetEntityId,
            source_locator_hint: `item-guid:${layout.itemId}`,
            severity: 'WARN',
          });
        }

        compositions.push({
          tree_id: treeId,
          target_entity_id: resolvedTargetEntityId,
          scope_locale: layout.locale,
          channel_hint: layout.channelHint,
          root_slots: normalizedSlots,
        });

        provenanceIndex[treeId] = makeProvenance(
          `sitecore://${config.database_scope}/layout/${layout.layoutId}`,
          appliedDelta ? 'final-layout-delta' : 'shared-layout',
          ts,
          corpus,
          [`layout_id=${layout.layoutId}`, `include_final_layout_delta=${String(config.include_final_layout_delta)}`],
        );
      }
    }

    if (includeDomains.has('experience_policies')) {
      const ruleSetsToEmit: SitecoreRuleSetSpec[] = corpus.ruleSets.filter((rs) => {
        if (referencedRuleSetIds.has(rs.ruleSetId)) return true;
        if (!includeDomains.has('compositions')) {
          return isPrimaryChunk;
        }
        return false;
      });

      for (const rs of ruleSetsToEmit) {
        const policyId = policyIdMap.get(rs.ruleSetId)!;
        const targetNodeId =
          compNodeIdMap.get(rs.targetRenderingUid) ??
          makeSitecoreIrNodeId('compositions', `rendering:${rs.targetRenderingUid}`);

        if (!includeDomains.has('compositions') || !compositions.some((t) =>
          Object.values(t.root_slots).some((nodes) => nodes.some((n) => n.node_id === targetNodeId)),
        )) {
          danglingRefs.push({
            referencing_node_id: policyId,
            referencing_field: 'target_scope.target_node_id',
            missing_target_id: targetNodeId,
            source_locator_hint: `rendering-uid:${rs.targetRenderingUid}`,
            severity: 'WARN',
          });
        }

        const defaultAction = translateRuleAction(rs.defaultAction, itemIdMap);
        const sortedRules = [...rs.rules].sort((a, b) => {
          if (a.priority !== b.priority) return a.priority - b.priority;
          return compareUtf16(a.ruleUid, b.ruleUid);
        });

        let tree: IRDecisionTree = {
          node_id: 'leaf-default',
          action: defaultAction,
          priority: 999999,
        };

        for (let i = sortedRules.length - 1; i >= 0; i--) {
          const rule = sortedRules[i]!;
          tree = {
            node_id: `branch-${i}`,
            predicate: translateRuleCondition(rule.condition, `${rs.ruleSetId}-${i}`),
            on_true: {
              node_id: `leaf-rule-${i}`,
              action: translateRuleAction(rule.action, itemIdMap),
              priority: rule.priority,
            },
            on_false: tree,
          };
        }

        experiencePolicies.push({
          policy_id: policyId,
          target_scope: {
            scope_kind: 'composition_node',
            target_node_id: targetNodeId,
            slot_name: rs.placeholderKey,
          },
          evaluation_mode: rs.evaluationMode,
          decision_tree: tree,
          default_action: defaultAction,
          unknown_fields: {
            rule_set_uid: rs.ruleSetId,
            rule_count: sortedRules.length,
          },
        });

        provenanceIndex[policyId] = makeProvenance(
          `sitecore://${config.database_scope}/rules/${rs.ruleSetId}`,
          'v1',
          ts,
          corpus,
          [`rule_set_guid=${rs.ruleSetId}`],
        );
      }
    }

    // 7. Identity & RBAC (`identity_policies`) — emitted on primary chunk
    const identityPolicies: IRIdentityPolicy[] = [];
    const emittedRoleIds = new Set<IRNodeId>();
    if (includeDomains.has('identity_policies') && isPrimaryChunk) {
      for (const role of corpus.securityRoles) {
        const policyId = roleIdMap.get(role.roleId)!;
        emittedRoleIds.add(policyId);
        // Sort deny rules before allow rules (INV-IR-009)
        const sortedAces = [...role.aces].sort((a, b) => {
          if (a.effect === b.effect) return compareUtf16(a.resourceSelector, b.resourceSelector);
          return a.effect === 'deny' ? -1 : 1;
        });

        identityPolicies.push({
          policy_id: policyId,
          subject_kind: role.subjectKind,
          external_role_name: role.canonicalRoleName,
          oidc_mapping: {
            issuer_hint: role.issuerHint,
            claim_key: role.claimKey,
            claim_values: [...role.claimValues],
            suggested_capability_class: role.capabilityClass,
          },
          abac_rules: sortedAces.map((ace, idx) => ({
            resource_selector: ace.resourceSelector,
            allowed_actions: [...ace.allowedActions],
            condition: ace.condition
              ? translateRuleCondition(ace.condition, `acl-${role.roleId}-${idx}`)
              : null,
            effect: ace.effect,
          })),
          privilege_scope_summary: role.privilegeSummary,
          unknown_fields: {
            domain_role_label: role.domainAndName,
          },
        });

        provenanceIndex[policyId] = makeProvenance(
          `sitecore://${config.database_scope}/security/roles/${role.canonicalRoleName}`,
          'v1',
          ts,
          corpus,
          [`role_guid=${role.roleId}`],
        );
      }
    }

    // 4. Workflows (`workflows`) — emitted on primary chunk
    const workflows: IRWorkflow[] = [];
    if (includeDomains.has('workflows') && isPrimaryChunk) {
      for (const wf of corpus.workflows) {
        const wfId = wfIdMap.get(wf.workflowId)!;
        const initialState = wf.states.find((s) => s.isInitial) ?? wf.states[0];
        if (!initialState) continue;

        const initialStateId = wfStateIdMap.get(initialState.stateId)!;
        const transitions = wf.commands.map((cmd) => {
          const transitionId = makeSitecoreIrNodeId('workflows', `cmd:${wf.workflowId}:${cmd.commandId}`);
          const allowedRoleIds: IRNodeId[] = [];
          for (const rid of cmd.allowedRoleIds) {
            const mappedRole = roleIdMap.get(rid);
            if (mappedRole && emittedRoleIds.has(mappedRole)) {
              allowedRoleIds.push(mappedRole);
            } else if (mappedRole) {
              allowedRoleIds.push(mappedRole);
              danglingRefs.push({
                referencing_node_id: transitionId,
                referencing_field: 'allowed_role_ids',
                missing_target_id: mappedRole,
                source_locator_hint: `role-guid:${rid}`,
                severity: 'WARN',
              });
            }
          }
          return {
            transition_id: transitionId,
            from_state_id: wfStateIdMap.get(cmd.fromStateId)!,
            to_state_id: wfStateIdMap.get(cmd.toStateId)!,
            trigger_name: cmd.name,
            allowed_role_ids: allowedRoleIds,
            guard_predicates: [],
            side_effect_refs: [],
            requires_comment: cmd.requiresComment,
          };
        });

        const inFlight = wf.inFlightItems
          .filter((inst) => batchItemIds.has(inst.itemId) || !includeDomains.has('schemas_content'))
          .map((inst) => {
            const targetEntityId =
              itemIdMap.get(inst.itemId) ??
              makeSitecoreIrNodeId('schemas_content', `item:${inst.itemId}`);
            if (!batchEntityIrIds.has(targetEntityId) || !includeDomains.has('schemas_content')) {
              danglingRefs.push({
                referencing_node_id: wfId,
                referencing_field: 'in_flight_instances.target_entity_id',
                missing_target_id: targetEntityId,
                source_locator_hint: `item-guid:${inst.itemId}`,
                severity: 'WARN',
              });
            }
            return {
              instance_id: inst.instanceId,
              target_entity_id: targetEntityId,
              entity_revision: inst.revisionId,
              current_state_id: wfStateIdMap.get(inst.currentStateId)!,
              entered_at: {
                iso8601_utc: inst.enteredIso,
                epoch_ms: Date.parse(inst.enteredIso),
              },
              assigned_principal_refs: [...inst.assignedPrincipals],
              pending_approvals: inst.pendingApprovals,
              payload_digest: makeBlobDigest(inst.payloadSeed),
            };
          });

        workflows.push({
          workflow_id: wfId,
          name: wf.name,
          initial_state_id: initialStateId,
          states: wf.states.map((st) => ({
            state_id: wfStateIdMap.get(st.stateId)!,
            name: st.name,
            is_terminal: st.isFinal,
            is_published_equivalent: st.isFinal,
            auto_actions: [...st.autoActionIds],
          })),
          transitions,
          in_flight_instances: inFlight,
          unknown_fields: {
            workflow_guid: wf.workflowId,
          },
        });

        provenanceIndex[wfId] = makeProvenance(
          `sitecore://${config.database_scope}/system/Workflows/${wf.name}`,
          'v1',
          ts,
          corpus,
          [`workflow_guid=${wf.workflowId}`],
        );
      }
    }

    // 5. Routing & URLs (`routes`)
    const routeTableId = makeSitecoreIrNodeId('routes', `table:${config.database_scope}:chunk-${batchIndex}`);
    const hostBindings: IRHostBinding[] = [];
    const routeEntries: IRRouteEntry[] = [];

    if (includeDomains.has('routes')) {
      const primarySite = corpus.siteGroupings[0];
      const defaultHost = primarySite?.hostPattern ?? 'www.example.com';
      const defaultScheme = primarySite?.scheme ?? 'https';

      if (isPrimaryChunk) {
        for (const sg of corpus.siteGroupings) {
          const rootEntityId = itemIdMap.get(sg.rootItemId) ?? null;
          if (rootEntityId && (!batchEntityIrIds.has(rootEntityId) || !includeDomains.has('schemas_content'))) {
            danglingRefs.push({
              referencing_node_id: routeTableId,
              referencing_field: 'host_bindings.root_entity_id',
              missing_target_id: rootEntityId,
              source_locator_hint: `site-root-item:${sg.rootItemId}`,
              severity: 'WARN',
            });
          }
          hostBindings.push({
            host_pattern: sg.hostPattern,
            scheme: sg.scheme,
            port: sg.port,
            default_locale: sg.defaultLocale,
            root_entity_id: rootEntityId,
            site_key: sg.siteKey,
          });
        }

        // Aliases rank above dynamic item paths (precedence_rank: 0)
        for (const alias of corpus.aliases) {
          const targetEntityId = itemIdMap.get(alias.targetItemId) ?? null;
          if (targetEntityId && (!batchEntityIrIds.has(targetEntityId) || !includeDomains.has('schemas_content'))) {
            const aliasRouteId = makeSitecoreIrNodeId('routes', `alias:${alias.aliasId}`);
            danglingRefs.push({
              referencing_node_id: aliasRouteId,
              referencing_field: 'target_entity_id',
              missing_target_id: targetEntityId,
              source_locator_hint: `alias-target:${alias.targetItemId}`,
              severity: 'WARN',
            });
          }
          routeEntries.push({
            route_id: makeSitecoreIrNodeId('routes', `alias:${alias.aliasId}`),
            host_pattern: alias.hostPattern,
            path_pattern: alias.aliasPath,
            query_matchers: {},
            locale: alias.locale,
            precedence_rank: 0,
            specificity_tuple: computeSpecificityTuple(alias.aliasPath),
            disposition: 'Serve200',
            target_entity_id: targetEntityId,
            redirect_target_url: null,
            status_code: 200,
            canonical_url: alias.canonicalUrl,
            hreflang_alternates: { [alias.locale]: alias.canonicalUrl },
            preserve_query_string: false,
          });
        }

        // Redirect Maps
        for (const redir of corpus.redirectMaps) {
          routeEntries.push({
            route_id: makeSitecoreIrNodeId('routes', `redirect:${redir.redirectId}`),
            host_pattern: redir.hostPattern,
            path_pattern: redir.sourcePath,
            query_matchers: {},
            locale: redir.locale,
            precedence_rank: 20,
            specificity_tuple: computeSpecificityTuple(redir.sourcePath),
            disposition: 'Redirect3xx',
            target_entity_id: null,
            redirect_target_url: redir.targetUrl,
            status_code: redir.statusCode,
            canonical_url: null,
            hreflang_alternates: {},
            preserve_query_string: redir.preserveQueryString,
          });
        }
      }

      // Item routes for items in this chunk
      for (const item of batchItems) {
        const entityId = itemIdMap.get(item.itemId)!;
        const routeId = makeSitecoreIrNodeId('routes', `item-route:${item.itemId}`);
        if (!includeDomains.has('schemas_content')) {
          danglingRefs.push({
            referencing_node_id: routeId,
            referencing_field: 'target_entity_id',
            missing_target_id: entityId,
            source_locator_hint: `item-guid:${item.itemId}`,
            severity: 'WARN',
          });
        }
        const canonicalUrl = `${defaultScheme}://${defaultHost}${item.canonicalSlug}`;
        routeEntries.push({
          route_id: routeId,
          host_pattern: defaultHost,
          path_pattern: item.canonicalSlug,
          query_matchers: {},
          locale: item.locale,
          precedence_rank: 10,
          specificity_tuple: computeSpecificityTuple(item.canonicalSlug),
          disposition: 'Serve200',
          target_entity_id: entityId,
          redirect_target_url: null,
          status_code: 200,
          canonical_url: canonicalUrl,
          hreflang_alternates: { [item.locale]: canonicalUrl },
          preserve_query_string: false,
        });
      }

      routeEntries.sort(compareRouteEntries);
    }

    const routes: IRRouteTable = {
      table_id: routeTableId,
      host_bindings: hostBindings,
      entries: routeEntries,
      unknown_fields: {
        site_groupings_meta: corpus.siteGroupings.map((sg) => ({
          site_key: sg.siteKey,
          virtual_folder: sg.virtualFolder,
          language_embedding: sg.languageEmbedding,
        })),
      },
    };
    provenanceIndex[routeTableId] = makeProvenance(
      `sitecore://${config.database_scope}/system/Sites`,
      'v1',
      ts,
      corpus,
      [`chunk=${batchIndex}`],
    );

    // 6. Media & Assets (`assets`)
    const assets: IRAsset[] = [];
    if (includeDomains.has('assets')) {
      const batchAssets: SitecoreMediaAssetSpec[] = corpus.mediaAssets.filter((asset) => {
        if (itemBatches.length === 1) return true;
        if (asset.partitionGroup !== undefined) {
          return batchItems.some((item) => (item.partitionGroup ?? 0) === asset.partitionGroup);
        }
        return asset.usageRefs.some((u) => batchItemIds.has(u.referencingItemId)) || isPrimaryChunk;
      });

      for (const media of batchAssets) {
        const assetId = makeSitecoreIrNodeId('assets', `media:${media.mediaId}`);
        const rawBytes = textEncoder.encode(media.rawContent);
        const contentDigest = computeDomainDigest('sha2-256', 'ir-blob', rawBytes);

        const usageEdges = media.usageRefs.map((u) => {
          const sourceNodeId =
            itemIdMap.get(u.referencingItemId) ??
            makeSitecoreIrNodeId('schemas_content', `item:${u.referencingItemId}`);
          if (!batchEntityIrIds.has(sourceNodeId) || !includeDomains.has('schemas_content')) {
            danglingRefs.push({
              referencing_node_id: assetId,
              referencing_field: 'usage_edges.source_node_id',
              missing_target_id: sourceNodeId,
              source_locator_hint: `media-usage-item:${u.referencingItemId}`,
              severity: 'WARN',
            });
          }
          return {
            source_node_id: sourceNodeId,
            field_path: u.fieldPath,
            crop_preset: u.cropPreset,
          };
        });

        const localizedMetadata: IRAsset['localized_metadata'] = {};
        for (const [loc, meta] of Object.entries(media.localizedMeta)) {
          localizedMetadata[loc] = {
            alt_text: meta.altText,
            title: meta.title,
            caption: meta.caption,
            copyright: meta.copyright,
          };
        }

        assets.push({
          asset_id: assetId,
          sha256_hex: contentDigest.digest_hex,
          phash_hex: media.phashHex,
          byte_length: rawBytes.byteLength,
          mime_type: media.mimeType,
          filename: media.filename,
          width_px: media.widthPx,
          height_px: media.heightPx,
          duration_ms: media.durationMs,
          focal_rect: media.focalRect,
          localized_metadata: localizedMetadata,
          content_blob_ref: {
            blob_id: `blob-${contentDigest.digest_hex.slice(0, 16)}`,
            content_digest: contentDigest,
            byte_length: rawBytes.byteLength,
            media_type: media.mimeType,
            storage_scheme: 'cas-blob',
          },
          usage_edges: usageEdges,
          unknown_fields: {
            media_library_item_guid: media.mediaId,
          },
        });

        provenanceIndex[assetId] = makeProvenance(
          `sitecore://${config.database_scope}${media.sitecorePath}`,
          'v1',
          ts,
          corpus,
          [`media_guid=${media.mediaId}`],
        );
      }
    }

    // 8. Behavioral Side-Effects (`side_effects`) — emitted on primary chunk
    const sideEffects: IRSideEffect[] = [];
    if (includeDomains.has('side_effects') && isPrimaryChunk) {
      for (const form of corpus.forms) {
        const effectId = makeSitecoreIrNodeId('side_effects', `form:${form.formId}`);
        const hasCustomAction = form.customSubmitActionSource !== null;
        sideEffects.push({
          effect_id: effectId,
          kind: 'form_submission',
          name: form.name,
          trigger_binding: 'on_form_submit',
          endpoint_descriptor: {
            method: 'POST',
            target_url_or_path: form.submitPath,
            auth_mode: 'anonymous_dry_run',
          },
          search_schema: null,
          form_schema: {
            form_id: form.formId,
            fields: form.fields.map(mapFieldSpec),
            validation_rules: form.validationRules.map((vr) => ({
              predicate_kind: vr.predicateKind,
              expression: vr.expression,
              error_message: vr.errorMessage,
            })),
            submit_actions: [...form.submitActions],
            anti_spam_kind: form.antiSpamKind,
          },
          pii_classification: form.piiClassification,
          idempotency_hint: hasCustomAction ? 'non_probing' : 'read_only_probe',
          quarantined_opaque: hasCustomAction
            ? makeOpaqueFragment(
                'sitecore-submit-action',
                form.customSubmitActionSource!,
                [],
                ['custom_submit_action'],
                0.2,
              )
            : null,
          unknown_fields: {
            form_item_guid: form.formId,
          },
        });

        provenanceIndex[effectId] = makeProvenance(
          `sitecore://${config.database_scope}/Forms/${form.name}`,
          'v1',
          ts,
          corpus,
          [`form_guid=${form.formId}`],
        );
      }

      for (const idxSpec of corpus.searchIndexes) {
        const effectId = makeSitecoreIrNodeId('side_effects', `search:${idxSpec.indexId}`);
        const hasComputed = idxSpec.computedFieldSource !== null;
        sideEffects.push({
          effect_id: effectId,
          kind: 'search_index',
          name: idxSpec.name,
          trigger_binding: 'on_search_query',
          endpoint_descriptor: {
            method: 'GET',
            target_url_or_path: idxSpec.endpointPath,
            auth_mode: 'public_readonly',
          },
          search_schema: {
            index_name: idxSpec.name,
            analyzer_kind: idxSpec.analyzerKind,
            tokenized_fields: [...idxSpec.tokenizedFields],
            facet_fields: [...idxSpec.facetFields],
            boost_weights: { ...idxSpec.boostWeights },
            synonym_sets: { ...idxSpec.synonymSets },
          },
          form_schema: null,
          pii_classification: 'none',
          idempotency_hint: hasComputed ? 'non_probing' : 'read_only_probe',
          quarantined_opaque: hasComputed
            ? makeOpaqueFragment(
                'sitecore-computed-field',
                idxSpec.computedFieldSource!,
                [],
                ['computed_index_field'],
                0.3,
              )
            : null,
          unknown_fields: {
            search_index_id: idxSpec.indexId,
          },
        });

        provenanceIndex[effectId] = makeProvenance(
          `sitecore://${config.database_scope}/Search/${idxSpec.name}`,
          'v1',
          ts,
          corpus,
          [`index_id=${idxSpec.indexId}`],
        );
      }

      for (const hook of corpus.webhooks) {
        const effectId = makeSitecoreIrNodeId('side_effects', `webhook:${hook.webhookId}`);
        sideEffects.push({
          effect_id: effectId,
          kind: 'webhook',
          name: hook.name,
          trigger_binding: hook.triggerBinding,
          endpoint_descriptor: {
            method: hook.method,
            target_url_or_path: hook.targetUrl,
            auth_mode: hook.authMode,
          },
          search_schema: null,
          form_schema: null,
          pii_classification: hook.piiClassification,
          idempotency_hint: 'non_probing',
          quarantined_opaque: hook.rawHandlerSource
            ? makeOpaqueFragment(
                'sitecore-eventqueue-webhook',
                hook.rawHandlerSource,
                [],
                ['event_queue_emit'],
                0.2,
              )
            : null,
          unknown_fields: {
            webhook_guid: hook.webhookId,
          },
        });

        provenanceIndex[effectId] = makeProvenance(
          `sitecore://${config.database_scope}/Webhooks/${hook.name}`,
          'v1',
          ts,
          corpus,
          [`webhook_guid=${hook.webhookId}`],
        );
      }
    }

    // Explicit broken/missing source refs declared by corpus
    for (const d of corpus.danglingSourceRefs) {
      const referencingId =
        itemIdMap.get(d.referencingSourceId) ??
        schemaIdMap.get(d.referencingSourceId) ??
        makeSitecoreIrNodeId('assets', `media:${d.referencingSourceId}`);
      if (provenanceIndex[referencingId]) {
        danglingRefs.push({
          referencing_node_id: referencingId,
          referencing_field: d.referencingField,
          missing_target_id: makeSitecoreIrNodeId('assets', `missing:${d.missingTargetGuid}`),
          source_locator_hint: d.sourceLocatorHint,
          severity: d.severity,
        });
      }
    }

    const partialWithoutHash: IRBundle = {
      bundle_hash: { alg: 'blake3-256', domain: 'ir-bundle', digest_hex: '0'.repeat(64) },
      ir_version: irVersion,
      adapter_id: adapterId,
      snapshot_epoch: ts,
      fidelity_tier: corpus.fidelityTier,
      schemas,
      entities,
      compositions,
      experience_policies: experiencePolicies,
      workflows,
      routes,
      assets,
      identity_policies: identityPolicies,
      side_effects: sideEffects,
      provenance_index: provenanceIndex,
      dangling_refs: danglingRefs,
      unknown_extensions: {
        topology_mode: config.topology_mode,
        database_scope: config.database_scope,
        include_final_layout_delta: config.include_final_layout_delta,
        source_system_version: corpus.sourceSystemVersion,
      },
    };

    const computedHash = ComputeIRBundleHash({ alg: 'blake3-256', bundle: partialWithoutHash });
    return {
      ...partialWithoutHash,
      bundle_hash: computedHash,
    };
  });
}

export function translateSitecoreDeltaEvents(
  corpus: SitecoreSourceCorpus,
  rawEvents: readonly SitecoreDeltaEventSpec[],
  adapterId: string,
  sinceSequence: number,
  maxEvents: number,
  ts: TimestampUTC,
): IRDeltaEvent[] {
  const limit = Math.max(0, maxEvents);
  const sliced = rawEvents.slice(0, limit);

  return sliced.map((evt, index) => {
    const seqNum = sinceSequence + index + 1;
    const domainSlug = evt.domain;
    const targetNodeId = makeSitecoreIrNodeId(
      domainSlug,
      evt.domain === 'schemas_content' ? `item:${evt.targetSourceId}` : `node:${evt.targetSourceId}`,
    );
    const cursor = `cursor:${adapterId}:delta:${seqNum}:${evt.eventKey}`;
    const cpDigest = computeDomainDigest(
      'blake3-256',
      'ir-blob',
      canonicalizeCborV1({ cursor, seq: seqNum, revision: evt.revisionId }),
    );
    const occurredMs = Date.parse(evt.occurredIso);
    const occurredAt: TimestampUTC = Number.isFinite(occurredMs)
      ? { iso8601_utc: evt.occurredIso, epoch_ms: occurredMs }
      : ts;

    return {
      event_id: `evt-${adapterId}-${seqNum}`,
      sequence_num: seqNum,
      event_kind: evt.eventKind,
      occurred_at: occurredAt,
      domain: evt.domain,
      target_node_id: targetNodeId,
      updated_fragment_json: evt.updatedFragmentJson,
      provenance: makeProvenance(evt.sourceLocator, evt.revisionId, occurredAt, corpus, [
        `source_id=${evt.targetSourceId}`,
      ]),
      checkpoint_cursor: cursor,
      checkpoint_digest: cpDigest,
    };
  });
}

export function buildSitecoreBehavioralTraceBundle(
  corpus: SitecoreSourceCorpus,
  config: SitecoreAdapterConfig,
  probes: RouteProbeSet,
  ts: TimestampUTC,
): IRBehavioralTraceBundle {
  const baseUrl = config.connection.base_endpoint.replace(/\/$/, '');
  const traces: Record<string, BehavioralTraceEntry> = {};

  const routeSpecs =
    probes.routes.length > 0
      ? probes.routes
      : [{ path: '/home', query: '', locales: ['en-US'] }];

  const personas =
    probes.persona_profiles.length > 0
      ? probes.persona_profiles
      : [{ persona_id: 'anonymous', headers: {}, geo_country: null }];

  const viewports =
    probes.viewport_profiles.length > 0 ? probes.viewport_profiles : ['desktop_1440'];

  for (const route of routeSpecs) {
    const locale = route.locales[0] ?? 'en-US';
    const persona = personas[0]!;
    const viewport = viewports[0]!;
    const key = `GET:${route.path}:${route.query}:${persona.persona_id}:${locale}:${viewport}`;

    const recorded = corpus.routeResponses?.[route.path];
    const title = recorded?.title ?? `Page ${route.path}`;
    const headings = recorded?.headingsOutline ?? [title];
    const domHtml = `<html><head><title>${title}</title></head><body><main><h1>${headings[0] ?? title}</h1></main></body></html>`;
    const domDigest = makeBlobDigest(domHtml);

    const searchProbesSummary = probes.synthetic_search_probes.map((sp) => ({
      effect_id: sp.effect_id,
      probe_kind: 'search_readonly',
      input_digest: makeBlobDigest(JSON.stringify({ q: sp.query_text, top_k: sp.top_k })),
      response_status: 200,
      response_digest: makeBlobDigest(`search-ok:${sp.query_text}`),
      non_mutating_verified: true,
      latency_ms: 2,
    }));

    const formProbesSummary = probes.synthetic_form_probes.map((fp) => ({
      effect_id: fp.effect_id,
      probe_kind: 'form_dry_run',
      input_digest: makeBlobDigest(JSON.stringify(fp.sample_payload)),
      response_status: 200,
      response_digest: makeBlobDigest(`form-dry-run-ok:${fp.endpoint_path}`),
      non_mutating_verified: true,
      latency_ms: 3,
    }));

    const canonicalUrl = `${baseUrl}${route.path}`;

    traces[key] = {
      request: {
        method: 'GET',
        url: canonicalUrl + (route.query ? `?${route.query}` : ''),
        sanitized_headers: {
          accept: 'text/html',
          'accept-language': locale,
          ...persona.headers,
        },
        body_digest: null,
      },
      status: recorded?.status ?? 200,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'x-objectcore-readonly': 'true',
      },
      redirect_chain: recorded?.redirectChain ?? [],
      rendered_dom_digest: domDigest,
      rendered_dom_snapshot: {
        blob_id: `dom-${domDigest.digest_hex.slice(0, 16)}`,
        content_digest: domDigest,
        byte_length: domHtml.length,
        media_type: 'text/html',
        storage_scheme: 'cas-blob',
      },
      semantic_extract: {
        title,
        meta_description: recorded?.metaDescription ?? null,
        canonical_url: canonicalUrl,
        hreflang_links: { [locale]: canonicalUrl },
        headings_outline: headings,
        json_ld_blocks: [],
        aria_landmarks: recorded?.ariaLandmarks ?? ['main'],
        internal_links: recorded?.internalLinks ?? [],
      },
      persona_matrix_outcomes: personas.map((p) => {
        const variantSeed = `${route.path}:${p.persona_id}:${p.geo_country ?? 'global'}`;
        return {
          persona_id: p.persona_id,
          matched_policy_id: null,
          observed_variant_digest: makeBlobDigest(variantSeed),
          vary_headers: ['Accept-Language', 'X-Geo-Country'],
        };
      }),
      synthetic_probe_results: [...formProbesSummary, ...searchProbesSummary],
      probe_error: null,
    };
  }

  const partialBundle: IRBehavioralTraceBundle = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-trace', digest_hex: '0'.repeat(64) },
    ir_version: '1.0.0',
    captured_at: ts,
    source_base_url: config.connection.base_endpoint,
    traces,
    unknown_extensions: {
      topology_mode: config.topology_mode,
      database_scope: config.database_scope,
    },
  };

  return {
    ...partialBundle,
    bundle_hash: ComputeBehavioralTraceHash(partialBundle),
  };
}
