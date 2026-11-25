import {
  ComputeIRBundleHash,
  canonicalizeCborV1,
  compareRouteEntries,
  computeDomainDigest,
} from '@objectcore/canonical-ir';
import type {
  AdapterWarning,
  DanglingExternalRef,
  ExperienceAction,
  IRAsset,
  IRBundle,
  IRCompositionNode,
  IRCompositionTree,
  IRDigest,
  IRDomainKind,
  IREntity,
  IRExperiencePolicy,
  IRFieldSpec,
  IRFieldType,
  IRFidelityTier,
  IRHostBinding,
  IRIdentityPolicy,
  IRInFlightWorkflowSnapshot,
  IRNodeId,
  IRPredicate,
  IRRouteEntry,
  IRRouteTable,
  IRSchema,
  IRSideEffect,
  IRWorkflow,
  IRWorkflowState,
  IRWorkflowTransition,
  OpaqueFragment,
  RouteSpecificityTuple,
  ScopeFilter,
  SourceProvenance,
  TimestampUTC,
} from '@objectcore/ir-contracts';
import type { OptimizelyAdapterConfig, OptimizelyCloudEdition } from '@objectcore/protocol-contracts';
import type {
  OptimizelyContentAreaBlock,
  OptimizelyContentItem,
  OptimizelyContentType,
  OptimizelyMediaItem,
  OptimizelyPropertyDefinition,
  OptimizelySourceDataset,
  OptimizelyVersionStatus,
  OptimizelyVisitorGroup,
  OptimizelyVisitorGroupCriterion,
  PartitionedOptimizelyChunk,
} from './types.js';

const TEXT_ENCODER = new TextEncoder();

export function makeNodeId(domainSlug: IRDomainKind, seed: string): IRNodeId {
  const digest = computeDomainDigest(
    'blake3-256',
    'ir-blob',
    TEXT_ENCODER.encode(`optimizely:${domainSlug}:${seed}`),
  );
  return `oc:ir:${domainSlug}:${digest.digest_hex.slice(0, 32)}`;
}

export function makeBlobDigest(content: string, alg: 'blake3-256' | 'sha2-256' = 'sha2-256'): IRDigest {
  return computeDomainDigest(alg, 'ir-blob', TEXT_ENCODER.encode(content));
}

export function editionToSourceSystemKind(edition: OptimizelyCloudEdition): string {
  switch (edition) {
    case 'PAAS_CMS_12':
      return 'optimizely-cms-12';
    case 'SAAS_VISUAL_BUILDER_GRAPH':
      return 'optimizely-saas-graph';
    case 'COMMERCE_CLOUD':
      return 'optimizely-commerce-cloud';
  }
}

export function editionToFidelityTier(edition: OptimizelyCloudEdition): IRFidelityTier {
  switch (edition) {
    case 'PAAS_CMS_12':
    case 'COMMERCE_CLOUD':
      return 'full_ast';
    case 'SAAS_VISUAL_BUILDER_GRAPH':
      return 'api_projection';
  }
}

function mapPropertyType(prop: OptimizelyPropertyDefinition): IRFieldType {
  const primitiveMap: Record<OptimizelyPropertyDefinition['dataType'], string> = {
    string: 'string',
    xhtml: 'rich_text',
    number: 'number',
    boolean: 'boolean',
    content_ref: 'reference',
    url: 'uri',
    select_one: 'string',
  };
  const base: IRFieldType = { kind: 'Primitive', primitive: primitiveMap[prop.dataType] };
  if (prop.validations.length === 0) {
    return base;
  }
  return {
    kind: 'Refinement',
    base,
    predicates: prop.validations.map((v) => ({
      predicate_kind: v.kind,
      expression: v.expression,
      error_message: v.errorMessage,
    })),
  };
}

function mapFieldSpec(prop: OptimizelyPropertyDefinition): IRFieldSpec {
  return {
    field_name: prop.name,
    field_type: mapPropertyType(prop),
    required: prop.required,
    localized: prop.cultureSpecific,
    shared_across_versions: !prop.cultureSpecific,
    default_value: prop.defaultValue,
    deprecation_note: null,
  };
}

function computePathSpecificity(pathPattern: string): RouteSpecificityTuple {
  const segs = pathPattern.split('/').filter((s) => s.length > 0);
  let exact = 0;
  let param = 0;
  let wildcard = 0;
  for (const seg of segs) {
    if (seg.includes('*')) wildcard += 1;
    else if (seg.startsWith(':') || (seg.startsWith('{') && seg.endsWith('}'))) param += 1;
    else exact += 1;
  }
  return { exact_literal_segs: exact, param_segs: param, wildcard_segs: wildcard };
}

function buildOpaqueFragment(
  payload: string,
  dialectHint: string,
  freeVariables: string[],
  sideEffectMarkers: string[],
  liftableConfidence: number,
  mediaType = 'text/plain',
): OpaqueFragment {
  const bytes = TEXT_ENCODER.encode(payload);
  const digest = computeDomainDigest('blake3-256', 'ir-blob', bytes);
  return {
    fragment_hash: digest,
    media_type: mediaType,
    source_dialect_hint: dialectHint,
    raw_payload_ref: {
      blob_id: `blob-${digest.digest_hex.slice(0, 16)}`,
      content_digest: digest,
      byte_length: bytes.length,
      media_type: mediaType,
      storage_scheme: 'cas-blob',
    },
    extracted_free_variables: [...freeVariables].sort(),
    side_effect_markers: [...sideEffectMarkers].sort(),
    liftable_confidence: liftableConfidence,
  };
}

function criterionToPredicate(
  criterion: OptimizelyVisitorGroupCriterion,
  seed: string,
): IRPredicate {
  switch (criterion.kind) {
    case 'geo':
      return {
        kind: 'GeoFence',
        country_code: criterion.countryCode,
        region_code: criterion.regionCode,
      };
    case 'time_window':
      return {
        kind: 'TemporalWindow',
        start_iso: criterion.startIso,
        end_iso: criterion.endIso,
      };
    case 'role_membership':
      return {
        kind: 'AudienceSegmentRef',
        segment_key: criterion.roleName,
      };
    case 'session_query':
      return {
        kind: 'ContextCompare',
        attribute: criterion.attributeKey,
        operator: criterion.operator,
        value: criterion.expectedValue,
      };
    case 'custom_criterion':
      return {
        predicate_id: makeNodeId('experience_policies', `opaque-pred:${seed}`),
        fragment_ref: buildOpaqueFragment(
          criterion.rawExpression,
          'optimizely-visitor-group-criterion',
          [criterion.criterionTypeName],
          [],
          0.15,
          'text/x-csharp',
        ),
        fallback_result: criterion.fallbackResult,
        eval_timeout_ms: 50,
      };
  }
}

function visitorGroupToPredicate(vg: OptimizelyVisitorGroup): IRPredicate {
  const preds = vg.criteria.map((c, idx) => criterionToPredicate(c, `${vg.id}:${idx}`));
  if (preds.length === 1) {
    return preds[0]!;
  }
  return {
    kind: vg.matchType === 'All' ? 'And' : 'Or',
    operands: preds,
  };
}

function buildProvenance(
  sourceSystemKind: string,
  locator: string,
  revision: string | null,
  fidelity: IRFidelityTier,
  ts: TimestampUTC,
  notes: string[],
): SourceProvenance {
  return {
    source_system_kind: sourceSystemKind,
    source_locator: locator,
    source_revision: revision,
    source_hash: makeBlobDigest(`${sourceSystemKind}:${locator}:${revision ?? 'none'}`),
    extracted_at: ts,
    fidelity_tier: fidelity,
    confidence_score: fidelity === 'full_ast' ? 1 : 0.95,
    extraction_notes: notes,
  };
}

function buildWorkflow(
  identityPolicyIds: IRNodeId[],
  itemsInChunk: OptimizelyContentItem[],
  entityIdByContentId: Map<number, IRNodeId>,
  ts: TimestampUTC,
): {
  workflow: IRWorkflow;
  stateIdByStatus: Map<OptimizelyVersionStatus, IRNodeId>;
} {
  const workflowId = makeNodeId('workflows', 'editorial-approval-sequence');
  const statusDefs: Array<{
    status: OptimizelyVersionStatus;
    name: string;
    isTerminal: boolean;
    isPublished: boolean;
  }> = [
    { status: 'CheckedOut', name: 'CheckedOut', isTerminal: false, isPublished: false },
    { status: 'CheckedIn', name: 'CheckedIn', isTerminal: false, isPublished: false },
    { status: 'AwaitingApproval', name: 'AwaitingApproval', isTerminal: false, isPublished: false },
    { status: 'Rejected', name: 'Rejected', isTerminal: false, isPublished: false },
    { status: 'DelayedPublish', name: 'DelayedPublish', isTerminal: false, isPublished: false },
    { status: 'Published', name: 'Published', isTerminal: true, isPublished: true },
  ];

  const stateIdByStatus = new Map<OptimizelyVersionStatus, IRNodeId>();
  const states: IRWorkflowState[] = statusDefs.map((s) => {
    const stateId = makeNodeId('workflows', `state:${s.status}`);
    stateIdByStatus.set(s.status, stateId);
    return {
      state_id: stateId,
      name: s.name,
      is_terminal: s.isTerminal,
      is_published_equivalent: s.isPublished,
      auto_actions: [],
    };
  });

  const editorRoleIds = identityPolicyIds.slice(0, 1);
  const approverRoleIds = identityPolicyIds.length > 1 ? identityPolicyIds.slice(1, 2) : editorRoleIds;

  const transitionSpecs: Array<{
    key: string;
    from: OptimizelyVersionStatus;
    to: OptimizelyVersionStatus;
    trigger: string;
    roles: IRNodeId[];
    requiresComment: boolean;
  }> = [
    {
      key: 'check-in',
      from: 'CheckedOut',
      to: 'CheckedIn',
      trigger: 'mark_ready_for_review',
      roles: editorRoleIds,
      requiresComment: false,
    },
    {
      key: 'submit-approval',
      from: 'CheckedIn',
      to: 'AwaitingApproval',
      trigger: 'submit_approval_sequence',
      roles: editorRoleIds,
      requiresComment: false,
    },
    {
      key: 'reject-review',
      from: 'AwaitingApproval',
      to: 'Rejected',
      trigger: 'reject_revision',
      roles: approverRoleIds,
      requiresComment: true,
    },
    {
      key: 'reopen-rejected',
      from: 'Rejected',
      to: 'CheckedOut',
      trigger: 'reopen_draft',
      roles: editorRoleIds,
      requiresComment: false,
    },
    {
      key: 'schedule-publish',
      from: 'AwaitingApproval',
      to: 'DelayedPublish',
      trigger: 'schedule_delayed_publish',
      roles: approverRoleIds,
      requiresComment: false,
    },
    {
      key: 'publish-direct',
      from: 'AwaitingApproval',
      to: 'Published',
      trigger: 'approve_and_publish',
      roles: approverRoleIds,
      requiresComment: false,
    },
    {
      key: 'publish-scheduled',
      from: 'DelayedPublish',
      to: 'Published',
      trigger: 'release_scheduled_publish',
      roles: approverRoleIds,
      requiresComment: false,
    },
  ];

  const transitions: IRWorkflowTransition[] = transitionSpecs.map((tr) => ({
    transition_id: makeNodeId('workflows', `tr:${tr.key}`),
    from_state_id: stateIdByStatus.get(tr.from)!,
    to_state_id: stateIdByStatus.get(tr.to)!,
    trigger_name: tr.trigger,
    allowed_role_ids: tr.roles,
    guard_predicates: [],
    side_effect_refs: [],
    requires_comment: tr.requiresComment,
  }));

  const inFlight: IRInFlightWorkflowSnapshot[] = itemsInChunk
    .filter((item) => item.versionStatus !== 'Published')
    .map((item) => {
      const entityId = entityIdByContentId.get(item.contentId)!;
      return {
        instance_id: `wf-inst-${item.contentId}-${item.workId}`,
        target_entity_id: entityId,
        entity_revision: `rev-${item.contentId}-${item.workId}`,
        current_state_id: stateIdByStatus.get(item.versionStatus)!,
        entered_at: {
          iso8601_utc: item.enteredApprovalAtIso || ts.iso8601_utc,
          epoch_ms: Date.parse(item.enteredApprovalAtIso || ts.iso8601_utc) || ts.epoch_ms,
        },
        assigned_principal_refs: [...item.assignedReviewers],
        pending_approvals: item.pendingApprovals,
        payload_digest: makeBlobDigest(`wf-payload:${item.contentId}:${item.workId}`),
      };
    });

  return {
    workflow: {
      workflow_id: workflowId,
      name: 'EditorialApprovalSequence',
      initial_state_id: stateIdByStatus.get('CheckedOut')!,
      states,
      transitions,
      in_flight_instances: inFlight,
      unknown_fields: {},
    },
    stateIdByStatus,
  };
}

/**
 * Translates an Optimizely source dataset slice into a fully validated, vendor-free S10 IRBundle.
 */
export function translateSliceToIRBundle(params: {
  adapterId: string;
  irVersion: string;
  config: OptimizelyAdapterConfig;
  dataset: OptimizelySourceDataset;
  itemSlice: OptimizelyContentItem[];
  scope: ScopeFilter;
  timestamp: TimestampUTC;
  includeGlobalAssetsAndEffects: boolean;
}): { bundle: IRBundle; warnings: AdapterWarning[] } {
  const {
    adapterId,
    irVersion,
    config,
    dataset,
    itemSlice,
    scope,
    timestamp,
    includeGlobalAssetsAndEffects,
  } = params;

  const sourceSystemKind = editionToSourceSystemKind(config.cloud_edition);
  const fidelityTier = editionToFidelityTier(config.cloud_edition);
  const includeCommerce =
    config.include_commerce_catalog || config.cloud_edition === 'COMMERCE_CLOUD';

  const domainSet = new Set<IRDomainKind>(
    scope.include_domains.length > 0 ? scope.include_domains : [],
  );
  const hasDomain = (d: IRDomainKind): boolean => domainSet.size === 0 || domainSet.has(d);

  const provenanceIndex: Record<string, SourceProvenance> = {};
  const danglingRefs: DanglingExternalRef[] = [];
  const warnings: AdapterWarning[] = [];

  // Map Identity Policies (Domain 7)
  const identityPolicies: IRIdentityPolicy[] = hasDomain('identity_policies')
    ? dataset.accessControls.map((acl) => {
        const policyId = makeNodeId('identity_policies', acl.policyKey);
        const sortedRules = [...acl.entries].sort((a, b) => {
          if (a.effect === b.effect) return 0;
          return a.effect === 'deny' ? -1 : 1;
        });
        provenanceIndex[policyId] = buildProvenance(
          sourceSystemKind,
          `opti://acl/${acl.policyKey}`,
          acl.isInherited ? 'inherited' : 'explicit',
          fidelityTier,
          timestamp,
          [`principal=${acl.principalName}`, `is_inherited=${String(acl.isInherited)}`],
        );
        return {
          policy_id: policyId,
          subject_kind: acl.subjectKind,
          external_role_name: acl.principalName,
          oidc_mapping: {
            issuer_hint: acl.oidcIssuerHint,
            claim_key: acl.oidcClaimKey,
            claim_values: [...acl.oidcClaimValues],
            suggested_capability_class: acl.suggestedCapabilityClass,
          },
          abac_rules: sortedRules.map((rule) => ({
            resource_selector: rule.resourceSelector,
            allowed_actions: [...rule.actions],
            condition: null,
            effect: rule.effect,
          })),
          privilege_scope_summary: acl.privilegeSummary,
          unknown_fields: {},
        };
      })
    : [];

  // Map Schemas (Domain 1 - Schema part)
  const filteredTypes: OptimizelyContentType[] = dataset.contentTypes.filter((ct) => {
    if (!includeCommerce && (ct.baseType === 'ProductContent' || ct.baseType === 'CatalogNode')) {
      return false;
    }
    return true;
  });
  const schemaIdByName = new Map<string, IRNodeId>();
  for (const ct of filteredTypes) {
    schemaIdByName.set(ct.name, makeNodeId('schemas_content', `schema:${ct.name}`));
  }

  const schemas: IRSchema[] = hasDomain('schemas_content')
    ? filteredTypes.map((ct) => {
        const schemaId = schemaIdByName.get(ct.name)!;
        provenanceIndex[schemaId] = buildProvenance(
          sourceSystemKind,
          `opti://content-type/${ct.guid}`,
          '1.0.0',
          fidelityTier,
          timestamp,
          [`base_type=${ct.baseType}`, `type_guid=${ct.guid}`],
        );
        return {
          schema_id: schemaId,
          logical_name: ct.name,
          version: '1.0.0',
          inheritance_parent_ids:
            ct.parentTypeName && schemaIdByName.has(ct.parentTypeName)
              ? [schemaIdByName.get(ct.parentTypeName)!]
              : [],
          composition_mixin_ids: ct.mixinTypeNames
            .filter((m) => schemaIdByName.has(m))
            .map((m) => schemaIdByName.get(m)!),
          fields: ct.properties.map(mapFieldSpec),
          unknown_fields: {},
        };
      })
    : [];

  // Entity ID map for current chunk
  const entityIdByContentId = new Map<number, IRNodeId>();
  for (const item of itemSlice) {
    entityIdByContentId.set(item.contentId, makeNodeId('schemas_content', `entity:${item.contentId}`));
  }

  // Map Workflows (Domain 4)
  const { workflow, stateIdByStatus } = buildWorkflow(
    identityPolicies.map((p) => p.policy_id),
    itemSlice,
    entityIdByContentId,
    timestamp,
  );
  const workflows: IRWorkflow[] = hasDomain('workflows') ? [workflow] : [];
  if (hasDomain('workflows')) {
    provenanceIndex[workflow.workflow_id] = buildProvenance(
      sourceSystemKind,
      'opti://approval-sequences/default',
      'v1',
      fidelityTier,
      timestamp,
      ['Multi-step editorial approval sequence and VersionStatus graph'],
    );
    if (!hasDomain('schemas_content')) {
      for (const inst of workflow.in_flight_instances) {
        danglingRefs.push({
          referencing_node_id: workflow.workflow_id,
          referencing_field: 'in_flight_instances.target_entity_id',
          missing_target_id: inst.target_entity_id,
          source_locator_hint: `opti://excluded-domain/schemas_content/${inst.instance_id}`,
          severity: 'WARN',
        });
      }
    }
  }

  // Map Entities (Domain 1 - Content items)
  const localeFilter = new Set(scope.locales);
  const entities: IREntity[] = [];
  if (hasDomain('schemas_content')) {
    for (const item of itemSlice) {
      const entityId = entityIdByContentId.get(item.contentId)!;
      const schemaId =
        schemaIdByName.get(item.contentTypeName) ??
        makeNodeId('schemas_content', `schema:${item.contentTypeName}`);

      const branches =
        localeFilter.size > 0
          ? item.languageBranches.filter((b) => localeFilter.has(b.locale))
          : item.languageBranches;
      const effectiveBranches = branches.length > 0 ? branches : item.languageBranches;

      const localizedFields: Record<string, Record<string, import('@objectcore/ir-contracts').IRCanonicalValue>> = {};
      for (const b of effectiveBranches) {
        localizedFields[b.locale] = { ...b.fields };
      }

      const primaryBranch =
        effectiveBranches.find((b) => b.locale === item.masterLanguage) ?? effectiveBranches[0];
      const canonicalSlug =
        item.simpleAddress ??
        `/${(primaryBranch?.urlSegment ?? item.name.toLowerCase().replace(/\s+/g, '-')).replace(/^\/+/, '')}`;

      const parentEntityId =
        item.parentContentId !== null && entityIdByContentId.has(item.parentContentId)
          ? entityIdByContentId.get(item.parentContentId)!
          : null;

      entities.push({
        entity_id: entityId,
        schema_id: schemaId,
        canonical_slug: canonicalSlug,
        version_id: `rev-${item.contentId}-${item.workId}`,
        lifecycle_state_ref: stateIdByStatus.get(item.versionStatus)!,
        is_fallback_shared: true,
        localized_fields: localizedFields,
        shared_fields: { ...item.sharedFields },
        parent_entity_id: parentEntityId,
        unknown_fields: {},
      });

      provenanceIndex[entityId] = buildProvenance(
        sourceSystemKind,
        `opti://content/${item.contentId}_${item.workId}`,
        `work:${item.workId}`,
        fidelityTier,
        timestamp,
        [
          `content_guid=${item.contentGuid}`,
          `content_link=${item.contentId}_${item.workId}`,
          `master_language=${item.masterLanguage}`,
        ],
      );

      // Record broken ContentReferences into dangling_refs (WARN)
      if (item.brokenMediaRefs) {
        for (const broken of item.brokenMediaRefs) {
          const missingId = makeNodeId('assets', `media:${broken.missingNumericId}`);
          danglingRefs.push({
            referencing_node_id: entityId,
            referencing_field: broken.fieldPath,
            missing_target_id: missingId,
            source_locator_hint: `opti://media/${broken.missingNumericId}`,
            severity: 'WARN',
          });
          warnings.push({
            warning_code: 'W_OPTIMIZELY_MISSING_CONTENT_REF',
            node_id: entityId,
            message: `Missing media reference ${broken.missingNumericId} on field ${broken.fieldPath}`,
          });
        }
      }
    }
  }

  // Map Compositions (Domain 2) & Experience Policies (Domain 3)
  const compositions: IRCompositionTree[] = [];
  const experiencePolicies: IRExperiencePolicy[] = [];
  const visitorGroupById = new Map(dataset.visitorGroups.map((vg) => [vg.id, vg]));

  const mapBlockNode = (
    item: OptimizelyContentItem,
    entityId: IRNodeId,
    slotName: string,
    block: OptimizelyContentAreaBlock,
    orderIndex: number,
  ): IRCompositionNode => {
    const nodeId = makeNodeId('compositions', `${item.contentId}:${slotName}:${block.blockKey}`);
    const hasPersonalization =
      hasDomain('experience_policies') &&
      (block.visitorGroupId !== null || block.allowedRoles.length > 0);

    let policyId: IRNodeId | null = null;
    if (hasPersonalization && hasDomain('compositions')) {
      policyId = makeNodeId('experience_policies', `policy:${item.contentId}:${block.blockKey}`);
      const vg = block.visitorGroupId ? visitorGroupById.get(block.visitorGroupId) : undefined;
      const predicate: IRPredicate = vg
        ? visitorGroupToPredicate(vg)
        : {
            kind: 'AudienceSegmentRef',
            segment_key: block.allowedRoles[0] ?? 'authenticated',
          };
      const action: ExperienceAction = vg
        ? { kind: 'RenderVariant', variant_key: vg.variantKey }
        : { kind: 'RenderVariant', variant_key: 'role-authorized' };

      experiencePolicies.push({
        policy_id: policyId,
        target_scope: {
          scope_kind: 'composition_node',
          target_node_id: nodeId,
          slot_name: slotName,
        },
        evaluation_mode: 'first_match',
        decision_tree: {
          node_id: `branch-${block.blockKey}`,
          predicate,
          on_true: {
            node_id: `leaf-match-${block.blockKey}`,
            action,
            priority: vg?.priority ?? 10,
          },
          on_false: {
            node_id: `leaf-default-${block.blockKey}`,
            action: { kind: 'NoOp' },
            priority: 0,
          },
        },
        default_action: { kind: 'NoOp' },
        unknown_fields: {},
      });

      provenanceIndex[policyId] = buildProvenance(
        sourceSystemKind,
        `opti://personalization/${item.contentId}/${block.blockKey}`,
        `work:${item.workId}`,
        fidelityTier,
        timestamp,
        [
          block.visitorGroupId ? `audience_rule=${block.visitorGroupId}` : 'role_filter',
        ],
      );
    }

    const residual =
      block.purity === 'pure_data'
        ? null
        : buildOpaqueFragment(
            block.razorSnippet ?? `/* ${block.blockTypeName} */`,
            block.dialectHint ?? 'optimizely-razor-viewcomponent',
            block.freeVariables,
            block.sideEffectMarkers,
            block.purity === 'hybrid' ? 0.6 : 0.1,
            'text/x-cshtml',
          );

    const props: Record<string, { value_type: string; value: import('@objectcore/ir-contracts').IRCanonicalValue }> = {};
    for (const [pk, pv] of Object.entries(block.props)) {
      props[pk] = { value_type: pv.valueType, value: pv.value };
    }

    const children: IRCompositionNode[] = config.expand_content_areas
      ? block.nestedBlocks.map((child, childIdx) =>
          mapBlockNode(item, entityId, slotName, child, childIdx),
        )
      : [];

    const propSchemaRef = schemaIdByName.has(block.blockTypeName) && hasDomain('schemas_content')
      ? schemaIdByName.get(block.blockTypeName)!
      : null;

    return {
      node_id: nodeId,
      slot_name: slotName,
      order_index: orderIndex,
      component_intent: {
        component_name: block.blockTypeName,
        intent_category: block.intentCategory,
        prop_schema_ref: propSchemaRef,
      },
      props,
      data_bindings: hasDomain('schemas_content')
        ? block.boundFieldPaths.map((b) => ({
            target_prop: b.targetProp,
            source_entity_id: entityId,
            source_field_path: b.sourceFieldPath,
            transform_expr: null,
          }))
        : [],
      purity: block.purity,
      residual_template_ast_or_markup: residual,
      children,
      personalization_policy_ref: policyId,
      unknown_fields: {},
    };
  };

  if (hasDomain('compositions')) {
    for (const item of itemSlice) {
      if (item.contentAreas.length === 0) continue;
      const entityId = entityIdByContentId.get(item.contentId)!;
      const treeId = makeNodeId('compositions', `tree:${item.contentId}`);
      const rootSlots: Record<string, IRCompositionNode[]> = {};
      for (const area of item.contentAreas) {
        rootSlots[area.slotName] = area.items.map((blk, idx) =>
          mapBlockNode(item, entityId, area.slotName, blk, idx),
        );
      }
      compositions.push({
        tree_id: treeId,
        target_entity_id: entityId,
        scope_locale: item.masterLanguage,
        channel_hint: config.cloud_edition === 'SAAS_VISUAL_BUILDER_GRAPH' ? 'visual_builder_web' : 'web',
        root_slots: rootSlots,
      });
      if (!hasDomain('schemas_content')) {
        danglingRefs.push({
          referencing_node_id: treeId,
          referencing_field: 'target_entity_id',
          missing_target_id: entityId,
          source_locator_hint: `opti://excluded-domain/schemas_content/${item.contentId}`,
          severity: 'WARN',
        });
      }
      provenanceIndex[treeId] = buildProvenance(
        sourceSystemKind,
        `opti://composition/${item.contentId}_${item.workId}`,
        `work:${item.workId}`,
        fidelityTier,
        timestamp,
        [`slots=${Object.keys(rootSlots).join(',')}`],
      );
    }
  }

  // Map Routes (Domain 5)
  const routeTableId = makeNodeId('routes', `table:${dataset.siteDefinitions[0]?.siteKey ?? 'default'}`);
  const primaryHost = dataset.siteDefinitions[0]?.hosts[0]?.hostName ?? 'www.acme-digital.example';
  const primaryScheme = dataset.siteDefinitions[0]?.hosts[0]?.scheme ?? 'https';

  const hostBindings: IRHostBinding[] = [];
  const routeEntries: IRRouteEntry[] = [];

  if (hasDomain('routes')) {
    for (const site of dataset.siteDefinitions) {
      for (const host of site.hosts) {
        const rootId =
          site.startPageContentId !== null &&
          hasDomain('schemas_content') &&
          entityIdByContentId.has(site.startPageContentId)
            ? entityIdByContentId.get(site.startPageContentId)!
            : null;
        hostBindings.push({
          host_pattern: host.hostName,
          scheme: host.scheme,
          port: host.port,
          default_locale: host.defaultLocale,
          root_entity_id: rootId,
          site_key: site.siteKey,
        });
      }
      if (includeGlobalAssetsAndEffects) {
        for (const redir of site.redirects) {
          routeEntries.push({
            route_id: makeNodeId('routes', `redirect:${redir.id}`),
            host_pattern: primaryHost,
            path_pattern: redir.fromPath,
            query_matchers: {},
            locale: redir.locale,
            precedence_rank: 5,
            specificity_tuple: computePathSpecificity(redir.fromPath),
            disposition: 'Redirect3xx',
            target_entity_id: null,
            redirect_target_url: redir.toUrl,
            status_code: redir.statusCode,
            canonical_url: null,
            hreflang_alternates: {},
            preserve_query_string: redir.preserveQuery,
          });
        }
      }
    }

    for (const item of itemSlice) {
      const entityId = hasDomain('schemas_content') ? entityIdByContentId.get(item.contentId)! : null;
      const hreflangAlternates: Record<string, string> = {};
      for (const b of item.languageBranches) {
        const p = `/${b.urlSegment.replace(/^\/+/, '')}`;
        hreflangAlternates[b.locale] = `${primaryScheme}://${primaryHost}${p}`;
      }

      if (item.simpleAddress) {
        const simplePath = `/${item.simpleAddress.replace(/^\/+/, '')}`;
        routeEntries.push({
          route_id: makeNodeId('routes', `simple:${item.contentId}`),
          host_pattern: primaryHost,
          path_pattern: simplePath,
          query_matchers: {},
          locale: item.masterLanguage,
          precedence_rank: 0,
          specificity_tuple: computePathSpecificity(simplePath),
          disposition: 'Serve200',
          target_entity_id: entityId,
          redirect_target_url: null,
          status_code: 200,
          canonical_url: `${primaryScheme}://${primaryHost}${simplePath}`,
          hreflang_alternates: hreflangAlternates,
          preserve_query_string: false,
        });
      }

      for (const b of item.languageBranches) {
        const pathPattern = `/${b.urlSegment.replace(/^\/+/, '')}`;
        routeEntries.push({
          route_id: makeNodeId('routes', `segment:${item.contentId}:${b.locale}`),
          host_pattern: primaryHost,
          path_pattern: pathPattern,
          query_matchers: {},
          locale: b.locale,
          precedence_rank: 10,
          specificity_tuple: computePathSpecificity(pathPattern),
          disposition: 'Serve200',
          target_entity_id: entityId,
          redirect_target_url: null,
          status_code: 200,
          canonical_url: `${primaryScheme}://${primaryHost}${pathPattern}`,
          hreflang_alternates: hreflangAlternates,
          preserve_query_string: false,
        });
      }
    }

    routeEntries.sort(compareRouteEntries);
    provenanceIndex[routeTableId] = buildProvenance(
      sourceSystemKind,
      `opti://site-definitions/${dataset.siteDefinitions[0]?.siteKey ?? 'default'}`,
      'v1',
      fidelityTier,
      timestamp,
      ['Simple addresses ranked at precedence 0 ahead of hierarchical segments at 10'],
    );
  }

  const routes: IRRouteTable = {
    table_id: routeTableId,
    host_bindings: hostBindings,
    entries: routeEntries,
    unknown_fields: {},
  };

  // Map Assets (Domain 6)
  const assets: IRAsset[] = [];
  if (hasDomain('assets') && includeGlobalAssetsAndEffects) {
    for (const media of dataset.mediaItems) {
      const assetId = makeNodeId('assets', `media:${media.contentId}`);
      const bytes = TEXT_ENCODER.encode(media.payloadSeed);
      const shaDigest = computeDomainDigest('sha2-256', 'ir-blob', bytes);
      const locMeta: Record<
        string,
        { alt_text: string | null; title: string | null; caption: string | null; copyright: string | null }
      > = {};
      for (const [loc, meta] of Object.entries(media.localizedMetadata)) {
        locMeta[loc] = {
          alt_text: meta.altText,
          title: meta.title,
          caption: meta.caption,
          copyright: meta.copyright,
        };
      }

      const usageEdges = hasDomain('schemas_content')
        ? media.referencedByContentIds
            .filter((ref) => entityIdByContentId.has(ref.contentId))
            .map((ref) => ({
              source_node_id: entityIdByContentId.get(ref.contentId)!,
              field_path: ref.fieldPath,
              crop_preset: ref.cropPreset,
            }))
        : [];

      assets.push({
        asset_id: assetId,
        sha256_hex: shaDigest.digest_hex,
        phash_hex: media.phashHex,
        byte_length: bytes.length,
        mime_type: media.mimeType,
        filename: media.filename,
        width_px: media.widthPx,
        height_px: media.heightPx,
        duration_ms: media.durationMs,
        focal_rect: media.focalPoint
          ? {
              x_norm: media.focalPoint.x,
              y_norm: media.focalPoint.y,
              width_norm: media.focalPoint.width,
              height_norm: media.focalPoint.height,
            }
          : null,
        localized_metadata: locMeta,
        content_blob_ref: {
          blob_id: `blob-media-${media.contentId}`,
          content_digest: shaDigest,
          byte_length: bytes.length,
          media_type: media.mimeType,
          storage_scheme: 'cas-blob',
        },
        usage_edges: usageEdges,
        unknown_fields: {},
      });

      provenanceIndex[assetId] = buildProvenance(
        sourceSystemKind,
        `opti://media/${media.contentId}_${media.workId}`,
        `work:${media.workId}`,
        fidelityTier,
        timestamp,
        [`media_guid=${media.guid}`],
      );
    }
  }

  // Map Side Effects (Domain 8)
  const sideEffects: IRSideEffect[] = [];
  if (hasDomain('side_effects') && includeGlobalAssetsAndEffects) {
    for (const form of dataset.forms) {
      const effectId = makeNodeId('side_effects', `form:${form.formId}`);
      sideEffects.push({
        effect_id: effectId,
        kind: 'form_submission',
        name: form.name,
        trigger_binding: 'on_form_submit',
        endpoint_descriptor: {
          method: 'POST',
          target_url_or_path: form.endpointPath,
          auth_mode: 'dry_run_header_enforced',
        },
        search_schema: null,
        form_schema: {
          form_id: form.formId,
          fields: form.fields.map(mapFieldSpec),
          validation_rules: form.fields.flatMap((f) =>
            f.validations.map((v) => ({
              predicate_kind: v.kind,
              expression: v.expression,
              error_message: v.errorMessage,
            })),
          ),
          submit_actions: [...form.submitActors],
          anti_spam_kind: form.antiSpamKind,
        },
        pii_classification: form.piiClassification,
        idempotency_hint: 'read_only_probe',
        quarantined_opaque: form.customActorScript
          ? buildOpaqueFragment(
              form.customActorScript,
              'optimizely-forms-actor',
              [],
              ['form_submit_actor'],
              0.2,
            )
          : null,
        unknown_fields: {},
      });
      provenanceIndex[effectId] = buildProvenance(
        sourceSystemKind,
        `opti://forms/${form.formId}`,
        'v1',
        fidelityTier,
        timestamp,
        [`actors=${form.submitActors.join(',')}`],
      );
    }

    for (const idx of dataset.searchIndexes) {
      const effectId = makeNodeId('side_effects', `search:${idx.indexName}`);
      sideEffects.push({
        effect_id: effectId,
        kind: 'search_index',
        name: idx.indexName,
        trigger_binding: 'on_search_query',
        endpoint_descriptor: {
          method: 'GET',
          target_url_or_path: idx.endpointPath,
          auth_mode: 'public_readonly',
        },
        search_schema: {
          index_name: idx.indexName,
          analyzer_kind: idx.analyzerKind,
          tokenized_fields: [...idx.tokenizedFields],
          facet_fields: [...idx.facetFields],
          boost_weights: { ...idx.boostWeights },
          synonym_sets: { ...idx.synonymSets },
        },
        form_schema: null,
        pii_classification: 'none',
        idempotency_hint: 'read_only_probe',
        quarantined_opaque: null,
        unknown_fields: {},
      });
      provenanceIndex[effectId] = buildProvenance(
        sourceSystemKind,
        `opti://search-navigation/${idx.indexName}`,
        'v1',
        fidelityTier,
        timestamp,
        ['Search & Navigation index specification'],
      );
    }

    if (includeCommerce) {
      for (const hook of dataset.commerceHooks) {
        const effectId = makeNodeId('side_effects', `commerce-hook:${hook.hookId}`);
        sideEffects.push({
          effect_id: effectId,
          kind: 'external_api',
          name: hook.name,
          trigger_binding: hook.triggerBinding,
          endpoint_descriptor: {
            method: hook.method,
            target_url_or_path: hook.endpointPath,
            auth_mode: hook.authMode,
          },
          search_schema: null,
          form_schema: null,
          pii_classification: 'high_regulated',
          idempotency_hint: 'non_probing',
          quarantined_opaque: buildOpaqueFragment(
            hook.rawScriptHint,
            'optimizely-commerce-hook',
            [],
            hook.sideEffectMarkers,
            0.1,
          ),
          unknown_fields: {},
        });
        provenanceIndex[effectId] = buildProvenance(
          sourceSystemKind,
          `opti://commerce/hooks/${hook.hookId}`,
          'v1',
          fidelityTier,
          timestamp,
          ['Commerce pricing/checkout hook tagged high_regulated and non_probing'],
        );
      }
    }
  }

  const partial: IRBundle = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-bundle', digest_hex: '0'.repeat(64) },
    ir_version: irVersion,
    adapter_id: adapterId,
    snapshot_epoch: timestamp,
    fidelity_tier: fidelityTier,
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
    unknown_extensions: {},
  };

  return {
    bundle: {
      ...partial,
      bundle_hash: ComputeIRBundleHash({ alg: 'blake3-256', bundle: partial }),
    },
    warnings,
  };
}

/**
 * Deterministically partitions an OptimizelySourceDataset by ScopeFilter into self-contained,
 * referentially closed IRBundle chunks for resumable snapshot() streaming (INV-SPI-003).
 */
export function partitionOptimizelyDataset(params: {
  adapterId: string;
  irVersion: string;
  config: OptimizelyAdapterConfig;
  dataset: OptimizelySourceDataset;
  scope: ScopeFilter;
  timestamp: TimestampUTC;
}): PartitionedOptimizelyChunk[] {
  const includeCommerce =
    params.config.include_commerce_catalog || params.config.cloud_edition === 'COMMERCE_CLOUD';

  // Deterministic content item filtering by scope (path_prefixes, commerce flag) and sort by contentId
  const pathPrefixes = params.scope.path_prefixes;
  const filteredItems = params.dataset.contentItems
    .filter((item) => {
      if (!includeCommerce && item.isCommerce) return false;
      if (pathPrefixes.length > 0) {
        const candidatePaths = [
          ...(item.simpleAddress ? [item.simpleAddress] : []),
          ...item.languageBranches.map((b) => `/${b.urlSegment.replace(/^\/+/, '')}`),
        ];
        const matchesPrefix = candidatePaths.some((p) =>
          pathPrefixes.some((prefix) => p.startsWith(prefix) || prefix === '/'),
        );
        if (!matchesPrefix) return false;
      }
      return true;
    })
    .sort((a, b) => a.contentId - b.contentId);

  const chunkSize = Math.max(1, params.scope.max_items_per_chunk);
  const slices: OptimizelyContentItem[][] = [];
  if (filteredItems.length === 0) {
    slices.push([]);
  } else {
    for (let i = 0; i < filteredItems.length; i += chunkSize) {
      slices.push(filteredItems.slice(i, i + chunkSize));
    }
  }

  return slices.map((itemSlice, idx) => {
    const { bundle, warnings } = translateSliceToIRBundle({
      adapterId: params.adapterId,
      irVersion: params.irVersion,
      config: params.config,
      dataset: params.dataset,
      itemSlice,
      scope: params.scope,
      timestamp: params.timestamp,
      includeGlobalAssetsAndEffects: idx === 0,
    });

    return {
      chunkIndex: idx,
      totalChunks: slices.length,
      partialBundle: bundle,
      warnings,
    };
  });
}

/** Convenience helper translating an entire dataset into a single canonical IRBundle. */
export function translateOptimizelyDatasetToIRBundle(params: {
  adapterId: string;
  irVersion?: string;
  config: OptimizelyAdapterConfig;
  dataset: OptimizelySourceDataset;
  scope: ScopeFilter;
  timestamp: TimestampUTC;
}): IRBundle {
  const chunks = partitionOptimizelyDataset({
    adapterId: params.adapterId,
    irVersion: params.irVersion ?? '1.0.0',
    config: params.config,
    dataset: params.dataset,
    scope: { ...params.scope, max_items_per_chunk: Math.max(1, params.dataset.contentItems.length + 10) },
    timestamp: params.timestamp,
  });
  return chunks[0]!.partialBundle;
}

export function buildCheckpointDigest(cursorToken: string, sequenceNum: number, bundleDigest: IRDigest): IRDigest {
  return computeDomainDigest(
    'blake3-256',
    'ir-blob',
    canonicalizeCborV1({ cursorToken, sequenceNum, bundleDigest: bundleDigest.digest_hex }),
  );
}
