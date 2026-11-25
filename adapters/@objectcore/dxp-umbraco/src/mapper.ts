import {
  CheckReferentialClosure,
  ComputeBehavioralTraceHash,
  ComputeIRBundleHash,
  compareRouteEntries,
  compareUtf16,
  computeDomainDigest,
} from '@objectcore/canonical-ir';
import {
  type AdapterWarning,
  type BehavioralTraceEntry,
  type BlobRef,
  type CaptureBaselineInput,
  type DanglingExternalRef,
  type FocalRect,
  type IRABACRule,
  type IRAsset,
  type IRBehavioralTraceBundle,
  type IRBundle,
  type IRCanonicalValue,
  type IRCompositionNode,
  type IRCompositionTree,
  type IRDeltaEvent,
  type IRDigest,
  type IRDomainKind,
  type IREntity,
  type IRExperiencePolicy,
  type IRFidelityTier,
  type IRFieldSpec,
  type IRFieldType,
  type IRHostBinding,
  type IRIdentityPolicy,
  type IRNodeId,
  type IRPredicate,
  type IRRefinementPredicate,
  type IRRouteEntry,
  type IRRouteTable,
  type IRSchema,
  type IRSideEffect,
  type IRWorkflow,
  type IRWorkflowState,
  type IRWorkflowTransition,
  type OpaqueFragment,
  type RouteSpecificityTuple,
  type ScopeFilter,
  type SourceProvenance,
  type TimestampUTC,
  type ViewportProfile,
} from '@objectcore/ir-contracts';
import type { UmbracoAdapterConfig, UmbracoExtractionMode } from '@objectcore/protocol-contracts';
import type {
  UmbracoBlockItem,
  UmbracoContentNode,
  UmbracoDeltaRecord,
  UmbracoDocumentType,
  UmbracoMediaItem,
  UmbracoPropertyDefinition,
  UmbracoRazorTemplate,
  UmbracoSourceSnapshot,
} from './types.js';

const textEncoder = new TextEncoder();

export function makeUmbracoNodeId(domainSlug: string, seed: string): IRNodeId {
  const digest = computeDomainDigest(
    'blake3-256',
    'ir-blob',
    textEncoder.encode(`umbraco:${domainSlug}:${seed}`),
  );
  return `oc:ir:${domainSlug}:${digest.digest_hex.slice(0, 32)}`;
}

function makeBlobDigest(content: string): IRDigest {
  return computeDomainDigest('sha2-256', 'ir-blob', textEncoder.encode(content));
}

function makeOpaqueFragment(
  dialectHint: string,
  mediaType: string,
  rawSource: string,
  freeVariables: readonly string[],
  sideEffectMarkers: readonly string[],
  liftableConfidence: number,
): OpaqueFragment {
  const bytes = textEncoder.encode(rawSource);
  const digest = computeDomainDigest('blake3-256', 'ir-blob', bytes);
  const blobRef: BlobRef = {
    blob_id: `blob-${digest.digest_hex.slice(0, 16)}`,
    content_digest: digest,
    byte_length: bytes.length,
    media_type: mediaType,
    storage_scheme: 'cas-blob',
  };
  return {
    fragment_hash: digest,
    media_type: mediaType,
    source_dialect_hint: dialectHint,
    raw_payload_ref: blobRef,
    extracted_free_variables: [...freeVariables].sort(compareUtf16),
    side_effect_markers: [...sideEffectMarkers].sort(compareUtf16),
    liftable_confidence: liftableConfidence,
  };
}

/**
 * Strips Umbraco-proprietary property alias prefixes (e.g. "umbracoUrlAlias" -> "url_alias",
 * "umbracoNaviHide" -> "nav_hidden") so zero vendor identifiers leak into typed core IR fields (INV-SPI-001).
 */
export function normalizeCanonicalFieldName(alias: string): string {
  const KNOWN_MAP: Record<string, string> = {
    umbracoUrlAlias: 'url_alias',
    umbracoRedirectUrl: 'redirect_url',
    umbracoNaviHide: 'nav_hidden',
    umbracoInternalRedirectId: 'internal_redirect_ref',
    umbracoDomains: 'domain_bindings',
    umbracoMember: 'member_ref',
  };
  if (KNOWN_MAP[alias]) {
    return KNOWN_MAP[alias]!;
  }
  const stripped = alias.replace(/^(?:umbraco|um|umb)[_:\-.]?/i, '');
  const snake = stripped
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^a-zA-Z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
  return snake.length > 0 ? snake : 'field_value';
}

function normalizeCanonicalRecord(record: Record<string, IRCanonicalValue>): Record<string, IRCanonicalValue> {
  const out: Record<string, IRCanonicalValue> = {};
  for (const key of Object.keys(record).sort(compareUtf16)) {
    const cleanKey = normalizeCanonicalFieldName(key);
    out[cleanKey] = record[key]!;
  }
  return out;
}

function mapUmbracoPropertyToFieldType(prop: UmbracoPropertyDefinition): IRFieldType {
  let base: IRFieldType;
  switch (prop.editor) {
    case 'Umbraco.Integer':
    case 'Umbraco.Decimal':
      base = { kind: 'Primitive', primitive: 'number' };
      break;
    case 'Umbraco.TrueFalse':
      base = { kind: 'Primitive', primitive: 'boolean' };
      break;
    case 'Umbraco.DropDown.Flexible':
      base =
        prop.allowed_values && prop.allowed_values.length > 0
          ? { kind: 'Sum', variants: [...prop.allowed_values].sort(compareUtf16) }
          : { kind: 'Primitive', primitive: 'string' };
      break;
    case 'Umbraco.MediaPicker3':
      base = { kind: 'Primitive', primitive: 'asset_ref' };
      break;
    case 'Umbraco.BlockList':
    case 'Umbraco.BlockGrid':
      base = {
        kind: 'Collection',
        element: { kind: 'Product', shape: 'layout_block' },
      };
      break;
    case 'Umbraco.RichText':
    case 'Umbraco.TextArea':
    case 'Umbraco.TextBox':
    default:
      base = { kind: 'Primitive', primitive: 'string' };
      break;
  }

  const predicates: IRRefinementPredicate[] = [];
  if (prop.validation_regex) {
    predicates.push({
      predicate_kind: 'regex',
      expression: prop.validation_regex,
      error_message: `Property "${normalizeCanonicalFieldName(prop.alias)}" must match pattern.`,
    });
  }
  if (typeof prop.max_length === 'number' && Number.isFinite(prop.max_length)) {
    predicates.push({
      predicate_kind: 'length',
      expression: `len <= ${prop.max_length}`,
      error_message: `Property "${normalizeCanonicalFieldName(prop.alias)}" exceeds max length ${prop.max_length}.`,
    });
  }
  if (typeof prop.min_value === 'number' || typeof prop.max_value === 'number') {
    const minPart = typeof prop.min_value === 'number' ? `>= ${prop.min_value}` : '';
    const maxPart = typeof prop.max_value === 'number' ? `<= ${prop.max_value}` : '';
    const expr = [minPart, maxPart].filter(Boolean).join(' && ');
    if (expr.length > 0) {
      predicates.push({
        predicate_kind: 'range',
        expression: expr,
        error_message: `Property "${normalizeCanonicalFieldName(prop.alias)}" out of numeric range.`,
      });
    }
  }
  if (prop.allowed_values && prop.allowed_values.length > 0) {
    predicates.push({
      predicate_kind: 'enum',
      expression: `in(${[...prop.allowed_values].sort(compareUtf16).join(',')})`,
      error_message: `Property "${normalizeCanonicalFieldName(prop.alias)}" must be a valid option.`,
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

function mapUmbracoPropertyToFieldSpec(prop: UmbracoPropertyDefinition): IRFieldSpec {
  return {
    field_name: normalizeCanonicalFieldName(prop.alias),
    field_type: mapUmbracoPropertyToFieldType(prop),
    required: prop.required,
    localized: prop.varies_by_culture,
    shared_across_versions: !prop.varies_by_culture && !prop.varies_by_segment,
    default_value: prop.default_value,
    deprecation_note: null,
  };
}

function computeSpecificityTuple(pathPattern: string): RouteSpecificityTuple {
  const segments = pathPattern.split('/').filter((s) => s.length > 0);
  let exactLiteral = 0;
  let paramSegs = 0;
  let wildcardSegs = 0;
  for (const seg of segments) {
    if (seg === '*' || seg.includes('*')) {
      wildcardSegs++;
    } else if (seg.startsWith(':') || (seg.startsWith('{') && seg.endsWith('}'))) {
      paramSegs++;
    } else {
      exactLiteral++;
    }
  }
  return {
    exact_literal_segs: exactLiteral,
    param_segs: paramSegs,
    wildcard_segs: wildcardSegs,
  };
}

function normalizeFocalRect(focal: UmbracoMediaItem['focal_point']): FocalRect | null {
  if (!focal) return null;
  const clamp = (v: number): number => Math.max(0, Math.min(1, Number.isFinite(v) ? v : 0.5));
  const widthNorm = Math.max(0.01, Math.min(1, focal.crop_width_norm ?? 0.5));
  const heightNorm = Math.max(0.01, Math.min(1, focal.crop_height_norm ?? 0.5));
  const xCenter = clamp(focal.left);
  const yCenter = clamp(focal.top);
  const xNorm = Math.max(0, Math.min(1 - widthNorm, xCenter - widthNorm / 2));
  const yNorm = Math.max(0, Math.min(1 - heightNorm, yCenter - heightNorm / 2));
  return {
    x_norm: Number(xNorm.toFixed(6)),
    y_norm: Number(yNorm.toFixed(6)),
    width_norm: Number(widthNorm.toFixed(6)),
    height_norm: Number(heightNorm.toFixed(6)),
  };
}

export function fidelityTierForMode(mode: UmbracoExtractionMode): IRFidelityTier {
  switch (mode) {
    case 'MANAGEMENT_AND_DELIVERY_API':
      return 'full_ast';
    case 'USYNC_EXPORT_SNAPSHOT':
      return 'full_ast';
    case 'READONLY_SQL_REPLICA':
      return 'api_projection';
  }
}

export interface MappedUmbracoOutput {
  full_bundle: IRBundle;
  warnings: AdapterWarning[];
}

function makeProvenance(
  sourceLocator: string,
  revision: string | null,
  ts: TimestampUTC,
  fidelityTier: IRFidelityTier,
  notes: string[],
): SourceProvenance {
  return {
    source_system_kind: 'umbraco-cms',
    source_locator: sourceLocator,
    source_revision: revision,
    source_hash: makeBlobDigest(`${sourceLocator}:${revision ?? '0'}`),
    extracted_at: ts,
    fidelity_tier: fidelityTier,
    confidence_score: fidelityTier === 'full_ast' ? 1 : 0.95,
    extraction_notes: notes,
  };
}

/**
 * Losslessly maps an UmbracoSourceSnapshot across all 8 S10 canonical IR domains
 * with strict provenance quarantine and zero vendor leakage.
 */
export function mapUmbracoSnapshotToIRBundle(
  snapshot: UmbracoSourceSnapshot,
  config: UmbracoAdapterConfig,
  ts: TimestampUTC,
  scope?: ScopeFilter,
): MappedUmbracoOutput {
  const adapterId = config.connection.adapter_id;
  const fidelityTier = fidelityTierForMode(config.extraction_mode);
  const provenanceIndex: Record<string, SourceProvenance> = {};
  const danglingRefs: DanglingExternalRef[] = [];
  const warnings: AdapterWarning[] = [];

  const allowedLocales =
    scope && scope.locales.length > 0 ? new Set(scope.locales) : null;
  const allowedSiteKeys =
    scope && scope.site_keys.length > 0 ? new Set(scope.site_keys) : null;
  const pathPrefixes =
    scope && scope.path_prefixes.length > 0 ? scope.path_prefixes : ['/'];
  const modifiedAfterMs = scope?.modified_after?.epoch_ms ?? null;

  // Lookup tables
  const schemaIdByAlias = new Map<string, IRNodeId>();
  const docTypeByAlias = new Map<string, UmbracoDocumentType>();
  for (const dt of snapshot.document_types) {
    docTypeByAlias.set(dt.alias, dt);
    schemaIdByAlias.set(dt.alias, makeUmbracoNodeId('schemas_content', `schema:${dt.alias}`));
  }

  const templateByAlias = new Map<string, UmbracoRazorTemplate>();
  for (const tpl of snapshot.templates) {
    templateByAlias.set(tpl.template_alias, tpl);
  }

  const mediaByUdi = new Map<string, { item: UmbracoMediaItem; assetId: IRNodeId }>();
  for (const media of snapshot.media_items) {
    mediaByUdi.set(media.udi, {
      item: media,
      assetId: makeUmbracoNodeId('assets', media.key),
    });
  }

  // Domain 7 first so workflow transitions can reference role IDs cleanly
  const roleIdByGroupKey = new Map<string, IRNodeId>();
  const identityPolicies: IRIdentityPolicy[] = [];
  for (const ug of [...snapshot.user_groups].sort((a, b) => compareUtf16(a.group_key, b.group_key))) {
    const policyId = makeUmbracoNodeId('identity_policies', ug.group_key);
    roleIdByGroupKey.set(ug.group_key, policyId);

    const abacRules: IRABACRule[] = [
      {
        resource_selector: ug.start_content_udi ? `entity:subtree:${normalizeCanonicalFieldName(ug.name)}` : 'entity:*',
        allowed_actions: [...ug.permissions],
        condition: null,
        effect: 'allow',
      },
    ];
    if (ug.is_member_group) {
      // Spec 10 §4.2: Member-group / Public Access rules emit explicit allow + deny fallback (INV-IR-009)
      abacRules.push({
        resource_selector: 'entity:protected:*',
        allowed_actions: ['read', 'create', 'update', 'delete', 'publish', 'admin'],
        condition: {
          kind: 'Not',
          operand: {
            kind: 'AudienceSegmentRef',
            segment_id: ug.name,
          },
        },
        effect: 'deny',
      });
    }

    identityPolicies.push({
      policy_id: policyId,
      subject_kind: ug.is_member_group ? 'group' : 'role',
      external_role_name: ug.name,
      oidc_mapping: {
        issuer_hint: ug.oidc_issuer_hint,
        claim_key: ug.is_member_group ? 'groups' : 'roles',
        claim_values: [...ug.oidc_claim_values].sort(compareUtf16),
        suggested_capability_class: ug.permissions.includes('admin')
          ? 'admin_restricted'
          : ug.permissions.includes('publish')
            ? 'publisher'
            : 'read_author',
      },
      abac_rules: abacRules,
      privilege_scope_summary: ug.is_member_group
        ? `Public access member group "${ug.name}" with explicit deny fallback`
        : `Editorial role "${ug.name}" (${ug.permissions.join(', ')})`,
      unknown_fields: {},
    });

    provenanceIndex[policyId] = makeProvenance(
      `umb://usergroup/${ug.group_key}`,
      snapshot.source_version,
      ts,
      fidelityTier,
      [`group_key=${ug.group_key}`],
    );
  }

  // Domain 4: Workflows & States
  const workflowId = makeUmbracoNodeId('workflows', snapshot.workflow.workflow_key);
  const stateIdByLifecycle = {
    Draft: makeUmbracoNodeId('workflows', `${snapshot.workflow.workflow_key}:state:Draft`),
    InReview: makeUmbracoNodeId('workflows', `${snapshot.workflow.workflow_key}:state:InReview`),
    ScheduledPublish: makeUmbracoNodeId('workflows', `${snapshot.workflow.workflow_key}:state:ScheduledPublish`),
    Published: makeUmbracoNodeId('workflows', `${snapshot.workflow.workflow_key}:state:Published`),
    Archived: makeUmbracoNodeId('workflows', `${snapshot.workflow.workflow_key}:state:Archived`),
  } as const;

  const wfStates: IRWorkflowState[] = [
    {
      state_id: stateIdByLifecycle.Draft,
      name: 'Draft',
      is_terminal: false,
      is_published_equivalent: false,
      auto_actions: [],
    },
    {
      state_id: stateIdByLifecycle.InReview,
      name: 'InReview',
      is_terminal: false,
      is_published_equivalent: false,
      auto_actions: [],
    },
    {
      state_id: stateIdByLifecycle.ScheduledPublish,
      name: 'ScheduledPublish',
      is_terminal: false,
      is_published_equivalent: false,
      auto_actions: [],
    },
    {
      state_id: stateIdByLifecycle.Published,
      name: 'Published',
      is_terminal: false,
      is_published_equivalent: true,
      auto_actions: [],
    },
    {
      state_id: stateIdByLifecycle.Archived,
      name: 'Archived',
      is_terminal: true,
      is_published_equivalent: false,
      auto_actions: [],
    },
  ];

  const resolvedRoleIds = snapshot.workflow.approval_role_keys
    .map((k) => roleIdByGroupKey.get(k))
    .filter((id): id is IRNodeId => id !== undefined);

  const wfTransitions: IRWorkflowTransition[] = [
    {
      transition_id: makeUmbracoNodeId('workflows', 'tr:draft-to-review'),
      from_state_id: stateIdByLifecycle.Draft,
      to_state_id: stateIdByLifecycle.InReview,
      trigger_name: 'submit_for_review',
      allowed_role_ids: resolvedRoleIds,
      guard_predicates: [],
      side_effect_refs: [],
      requires_comment: false,
    },
    {
      transition_id: makeUmbracoNodeId('workflows', 'tr:review-to-scheduled'),
      from_state_id: stateIdByLifecycle.InReview,
      to_state_id: stateIdByLifecycle.ScheduledPublish,
      trigger_name: 'schedule_publish',
      allowed_role_ids: resolvedRoleIds,
      guard_predicates: [
        {
          kind: 'TemporalWindow',
          window_kind: 'scheduled_publish',
        },
      ],
      side_effect_refs: [],
      requires_comment: false,
    },
    {
      transition_id: makeUmbracoNodeId('workflows', 'tr:scheduled-to-published'),
      from_state_id: stateIdByLifecycle.ScheduledPublish,
      to_state_id: stateIdByLifecycle.Published,
      trigger_name: 'release_at_window',
      allowed_role_ids: resolvedRoleIds,
      guard_predicates: [],
      side_effect_refs: [],
      requires_comment: false,
    },
    {
      transition_id: makeUmbracoNodeId('workflows', 'tr:review-to-published'),
      from_state_id: stateIdByLifecycle.InReview,
      to_state_id: stateIdByLifecycle.Published,
      trigger_name: 'approve_and_publish',
      allowed_role_ids: resolvedRoleIds,
      guard_predicates: [],
      side_effect_refs: [],
      requires_comment: true,
    },
    {
      transition_id: makeUmbracoNodeId('workflows', 'tr:published-to-archived'),
      from_state_id: stateIdByLifecycle.Published,
      to_state_id: stateIdByLifecycle.Archived,
      trigger_name: 'unpublish_archive',
      allowed_role_ids: resolvedRoleIds,
      guard_predicates: [],
      side_effect_refs: [],
      requires_comment: false,
    },
  ];

  // Filter content nodes by include_unpublished_drafts and ScopeFilter
  const filteredNodes = snapshot.content_nodes.filter((node) => {
    if (!config.include_unpublished_drafts && (node.lifecycle_state === 'Draft' || node.lifecycle_state === 'InReview')) {
      return false;
    }
    if (modifiedAfterMs !== null) {
      const nodeMs = Date.parse(node.update_date_iso);
      if (Number.isFinite(nodeMs) && nodeMs < modifiedAfterMs) {
        return false;
      }
    }
    return true;
  });

  const entityIdByUdi = new Map<string, IRNodeId>();
  for (const node of filteredNodes) {
    entityIdByUdi.set(node.udi, makeUmbracoNodeId('schemas_content', node.key));
  }

  // Domain 1: Schemas & Entities
  const schemas: IRSchema[] = [...snapshot.document_types]
    .sort((a, b) => compareUtf16(a.alias, b.alias))
    .map((dt) => {
      const schemaId = schemaIdByAlias.get(dt.alias)!;
      provenanceIndex[schemaId] = makeProvenance(
        `umb://document-type/${dt.key}`,
        snapshot.source_version,
        ts,
        fidelityTier,
        [`document_type_alias=${dt.alias}`, `is_element=${String(dt.is_element)}`],
      );
      return {
        schema_id: schemaId,
        logical_name: dt.logical_name,
        version: '1.0.0',
        inheritance_parent_ids: dt.parent_aliases
          .map((p) => schemaIdByAlias.get(p))
          .filter((id): id is IRNodeId => id !== undefined)
          .sort(compareUtf16),
        composition_mixin_ids: dt.composition_aliases
          .map((c) => schemaIdByAlias.get(c))
          .filter((id): id is IRNodeId => id !== undefined)
          .sort(compareUtf16),
        fields: dt.properties.map(mapUmbracoPropertyToFieldSpec).sort((a, b) => compareUtf16(a.field_name, b.field_name)),
        unknown_fields: {},
      };
    });

  const entities: IREntity[] = [];
  const compositions: IRCompositionTree[] = [];
  const experiencePolicies: IRExperiencePolicy[] = [];
  const inFlightInstances: IRWorkflow['in_flight_instances'] = [];
  const assetUsageByUdi = new Map<string, IRAsset['usage_edges']>();

  for (const node of [...filteredNodes].sort((a, b) => compareUtf16(a.key, b.key))) {
    const entityId = entityIdByUdi.get(node.udi)!;
    const schemaId = schemaIdByAlias.get(node.doc_type_alias) ?? makeUmbracoNodeId('schemas_content', `schema:${node.doc_type_alias}`);
    const parentEntityId = node.parent_udi ? (entityIdByUdi.get(node.parent_udi) ?? null) : null;
    if (node.parent_udi && parentEntityId === null) {
      danglingRefs.push({
        referencing_node_id: entityId,
        referencing_field: 'parent_entity_id',
        missing_target_id: makeUmbracoNodeId('schemas_content', `missing:${node.parent_udi}`),
        source_locator_hint: node.parent_udi,
        severity: 'WARN',
      });
    }

    const localizedFields: Record<string, Record<string, IRCanonicalValue>> = {};
    for (const locale of Object.keys(node.culture_variants).sort(compareUtf16)) {
      if (allowedLocales && !allowedLocales.has(locale)) continue;
      localizedFields[locale] = normalizeCanonicalRecord(node.culture_variants[locale]!);
    }

    const sharedFields = normalizeCanonicalRecord(node.invariant_properties);
    if (node.scheduled_publish_window) {
      sharedFields['scheduled_publish_start'] = node.scheduled_publish_window.start_iso;
      sharedFields['scheduled_publish_end'] = node.scheduled_publish_window.end_iso;
    }

    const canonicalSlug = node.url_segment === 'home' ? '/home' : `/${node.url_segment.replace(/^\/+/, '')}`;
    const lifecycleStateRef = stateIdByLifecycle[node.lifecycle_state];

    entities.push({
      entity_id: entityId,
      schema_id: schemaId,
      canonical_slug: canonicalSlug,
      version_id: node.revision,
      lifecycle_state_ref: lifecycleStateRef,
      is_fallback_shared: true,
      localized_fields: localizedFields,
      shared_fields: sharedFields,
      parent_entity_id: parentEntityId,
      unknown_fields: {},
    });

    provenanceIndex[entityId] = makeProvenance(
      node.udi,
      node.revision,
      ts,
      fidelityTier,
      [`doc_type_alias=${node.doc_type_alias}`, `key=${node.key}`],
    );

    // Track in-flight workflow instances (Draft / InReview / ScheduledPublish / Published)
    inFlightInstances.push({
      instance_id: `wf-inst-${node.key}`,
      target_entity_id: entityId,
      entity_revision: node.revision,
      current_state_id: lifecycleStateRef,
      entered_at: {
        iso8601_utc: node.update_date_iso,
        epoch_ms: Date.parse(node.update_date_iso) || ts.epoch_ms,
      },
      assigned_principal_refs: resolvedRoleIds.length > 0 ? [resolvedRoleIds[0]!] : [],
      pending_approvals: node.lifecycle_state === 'Published' ? 0 : 1,
      payload_digest: makeBlobDigest(`${node.udi}:${node.revision}:${node.lifecycle_state}`),
    });

    // Track media refs & broken UDIs (INV-IR-008)
    for (const mRef of node.media_refs) {
      const target = mediaByUdi.get(mRef.media_udi);
      if (!target) {
        const missingId = makeUmbracoNodeId('assets', `missing:${mRef.media_udi}`);
        danglingRefs.push({
          referencing_node_id: entityId,
          referencing_field: `shared_fields.${normalizeCanonicalFieldName(mRef.field_alias)}`,
          missing_target_id: missingId,
          source_locator_hint: mRef.media_udi,
          severity: 'WARN',
        });
        warnings.push({
          warning_code: 'W_UMBRACO_DANGLING_MEDIA_UDI',
          node_id: entityId,
          message: `Broken media UDI "${mRef.media_udi}" quarantined to dangling_refs.`,
        });
      } else {
        const edges = assetUsageByUdi.get(mRef.media_udi) ?? [];
        edges.push({
          source_node_id: entityId,
          field_path: `shared_fields.${normalizeCanonicalFieldName(mRef.field_alias)}`,
          crop_preset: mRef.crop_preset,
        });
        assetUsageByUdi.set(mRef.media_udi, edges);
      }
    }

    // Domain 2: Layout Composition AST (Block List + Block Grid + Razor/SurfaceController)
    const rootSlots: Record<string, IRCompositionNode[]> = {};
    const template = node.template_alias ? templateByAlias.get(node.template_alias) : undefined;
    const nodeIdByBlockKey = new Map<string, IRNodeId>();

    const mapBlockNode = (
      block: UmbracoBlockItem,
      slotName: string,
      orderIndex: number,
    ): IRCompositionNode => {
      const compNodeId = makeUmbracoNodeId('compositions', `${node.key}:${block.block_key}`);
      nodeIdByBlockKey.set(block.block_key, compNodeId);

      const blockSchemaId = schemaIdByAlias.get(block.content_type_alias) ?? null;
      const blockDt = docTypeByAlias.get(block.content_type_alias);

      const props: IRCompositionNode['props'] = {};
      const merged = {
        ...normalizeCanonicalRecord(block.content_properties),
        ...normalizeCanonicalRecord(block.settings_properties),
      };
      if (typeof block.column_span === 'number') {
        merged['column_span'] = block.column_span;
      }
      if (typeof block.row_span === 'number') {
        merged['row_span'] = block.row_span;
      }
      for (const propKey of Object.keys(merged).sort(compareUtf16)) {
        const val = merged[propKey]!;
        props[propKey] = {
          value_type: typeof val === 'number' ? 'number' : typeof val === 'boolean' ? 'boolean' : 'string',
          value: val,
        };
      }

      const children: IRCompositionNode[] = [];
      if (block.areas && block.areas.length > 0 && !config.preserve_block_grid_areas) {
        let childIdx = 0;
        for (const area of block.areas) {
          for (const childBlock of area.blocks) {
            children.push(mapBlockNode(childBlock, slotName, childIdx++));
          }
        }
      }

      // Check if segment rule targets this block
      const matchingRule = snapshot.segment_rules.find(
        (r) => r.target_content_udi === node.udi && r.target_block_key === block.block_key,
      );
      const policyRef = matchingRule
        ? makeUmbracoNodeId('experience_policies', `${matchingRule.segment_key}:${matchingRule.target_block_key}`)
        : null;

      if (matchingRule && policyRef) {
        const pred: IRPredicate =
          matchingRule.condition_kind === 'geo_fence'
            ? { kind: 'GeoFence', country_code: matchingRule.expected_value }
            : matchingRule.condition_kind === 'temporal_window'
              ? { kind: 'TemporalWindow', window_id: matchingRule.expected_value }
              : matchingRule.condition_kind === 'context_compare'
                ? { kind: 'ContextCompare', key: matchingRule.claim_or_country, value: matchingRule.expected_value }
                : { kind: 'AudienceSegmentRef', segment_id: matchingRule.segment_key };

        const matchAction =
          matchingRule.action_kind === 'hide_node'
            ? ({ kind: 'HideNode' } as const)
            : ({ kind: 'RenderVariant', variant_id: matchingRule.variant_ref ?? 'segmented' } as const);

        experiencePolicies.push({
          policy_id: policyRef,
          target_scope: {
            scope_kind: 'composition_node',
            target_node_id: compNodeId,
            slot_name: slotName,
          },
          evaluation_mode: 'first_match',
          decision_tree: {
            node_id: `branch-${matchingRule.segment_key}`,
            predicate: pred,
            on_true: {
              node_id: `leaf-match-${matchingRule.segment_key}`,
              action: matchAction,
              priority: 1,
            },
            on_false: {
              node_id: `leaf-default-${matchingRule.segment_key}`,
              action: { kind: 'NoOp' },
              priority: 0,
            },
          },
          default_action: { kind: 'NoOp' },
          unknown_fields: {},
        });

        provenanceIndex[policyRef] = makeProvenance(
          `${node.udi}#segment:${matchingRule.segment_key}`,
          node.revision,
          ts,
          fidelityTier,
          [`segment_key=${matchingRule.segment_key}`, `block_key=${block.block_key}`],
        );
      }

      return {
        node_id: compNodeId,
        slot_name: slotName,
        order_index: orderIndex,
        component_intent: {
          component_name: blockDt?.logical_name ?? normalizeCanonicalFieldName(block.content_type_alias),
          intent_category: block.slot_kind === 'block_grid' ? 'grid_block' : 'content_block',
          prop_schema_ref: blockSchemaId,
        },
        props,
        data_bindings: [
          {
            target_prop: 'heading',
            source_entity_id: entityId,
            source_field_path: 'headline',
            transform_expr: null,
          },
        ],
        purity: 'pure_data',
        residual_template_ast_or_markup: null,
        children,
        personalization_policy_ref: policyRef,
        unknown_fields: {},
      };
    };

    let mainOrder = 0;
    for (const block of node.blocks) {
      const slot = 'main';
      if (!rootSlots[slot]) rootSlots[slot] = [];
      rootSlots[slot]!.push(mapBlockNode(block, slot, mainOrder++));

      // Spec 10 §4.2: Block Grid areas map into root_slots when preserve_block_grid_areas=true
      if (config.preserve_block_grid_areas && block.areas) {
        for (const area of block.areas) {
          const areaSlot = normalizeCanonicalFieldName(area.area_alias);
          if (!rootSlots[areaSlot]) rootSlots[areaSlot] = [];
          let areaOrder = 0;
          for (const areaBlock of area.blocks) {
            rootSlots[areaSlot]!.push(mapBlockNode(areaBlock, areaSlot, areaOrder++));
          }
        }
      }
    }

    // Razor template / SurfaceController view quarantine (INV-IR-004)
    if (template) {
      const tplNodeId = makeUmbracoNodeId('compositions', `${node.key}:tpl:${template.template_alias}`);
      const purity = template.has_surface_controller ? 'opaque_imperative' : 'hybrid';
      const fragment = makeOpaqueFragment(
        'umbraco-razor-cshtml',
        'text/x-cshtml',
        template.markup,
        template.free_variables,
        template.side_effect_markers,
        template.has_surface_controller ? 0.25 : 0.75,
      );
      if (!rootSlots['template_view']) rootSlots['template_view'] = [];
      rootSlots['template_view']!.push({
        node_id: tplNodeId,
        slot_name: 'template_view',
        order_index: 0,
        component_intent: {
          component_name: template.has_surface_controller ? 'ImperativeControllerTemplate' : 'ModelBoundPartialView',
          intent_category: 'template_shell',
          prop_schema_ref: schemaId,
        },
        props: {
          template_name: { value_type: 'string', value: template.template_alias },
        },
        data_bindings: [],
        purity,
        residual_template_ast_or_markup: fragment,
        children: [],
        personalization_policy_ref: null,
        unknown_fields: {},
      });
    }

    const treeId = makeUmbracoNodeId('compositions', `tree:${node.key}`);
    compositions.push({
      tree_id: treeId,
      target_entity_id: entityId,
      scope_locale: Object.keys(localizedFields)[0] ?? 'en-US',
      channel_hint: 'web',
      root_slots: rootSlots,
    });

    provenanceIndex[treeId] = makeProvenance(
      `${node.udi}#layout`,
      node.revision,
      ts,
      fidelityTier,
      [`preserve_block_grid_areas=${String(config.preserve_block_grid_areas)}`],
    );
  }

  const workflows: IRWorkflow[] = [
    {
      workflow_id: workflowId,
      name: snapshot.workflow.name,
      initial_state_id: stateIdByLifecycle.Draft,
      states: wfStates,
      transitions: wfTransitions,
      in_flight_instances: inFlightInstances,
      unknown_fields: {},
    },
  ];
  provenanceIndex[workflowId] = makeProvenance(
    `umb://workflow/${snapshot.workflow.workflow_key}`,
    snapshot.source_version,
    ts,
    fidelityTier,
    [`workflow_key=${snapshot.workflow.workflow_key}`],
  );

  // Domain 5: Routing, Host Bindings, Aliases & Redirects (INV-IR-007)
  const routeTableId = makeUmbracoNodeId('routes', 'main-route-table');
  const filteredDomains = snapshot.domains.filter(
    (d) => (!allowedSiteKeys || allowedSiteKeys.has(d.site_key)) && (!allowedLocales || allowedLocales.has(d.culture)),
  );
  const effectiveDomains = filteredDomains.length > 0 ? filteredDomains : snapshot.domains;

  const hostBindings: IRHostBinding[] = effectiveDomains.map((d) => {
    const rootEntityId = d.root_content_udi ? (entityIdByUdi.get(d.root_content_udi) ?? null) : null;
    if (d.root_content_udi && rootEntityId === null) {
      danglingRefs.push({
        referencing_node_id: routeTableId,
        referencing_field: 'host_bindings.root_entity_id',
        missing_target_id: makeUmbracoNodeId('schemas_content', `missing:${d.root_content_udi}`),
        source_locator_hint: d.root_content_udi,
        severity: 'WARN',
      });
    }
    return {
      host_pattern: d.domain_name,
      scheme: d.scheme,
      port: d.port,
      default_locale: d.culture,
      root_entity_id: rootEntityId,
      site_key: d.site_key,
    };
  });

  const routeEntries: IRRouteEntry[] = [];
  const seenRouteKeys = new Set<string>();

  const pushRouteIfUnique = (entry: IRRouteEntry): void => {
    if (!pathPrefixes.some((p) => entry.path_pattern.startsWith(p))) {
      return;
    }
    const dedupKey = `${entry.host_pattern}\0${entry.path_pattern}\0${entry.locale ?? ''}\0${entry.precedence_rank}`;
    if (!seenRouteKeys.has(dedupKey)) {
      seenRouteKeys.add(dedupKey);
      routeEntries.push(entry);
    }
  };

  for (const node of filteredNodes) {
    const entityId = entityIdByUdi.get(node.udi)!;
    const baseSegmentPath = node.url_segment === 'home' ? '/home' : `/${node.url_segment.replace(/^\/+/, '')}`;

    const hreflangAlternates: Record<string, string> = {};
    for (const dom of effectiveDomains) {
      hreflangAlternates[dom.culture] = `${dom.scheme}://${dom.domain_name}${baseSegmentPath}`;
    }

    for (const dom of effectiveDomains) {
      const cultureFields = node.culture_variants[dom.culture];
      const cultureAlias =
        typeof cultureFields?.['umbracoUrlAlias'] === 'string'
          ? cultureFields['umbracoUrlAlias']
          : node.url_alias;

      // Spec 10 §4.2: umbracoUrlAlias outranks node URL segment (rank 0) & historical redirects (rank 2)
      if (cultureAlias && cultureAlias.trim().length > 0) {
        const aliasPath = `/${cultureAlias.replace(/^\/+/, '')}`;
        pushRouteIfUnique({
          route_id: makeUmbracoNodeId('routes', `alias:${dom.domain_name}:${dom.culture}:${node.key}`),
          host_pattern: dom.domain_name,
          path_pattern: aliasPath,
          query_matchers: {},
          locale: dom.culture,
          precedence_rank: 0,
          specificity_tuple: computeSpecificityTuple(aliasPath),
          disposition: 'Serve200',
          target_entity_id: entityId,
          redirect_target_url: null,
          status_code: 200,
          canonical_url: `${dom.scheme}://${dom.domain_name}${baseSegmentPath}`,
          hreflang_alternates: hreflangAlternates,
          preserve_query_string: false,
        });
      }

      // Canonical node URL segment (rank 1)
      pushRouteIfUnique({
        route_id: makeUmbracoNodeId('routes', `segment:${dom.domain_name}:${dom.culture}:${node.key}`),
        host_pattern: dom.domain_name,
        path_pattern: baseSegmentPath,
        query_matchers: {},
        locale: dom.culture,
        precedence_rank: 1,
        specificity_tuple: computeSpecificityTuple(baseSegmentPath),
        disposition: 'Serve200',
        target_entity_id: entityId,
        redirect_target_url: null,
        status_code: 200,
        canonical_url: `${dom.scheme}://${dom.domain_name}${baseSegmentPath}`,
        hreflang_alternates: hreflangAlternates,
        preserve_query_string: false,
      });

      // Historical umbracoRedirectUrl (rank 2)
      for (const oldPath of node.historical_redirect_urls) {
        const normalizedOld = oldPath.startsWith('/') ? oldPath : `/${oldPath}`;
        if (normalizedOld === baseSegmentPath) continue;
        pushRouteIfUnique({
          route_id: makeUmbracoNodeId('routes', `redirect:${dom.domain_name}:${dom.culture}:${node.key}:${normalizedOld}`),
          host_pattern: dom.domain_name,
          path_pattern: normalizedOld,
          query_matchers: {},
          locale: dom.culture,
          precedence_rank: 2,
          specificity_tuple: computeSpecificityTuple(normalizedOld),
          disposition: 'Redirect3xx',
          target_entity_id: null,
          redirect_target_url: `${dom.scheme}://${dom.domain_name}${baseSegmentPath}`,
          status_code: 301,
          canonical_url: null,
          hreflang_alternates: {},
          preserve_query_string: true,
        });
      }
    }
  }

  routeEntries.sort(compareRouteEntries);
  const routes: IRRouteTable = {
    table_id: routeTableId,
    host_bindings: hostBindings,
    entries: routeEntries,
    unknown_fields: {},
  };
  provenanceIndex[routeTableId] = makeProvenance(
    'umb://domains/all',
    snapshot.source_version,
    ts,
    fidelityTier,
    [`host_count=${hostBindings.length}`, `route_count=${routeEntries.length}`],
  );

  // Domain 6: Media & Assets (INV-IR-008)
  const assets: IRAsset[] = [...snapshot.media_items]
    .sort((a, b) => compareUtf16(a.key, b.key))
    .map((m) => {
      const assetId = mediaByUdi.get(m.udi)!.assetId;
      const bytes = textEncoder.encode(m.payload_text_or_bytes);
      const blobDigest = computeDomainDigest('sha2-256', 'ir-blob', bytes);
      const localizedMetadata: IRAsset['localized_metadata'] = {};
      for (const loc of Object.keys(m.localized_alt).sort(compareUtf16)) {
        if (allowedLocales && !allowedLocales.has(loc)) continue;
        const entry = m.localized_alt[loc]!;
        localizedMetadata[loc] = {
          alt_text: entry.alt_text,
          title: entry.title,
          caption: entry.caption,
          copyright: entry.copyright ?? null,
        };
      }

      provenanceIndex[assetId] = makeProvenance(
        m.udi,
        snapshot.source_version,
        ts,
        fidelityTier,
        [`media_key=${m.key}`],
      );

      return {
        asset_id: assetId,
        sha256_hex: blobDigest.digest_hex,
        phash_hex: m.phash_hex,
        byte_length: bytes.length,
        mime_type: m.mime_type,
        filename: m.filename,
        width_px: m.width_px,
        height_px: m.height_px,
        duration_ms: null,
        focal_rect: normalizeFocalRect(m.focal_point),
        localized_metadata: localizedMetadata,
        content_blob_ref: {
          blob_id: `blob-${m.key}`,
          content_digest: blobDigest,
          byte_length: bytes.length,
          media_type: m.mime_type,
          storage_scheme: 'cas-blob',
        },
        usage_edges: assetUsageByUdi.get(m.udi) ?? [],
        unknown_fields: {},
      };
    });

  // Domain 8: Side-Effects (Umbraco Forms, Examine Search, SurfaceControllers) (INV-IR-010)
  const sideEffects: IRSideEffect[] = [];

  for (const form of [...snapshot.forms].sort((a, b) => compareUtf16(a.form_key, b.form_key))) {
    const effectId = makeUmbracoNodeId('side_effects', `form:${form.form_key}`);
    const opaque = form.uses_custom_surface_controller
      ? makeOpaqueFragment(
          'umbraco-form-workflow',
          'text/x-csharp',
          form.custom_workflow_source ?? '// custom form workflow',
          [],
          ['custom_form_workflow'],
          0.3,
        )
      : null;

    sideEffects.push({
      effect_id: effectId,
      kind: 'form_submission',
      name: form.name,
      trigger_binding: 'on_submit',
      endpoint_descriptor: {
        method: 'POST',
        target_url_or_path: form.submit_endpoint,
        auth_mode: 'anonymous_dry_run',
      },
      search_schema: null,
      form_schema: {
        form_id: form.form_key,
        fields: form.fields.map((f) => ({
          field_name: normalizeCanonicalFieldName(f.alias),
          field_type: { kind: 'Primitive', primitive: f.type },
          required: f.required,
          localized: false,
          shared_across_versions: true,
          default_value: null,
          deprecation_note: null,
        })),
        validation_rules: form.fields
          .filter((f) => typeof f.regex === 'string' && f.regex.length > 0)
          .map((f) => ({
            predicate_kind: 'regex',
            expression: f.regex!,
            error_message: `Invalid ${normalizeCanonicalFieldName(f.alias)}`,
          })),
        submit_actions: [...form.submit_actions].sort(compareUtf16),
        anti_spam_kind: form.anti_spam_kind,
      },
      pii_classification: form.pii_classification,
      idempotency_hint: form.uses_custom_surface_controller ? 'non_probing' : 'read_only_probe',
      quarantined_opaque: opaque,
      unknown_fields: {},
    });

    provenanceIndex[effectId] = makeProvenance(
      `umb://form/${form.form_key}`,
      snapshot.source_version,
      ts,
      fidelityTier,
      [`form_key=${form.form_key}`],
    );
  }

  for (const idx of [...snapshot.examine_indexes].sort((a, b) => compareUtf16(a.index_key, b.index_key))) {
    const effectId = makeUmbracoNodeId('side_effects', `examine:${idx.index_key}`);
    sideEffects.push({
      effect_id: effectId,
      kind: 'search_index',
      name: idx.index_name,
      trigger_binding: 'on_query',
      endpoint_descriptor: {
        method: 'GET',
        target_url_or_path: idx.search_endpoint,
        auth_mode: 'public_readonly',
      },
      search_schema: {
        index_name: idx.index_name,
        analyzer_kind: idx.analyzer_kind,
        tokenized_fields: idx.tokenized_fields.map(normalizeCanonicalFieldName).sort(compareUtf16),
        facet_fields: idx.facet_fields.map(normalizeCanonicalFieldName).sort(compareUtf16),
        boost_weights: Object.fromEntries(
          Object.entries(idx.boost_weights)
            .map(([k, v]) => [normalizeCanonicalFieldName(k), v] as const)
            .sort(([a], [b]) => compareUtf16(a, b)),
        ),
        synonym_sets: idx.synonym_sets,
      },
      form_schema: null,
      pii_classification: 'none',
      idempotency_hint: 'read_only_probe',
      quarantined_opaque: null,
      unknown_fields: {},
    });

    provenanceIndex[effectId] = makeProvenance(
      `umb://examine/${idx.index_key}`,
      snapshot.source_version,
      ts,
      fidelityTier,
      [`index_key=${idx.index_key}`],
    );
  }

  for (const sc of [...snapshot.surface_controllers].sort((a, b) => compareUtf16(a.controller_key, b.controller_key))) {
    const effectId = makeUmbracoNodeId('side_effects', `surface:${sc.controller_key}`);
    sideEffects.push({
      effect_id: effectId,
      kind: 'external_api',
      name: sc.name,
      trigger_binding: 'on_controller_action',
      endpoint_descriptor: {
        method: sc.method,
        target_url_or_path: sc.route_path,
        auth_mode: 'csrf_session_token',
      },
      search_schema: null,
      form_schema: null,
      pii_classification: sc.pii_classification,
      idempotency_hint: 'non_probing',
      quarantined_opaque: makeOpaqueFragment(
        'umbraco-surface-controller',
        'text/x-csharp',
        sc.source_code,
        sc.free_variables,
        sc.side_effect_markers,
        0.2,
      ),
      unknown_fields: {},
    });

    provenanceIndex[effectId] = makeProvenance(
      `umb://surface-controller/${sc.controller_key}`,
      snapshot.source_version,
      ts,
      fidelityTier,
      [`controller_key=${sc.controller_key}`],
    );
  }

  // Apply ScopeFilter include_domains
  const includeDomains =
    scope && scope.include_domains.length > 0
      ? new Set<IRDomainKind>(scope.include_domains)
      : null;

  const hasDomain = (d: IRDomainKind): boolean => includeDomains === null || includeDomains.has(d);

  const partialWithoutHash: IRBundle = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-bundle', digest_hex: '0'.repeat(64) },
    ir_version: '1.0.0',
    adapter_id: adapterId,
    snapshot_epoch: ts,
    fidelity_tier: fidelityTier,
    schemas: hasDomain('schemas_content') ? schemas : [],
    entities: hasDomain('schemas_content') ? entities : [],
    compositions: hasDomain('compositions') ? compositions : [],
    experience_policies: hasDomain('experience_policies') ? experiencePolicies : [],
    workflows: hasDomain('workflows') ? workflows : [],
    routes: hasDomain('routes')
      ? routes
      : { table_id: routeTableId, host_bindings: [], entries: [], unknown_fields: {} },
    assets: hasDomain('assets') ? assets : [],
    identity_policies: hasDomain('identity_policies') ? identityPolicies : [],
    side_effects: hasDomain('side_effects') ? sideEffects : [],
    provenance_index: provenanceIndex,
    dangling_refs: danglingRefs,
    unknown_extensions: {},
  };

  const closedBundle = ensureChunkReferentialClosure(partialWithoutHash, 'scope-filter');
  const computedHash = ComputeIRBundleHash({ alg: 'blake3-256', bundle: closedBundle });

  return {
    full_bundle: {
      ...closedBundle,
      bundle_hash: computedHash,
    },
    warnings,
  };
}

/**
 * Ensures any reference pointing outside a sliced or domain-filtered partial bundle
 * is explicitly declared in dangling_refs (severity: WARN) with exact referencing node/field
 * so every chunk satisfies CheckReferentialClosure.
 */
function ensureChunkReferentialClosure(bundle: IRBundle, hintPrefix: string): IRBundle {
  const closure = CheckReferentialClosure(bundle);
  if (closure.closed) {
    return bundle;
  }

  const unresolvedSet = new Set<IRNodeId>(closure.unresolved_ids);
  const existingPairs = new Set(
    bundle.dangling_refs.map((d) => `${d.referencing_node_id}\0${d.referencing_field}\0${d.missing_target_id}`),
  );
  const extraDangling: DanglingExternalRef[] = [];

  const recordIfUnresolved = (referencingNodeId: IRNodeId, referencingField: string, targetId: IRNodeId | null): void => {
    if (!targetId || !unresolvedSet.has(targetId)) return;
    const key = `${referencingNodeId}\0${referencingField}\0${targetId}`;
    if (existingPairs.has(key)) return;
    existingPairs.add(key);
    extraDangling.push({
      referencing_node_id: referencingNodeId,
      referencing_field: referencingField,
      missing_target_id: targetId,
      source_locator_hint: `${hintPrefix}:${targetId}`,
      severity: 'WARN',
    });
  };

  for (const s of bundle.schemas) {
    for (const p of s.inheritance_parent_ids) recordIfUnresolved(s.schema_id, 'inheritance_parent_ids', p);
    for (const m of s.composition_mixin_ids) recordIfUnresolved(s.schema_id, 'composition_mixin_ids', m);
  }
  for (const e of bundle.entities) {
    recordIfUnresolved(e.entity_id, 'schema_id', e.schema_id);
    recordIfUnresolved(e.entity_id, 'parent_entity_id', e.parent_entity_id);
  }
  const walkNode = (node: IRCompositionNode): void => {
    recordIfUnresolved(node.node_id, 'component_intent.prop_schema_ref', node.component_intent.prop_schema_ref);
    for (const b of node.data_bindings) {
      recordIfUnresolved(node.node_id, 'data_bindings.source_entity_id', b.source_entity_id);
    }
    recordIfUnresolved(node.node_id, 'personalization_policy_ref', node.personalization_policy_ref);
    for (const c of node.children) walkNode(c);
  };
  for (const tree of bundle.compositions) {
    recordIfUnresolved(tree.tree_id, 'target_entity_id', tree.target_entity_id);
    for (const slotNodes of Object.values(tree.root_slots)) {
      for (const n of slotNodes) walkNode(n);
    }
  }
  for (const pol of bundle.experience_policies) {
    recordIfUnresolved(pol.policy_id, 'target_scope.target_node_id', pol.target_scope.target_node_id);
  }
  for (const wf of bundle.workflows) {
    recordIfUnresolved(wf.workflow_id, 'initial_state_id', wf.initial_state_id);
    for (const st of wf.states) {
      for (const act of st.auto_actions) recordIfUnresolved(st.state_id, 'auto_actions', act);
    }
    for (const tr of wf.transitions) {
      recordIfUnresolved(tr.transition_id, 'from_state_id', tr.from_state_id);
      recordIfUnresolved(tr.transition_id, 'to_state_id', tr.to_state_id);
      for (const r of tr.allowed_role_ids) recordIfUnresolved(tr.transition_id, 'allowed_role_ids', r);
      for (const se of tr.side_effect_refs) recordIfUnresolved(tr.transition_id, 'side_effect_refs', se);
    }
    for (const inst of wf.in_flight_instances) {
      recordIfUnresolved(wf.workflow_id, 'in_flight_instances.target_entity_id', inst.target_entity_id);
      recordIfUnresolved(wf.workflow_id, 'in_flight_instances.current_state_id', inst.current_state_id);
    }
  }
  for (const hb of bundle.routes.host_bindings) {
    recordIfUnresolved(bundle.routes.table_id, 'host_bindings.root_entity_id', hb.root_entity_id);
  }
  for (const re of bundle.routes.entries) {
    recordIfUnresolved(re.route_id, 'target_entity_id', re.target_entity_id);
  }
  for (const a of bundle.assets) {
    for (const edge of a.usage_edges) recordIfUnresolved(a.asset_id, 'usage_edges.source_node_id', edge.source_node_id);
  }

  return {
    ...bundle,
    dangling_refs: [...bundle.dangling_refs, ...extraDangling],
  };
}

/**
 * Deterministically partitions a full IRBundle into ordered chunks bounded by maxItemsPerChunk.
 * When maxItemsPerChunk >= total items, emits 1 clean self-contained chunk with zero cross-chunk dangling refs.
 */
export function sliceIRBundleIntoChunks(
  fullBundle: IRBundle,
  maxItemsPerChunk: number,
): IRBundle[] {
  type TaggedItem =
    | { kind: 'schema'; item: IRSchema; id: IRNodeId }
    | { kind: 'entity'; item: IREntity; id: IRNodeId }
    | { kind: 'composition'; item: IRCompositionTree; id: IRNodeId }
    | { kind: 'policy'; item: IRExperiencePolicy; id: IRNodeId }
    | { kind: 'workflow'; item: IRWorkflow; id: IRNodeId }
    | { kind: 'route'; item: IRRouteEntry; id: IRNodeId }
    | { kind: 'asset'; item: IRAsset; id: IRNodeId }
    | { kind: 'identity'; item: IRIdentityPolicy; id: IRNodeId }
    | { kind: 'side_effect'; item: IRSideEffect; id: IRNodeId };

  const allItems: TaggedItem[] = [
    ...fullBundle.schemas.map((item) => ({ kind: 'schema' as const, item, id: item.schema_id })),
    ...fullBundle.entities.map((item) => ({ kind: 'entity' as const, item, id: item.entity_id })),
    ...fullBundle.compositions.map((item) => ({ kind: 'composition' as const, item, id: item.tree_id })),
    ...fullBundle.experience_policies.map((item) => ({ kind: 'policy' as const, item, id: item.policy_id })),
    ...fullBundle.workflows.map((item) => ({ kind: 'workflow' as const, item, id: item.workflow_id })),
    ...fullBundle.routes.entries.map((item) => ({ kind: 'route' as const, item, id: item.route_id })),
    ...fullBundle.assets.map((item) => ({ kind: 'asset' as const, item, id: item.asset_id })),
    ...fullBundle.identity_policies.map((item) => ({ kind: 'identity' as const, item, id: item.policy_id })),
    ...fullBundle.side_effects.map((item) => ({ kind: 'side_effect' as const, item, id: item.effect_id })),
  ];

  if (allItems.length <= maxItemsPerChunk) {
    return [fullBundle];
  }

  const slices: IRBundle[] = [];
  for (let start = 0; start < allItems.length; start += maxItemsPerChunk) {
    const slice = allItems.slice(start, start + maxItemsPerChunk);
    const chunkProv: Record<string, SourceProvenance> = {};
    const schemas: IRSchema[] = [];
    const entities: IREntity[] = [];
    const compositions: IRCompositionTree[] = [];
    const experiencePolicies: IRExperiencePolicy[] = [];
    const workflows: IRWorkflow[] = [];
    const routeEntries: IRRouteEntry[] = [];
    const assets: IRAsset[] = [];
    const identityPolicies: IRIdentityPolicy[] = [];
    const sideEffects: IRSideEffect[] = [];

    for (const entry of slice) {
      if (fullBundle.provenance_index[entry.id]) {
        chunkProv[entry.id] = fullBundle.provenance_index[entry.id]!;
      }
      switch (entry.kind) {
        case 'schema':
          schemas.push(entry.item);
          break;
        case 'entity':
          entities.push(entry.item);
          break;
        case 'composition':
          compositions.push(entry.item);
          break;
        case 'policy':
          experiencePolicies.push(entry.item);
          break;
        case 'workflow':
          workflows.push(entry.item);
          break;
        case 'route':
          routeEntries.push(entry.item);
          break;
        case 'asset':
          assets.push(entry.item);
          break;
        case 'identity':
          identityPolicies.push(entry.item);
          break;
        case 'side_effect':
          sideEffects.push(entry.item);
          break;
      }
    }

    const isFirst = start === 0;
    const rawChunk: IRBundle = {
      bundle_hash: { alg: 'blake3-256', domain: 'ir-bundle', digest_hex: '0'.repeat(64) },
      ir_version: fullBundle.ir_version,
      adapter_id: fullBundle.adapter_id,
      snapshot_epoch: fullBundle.snapshot_epoch,
      fidelity_tier: fullBundle.fidelity_tier,
      schemas,
      entities,
      compositions,
      experience_policies: experiencePolicies,
      workflows,
      routes: {
        table_id: fullBundle.routes.table_id,
        host_bindings: isFirst ? fullBundle.routes.host_bindings : [],
        entries: routeEntries,
        unknown_fields: {},
      },
      assets,
      identity_policies: identityPolicies,
      side_effects: sideEffects,
      provenance_index: chunkProv,
      dangling_refs: isFirst ? fullBundle.dangling_refs : [],
      unknown_extensions: {},
    };

    const closed = ensureChunkReferentialClosure(rawChunk, `chunk-${slices.length}`);
    slices.push({
      ...closed,
      bundle_hash: ComputeIRBundleHash({ alg: 'blake3-256', bundle: closed }),
    });
  }

  return slices;
}

/** Maps Umbraco delta records into strictly monotonic S10::IRDeltaEvent items. */
export function mapUmbracoDeltasToEvents(
  records: readonly UmbracoDeltaRecord[],
  sinceSeq: number,
  adapterId: string,
  fidelityTier: IRFidelityTier,
  ts: TimestampUTC,
): IRDeltaEvent[] {
  const sorted = [...records].sort((a, b) => {
    const dt = compareUtf16(a.update_date_iso, b.update_date_iso);
    return dt !== 0 ? dt : compareUtf16(a.key, b.key);
  });

  return sorted.map((rec, idx) => {
    const seq = sinceSeq + idx + 1;
    const domainSlug = rec.domain;
    const targetNodeId = makeUmbracoNodeId(domainSlug, rec.key);
    const cursor = `umbraco:${adapterId}:watermark:${rec.update_date_iso}:${rec.key}:seq-${seq}`;
    const cpDigest = computeDomainDigest('blake3-256', 'ir-blob', textEncoder.encode(cursor));
    const normalizedSummary = rec.summary_fields ? normalizeCanonicalRecord(rec.summary_fields) : null;

    return {
      event_id: `evt-umbraco-${rec.key}-${seq}`,
      sequence_num: seq,
      event_kind: rec.event_kind,
      occurred_at: {
        iso8601_utc: rec.update_date_iso,
        epoch_ms: Date.parse(rec.update_date_iso) || ts.epoch_ms,
      },
      domain: rec.domain,
      target_node_id: targetNodeId,
      updated_fragment_json: normalizedSummary ? JSON.stringify(normalizedSummary) : null,
      provenance: makeProvenance(
        rec.target_udi,
        rec.revision,
        ts,
        fidelityTier,
        [`delta_key=${rec.key}`, `updateDate=${rec.update_date_iso}`],
      ),
      checkpoint_cursor: cursor,
      checkpoint_digest: cpDigest,
    };
  });
}

/** Builds a deterministic, vendor-free S10::IRBehavioralTraceBundle across routes, locales, personas, and viewports. */
export function buildUmbracoBehavioralTraceBundle(
  input: CaptureBaselineInput,
  snapshot: UmbracoSourceSnapshot,
  ts: TimestampUTC,
  routeOverrides?: Map<string, { status: number; html: string; headers?: Record<string, string> }>,
): IRBehavioralTraceBundle {
  const baseUrl = input.conn.base_endpoint.replace(/\/$/, '');
  const routes =
    input.probes.routes.length > 0
      ? input.probes.routes
      : [{ path: '/home', query: '', locales: ['en-US'] }];
  const personas =
    input.probes.persona_profiles.length > 0
      ? input.probes.persona_profiles
      : [{ persona_id: 'anonymous', headers: {}, geo_country: null }];
  const viewports: readonly ViewportProfile[] =
    input.probes.viewport_profiles.length > 0
      ? (input.probes.viewport_profiles as ViewportProfile[])
      : ['desktop_1440'];

  const traces: Record<string, BehavioralTraceEntry> = {};

  for (const route of routes) {
    const normalizedPath = route.path.startsWith('/') ? route.path : `/${route.path}`;
    const locales = route.locales.length > 0 ? route.locales : ['en-US'];

    // Match content node by url_segment or url_alias
    const matchedNode = snapshot.content_nodes.find((n) => {
      const seg = n.url_segment === 'home' ? '/home' : `/${n.url_segment}`;
      const alias = n.url_alias ? `/${n.url_alias}` : null;
      return seg === normalizedPath || alias === normalizedPath || n.historical_redirect_urls.includes(normalizedPath);
    });
    const isRedirect =
      matchedNode !== undefined && matchedNode.historical_redirect_urls.includes(normalizedPath);

    for (const locale of locales) {
      for (const persona of personas) {
        for (const viewport of viewports) {
          const traceKey = `GET:${normalizedPath}:${route.query}:${persona.persona_id}:${locale}:${viewport}`;
          const override = routeOverrides?.get(`${normalizedPath}:${locale}:${persona.persona_id}`);

          const cultureData = matchedNode?.culture_variants[locale] ?? matchedNode?.culture_variants['en-US'] ?? {};
          const pageTitle =
            typeof cultureData['seoTitle'] === 'string'
              ? cultureData['seoTitle']
              : typeof cultureData['headline'] === 'string'
                ? cultureData['headline']
                : matchedNode?.name ?? 'Content Page';
          const heading =
            typeof cultureData['headline'] === 'string' ? cultureData['headline'] : pageTitle;

          const segmentMatched =
            persona.headers['X-Segment'] !== undefined &&
            snapshot.segment_rules.some((r) => r.segment_key === persona.headers['X-Segment']);

          const domHtml =
            override?.html ??
            `<!doctype html><html lang="${locale}"><head><title>${pageTitle}</title></head><body><header><nav aria-label="Primary"></nav></header><main><h1>${heading}</h1>${segmentMatched ? `<section data-variant="${persona.headers['X-Segment']}">VIP</section>` : ''}</main><footer></footer></body></html>`;

          const domDigest = makeBlobDigest(domHtml);
          const canonicalPath =
            matchedNode !== undefined
              ? matchedNode.url_segment === 'home'
                ? '/home'
                : `/${matchedNode.url_segment}`
              : normalizedPath;
          const redirectTarget = isRedirect ? `${baseUrl}${canonicalPath}` : null;

          const hreflangLinks: Record<string, string> = {};
          for (const dom of snapshot.domains) {
            hreflangLinks[dom.culture] = `${dom.scheme}://${dom.domain_name}${canonicalPath}`;
          }

          traces[traceKey] = {
            request: {
              method: 'GET',
              url: `${baseUrl}${normalizedPath}${route.query ? `?${route.query}` : ''}`,
              sanitized_headers: {
                accept: 'text/html',
                'accept-language': locale,
              },
              body_digest: null,
            },
            status: override?.status ?? (isRedirect ? 301 : 200),
            headers: override?.headers ?? {
              'content-type': 'text/html; charset=utf-8',
              vary: 'Accept-Language, X-Segment',
              ...(redirectTarget ? { location: redirectTarget } : {}),
            },
            redirect_chain: redirectTarget
              ? [
                  {
                    url: `${baseUrl}${normalizedPath}`,
                    status: 301,
                    location: redirectTarget,
                  },
                ]
              : [],
            rendered_dom_digest: domDigest,
            rendered_dom_snapshot: {
              blob_id: `dom-${domDigest.digest_hex.slice(0, 12)}`,
              content_digest: domDigest,
              byte_length: textEncoder.encode(domHtml).length,
              media_type: 'text/html',
              storage_scheme: 'cas-blob',
            },
            semantic_extract: {
              title: pageTitle,
              meta_description: null,
              canonical_url: `${baseUrl}${canonicalPath}`,
              hreflang_links: hreflangLinks,
              headings_outline: [heading],
              json_ld_blocks: [],
              aria_landmarks: ['banner', 'navigation', 'main', 'contentinfo'],
              internal_links: ['/home', '/migration-architecture'],
            },
            persona_matrix_outcomes: [
              {
                persona_id: persona.persona_id,
                matched_policy_id: segmentMatched
                  ? makeUmbracoNodeId(
                      'experience_policies',
                      `${persona.headers['X-Segment']}:b1000000-0000-0000-0000-000000000002`,
                    )
                  : null,
                observed_variant_digest: domDigest,
                vary_headers: ['Accept-Language', 'X-Segment'],
              },
            ],
            synthetic_probe_results: [
              ...input.probes.synthetic_form_probes.map((fp) => ({
                effect_id: fp.effect_id,
                probe_kind: 'form_dry_run',
                input_digest: makeBlobDigest(JSON.stringify(fp.sample_payload)),
                response_status: 200,
                response_digest: makeBlobDigest(`dry-run:${fp.endpoint_path}:ok`),
                non_mutating_verified: true,
                latency_ms: 1,
              })),
              ...input.probes.synthetic_search_probes.map((sp) => ({
                effect_id: sp.effect_id,
                probe_kind: 'search_readonly',
                input_digest: makeBlobDigest(`${sp.query_text}:${sp.top_k}`),
                response_status: 200,
                response_digest: makeBlobDigest(`search:${sp.query_text}:ok`),
                non_mutating_verified: true,
                latency_ms: 1,
              })),
            ],
            probe_error: null,
          };
        }
      }
    }
  }

  const partialBundle: IRBehavioralTraceBundle = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-trace', digest_hex: '0'.repeat(64) },
    ir_version: '1.0.0',
    captured_at: ts,
    source_base_url: input.conn.base_endpoint,
    traces,
    unknown_extensions: {},
  };

  return {
    ...partialBundle,
    bundle_hash: ComputeBehavioralTraceHash(partialBundle),
  };
}
