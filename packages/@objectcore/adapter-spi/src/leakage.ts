import type {
  AdapterCapabilityManifest,
  BehavioralTraceEntry,
  BranchNode,
  ContractExecutionContext,
  IRAsset,
  IRBehavioralTraceBundle,
  IRBundle,
  IRCompositionNode,
  IRCompositionTree,
  IRDecisionTree,
  IREntity,
  IRExperiencePolicy,
  IRFieldSpec,
  IRFieldType,
  IRIdentityPolicy,
  IRPredicate,
  IRRouteEntry,
  IRRouteTable,
  IRSchema,
  IRSideEffect,
  IRWorkflow,
  LeakageAuditInput,
  LeakageAuditReport,
  OpaqueFragment,
  OpaquePredicate,
} from '@objectcore/ir-contracts';
import { createSpiError } from './errors.js';

const EXTENSION_BAG_KEYS = new Set(['unknown_fields', 'unknown_extensions', '_preservedExtensions']);

const VENDOR_KEY_PATTERNS: readonly RegExp[] = [
  /^__(?:renderings|final[_\s]?renderings|security|updated|revision|standard[_\s]?values|created[_\s]?by|lock|workflow|workflow[_\s]?state|source[_\s]?item|template[_\s]?id)$/i,
  /^(?:sitecore|umbraco|optimizely|episerver|contentful|drupal|wordpress|wp|aem|adobe_cq|vendor|proprietary|dxp_vendor)[_:. -]/i,
  /^(?:sitecore|umbraco|optimizely|episerver)(?:Id|Guid|Udi|Key|Template|ContentLink|WorkId|Path|Meta|Props|Data)$/i,
  /^(?:jcr|cq|sling|rep|nt|mix):/i,
  /^umbraco(?:UrlAlias|RedirectUrl|NaviHide|InternalRedirectId|Domains|Member)/,
  /^(?:contentArea|visitorGroup|masterLanguage|workId|contentLink)$/i,
];

const VENDOR_VALUE_PATTERNS: readonly RegExp[] = [
  /^(?:umb|sitecore|episerver|optimizely):\/\//i,
  /^\/sitecore\/(?:content|templates|layout|system|media library)\//i,
  /\b(?:Sitecore\.Data|Sitecore\.Mvc|Umbraco\.Cms|Umbraco\.Core|EPiServer\.Core|Optimizely\.Cms)\b/,
  /\b(?:__Renderings|__Final Renderings)\b/,
];

// Canonical field sets derived from OC-CTR-IR-001, OC-CTR-IR-002, and OC-CTR-SPI-001
const ALLOWED_KEYS = {
  IRBundle: new Set([
    'bundle_hash', 'ir_version', 'adapter_id', 'snapshot_epoch', 'fidelity_tier',
    'schemas', 'entities', 'compositions', 'experience_policies', 'workflows',
    'routes', 'assets', 'identity_policies', 'side_effects', 'provenance_index',
    'dangling_refs', 'unknown_extensions', '_preservedExtensions',
  ]),
  IRDigest: new Set(['alg', 'domain', 'digest_hex']),
  TimestampUTC: new Set(['iso8601_utc', 'epoch_ms']),
  BlobRef: new Set(['blob_id', 'content_digest', 'byte_length', 'media_type', 'storage_scheme']),
  SourceProvenance: new Set([
    'source_system_kind', 'source_locator', 'source_revision', 'source_hash',
    'extracted_at', 'fidelity_tier', 'confidence_score', 'extraction_notes',
  ]),
  DanglingExternalRef: new Set([
    'referencing_node_id', 'referencing_field', 'missing_target_id', 'source_locator_hint', 'severity',
  ]),
  IRSchema: new Set([
    'schema_id', 'logical_name', 'version', 'inheritance_parent_ids',
    'composition_mixin_ids', 'fields', 'unknown_fields', '_preservedExtensions',
  ]),
  IRFieldSpec: new Set([
    'field_name', 'field_type', 'required', 'localized', 'shared_across_versions',
    'default_value', 'deprecation_note',
  ]),
  IRRefinementPredicate: new Set(['predicate_kind', 'expression', 'error_message']),
  IREntity: new Set([
    'entity_id', 'schema_id', 'canonical_slug', 'version_id', 'lifecycle_state_ref',
    'is_fallback_shared', 'localized_fields', 'shared_fields', 'parent_entity_id',
    'unknown_fields', '_preservedExtensions',
  ]),
  IRCompositionTree: new Set([
    'tree_id', 'target_entity_id', 'scope_locale', 'channel_hint', 'root_slots',
  ]),
  IRCompositionNode: new Set([
    'node_id', 'slot_name', 'order_index', 'component_intent', 'props', 'data_bindings',
    'purity', 'residual_template_ast_or_markup', 'children', 'personalization_policy_ref',
    'unknown_fields', '_preservedExtensions',
  ]),
  ComponentSignature: new Set(['component_name', 'intent_category', 'prop_schema_ref']),
  IRTypedValue: new Set(['value_type', 'value']),
  IRDataBinding: new Set(['target_prop', 'source_entity_id', 'source_field_path', 'transform_expr']),
  OpaqueFragment: new Set([
    'fragment_hash', 'media_type', 'source_dialect_hint', 'raw_payload_ref',
    'extracted_free_variables', 'side_effect_markers', 'liftable_confidence',
  ]),
  IRExperiencePolicy: new Set([
    'policy_id', 'target_scope', 'evaluation_mode', 'decision_tree',
    'default_action', 'unknown_fields', '_preservedExtensions',
  ]),
  PolicyScopeRef: new Set(['scope_kind', 'target_node_id', 'slot_name']),
  BranchNode: new Set(['node_id', 'predicate', 'on_true', 'on_false']),
  LeafNode: new Set(['node_id', 'action', 'priority']),
  OpaquePredicate: new Set(['predicate_id', 'fragment_ref', 'fallback_result', 'eval_timeout_ms']),
  IRWorkflow: new Set([
    'workflow_id', 'name', 'initial_state_id', 'states', 'transitions',
    'in_flight_instances', 'unknown_fields', '_preservedExtensions',
  ]),
  IRWorkflowState: new Set(['state_id', 'name', 'is_terminal', 'is_published_equivalent', 'auto_actions']),
  IRWorkflowTransition: new Set([
    'transition_id', 'from_state_id', 'to_state_id', 'trigger_name',
    'allowed_role_ids', 'guard_predicates', 'side_effect_refs', 'requires_comment',
  ]),
  IRInFlightWorkflowSnapshot: new Set([
    'instance_id', 'target_entity_id', 'entity_revision', 'current_state_id',
    'entered_at', 'assigned_principal_refs', 'pending_approvals', 'payload_digest',
  ]),
  IRRouteTable: new Set(['table_id', 'host_bindings', 'entries', 'unknown_fields', '_preservedExtensions']),
  IRHostBinding: new Set(['host_pattern', 'scheme', 'port', 'default_locale', 'root_entity_id', 'site_key']),
  IRRouteEntry: new Set([
    'route_id', 'host_pattern', 'path_pattern', 'query_matchers', 'locale',
    'precedence_rank', 'specificity_tuple', 'disposition', 'target_entity_id',
    'redirect_target_url', 'status_code', 'canonical_url', 'hreflang_alternates',
    'preserve_query_string',
  ]),
  RouteSpecificityTuple: new Set(['exact_literal_segs', 'param_segs', 'wildcard_segs']),
  IRAsset: new Set([
    'asset_id', 'sha256_hex', 'phash_hex', 'byte_length', 'mime_type', 'filename',
    'width_px', 'height_px', 'duration_ms', 'focal_rect', 'localized_metadata',
    'content_blob_ref', 'usage_edges', 'unknown_fields', '_preservedExtensions',
  ]),
  FocalRect: new Set(['x_norm', 'y_norm', 'width_norm', 'height_norm']),
  AssetLocaleMeta: new Set(['alt_text', 'title', 'caption', 'copyright']),
  AssetUsageEdge: new Set(['source_node_id', 'field_path', 'crop_preset']),
  IRIdentityPolicy: new Set([
    'policy_id', 'subject_kind', 'external_role_name', 'oidc_mapping',
    'abac_rules', 'privilege_scope_summary', 'unknown_fields', '_preservedExtensions',
  ]),
  OIDCMappingDescriptor: new Set(['issuer_hint', 'claim_key', 'claim_values', 'suggested_capability_class']),
  IRABACRule: new Set(['resource_selector', 'allowed_actions', 'condition', 'effect']),
  IRSideEffect: new Set([
    'effect_id', 'kind', 'name', 'trigger_binding', 'endpoint_descriptor',
    'search_schema', 'form_schema', 'pii_classification', 'idempotency_hint',
    'quarantined_opaque', 'unknown_fields', '_preservedExtensions',
  ]),
  EndpointDescriptor: new Set(['method', 'target_url_or_path', 'auth_mode']),
  IRSearchIndexSpec: new Set([
    'index_name', 'analyzer_kind', 'tokenized_fields', 'facet_fields',
    'boost_weights', 'synonym_sets',
  ]),
  IRFormSpec: new Set(['form_id', 'fields', 'validation_rules', 'submit_actions', 'anti_spam_kind']),
  IRBehavioralTraceBundle: new Set([
    'bundle_hash', 'ir_version', 'captured_at', 'source_base_url',
    'traces', 'unknown_extensions', '_preservedExtensions',
  ]),
  BehavioralTraceEntry: new Set([
    'request', 'status', 'headers', 'redirect_chain', 'rendered_dom_digest',
    'rendered_dom_snapshot', 'semantic_extract', 'persona_matrix_outcomes',
    'synthetic_probe_results', 'probe_error',
  ]),
  CanonicalHTTPRequest: new Set(['method', 'url', 'sanitized_headers', 'body_digest']),
  RedirectHop: new Set(['url', 'status', 'location']),
  StructuredContentDigest: new Set([
    'title', 'meta_description', 'canonical_url', 'hreflang_links',
    'headings_outline', 'json_ld_blocks', 'aria_landmarks', 'internal_links',
  ]),
  PersonaEvaluationTrace: new Set(['persona_id', 'matched_policy_id', 'observed_variant_digest', 'vary_headers']),
  SideEffectProbeOutcome: new Set([
    'effect_id', 'probe_kind', 'input_digest', 'response_status',
    'response_digest', 'non_mutating_verified', 'latency_ms',
  ]),
  AdapterCapabilityManifest: new Set([
    'adapter_id', 'adapter_semver', 'supported_ir_version', 'supported_domains',
    'fidelity_tier', 'supports_cdc', 'supports_bitemporal_history',
    'supports_behavioral_probing', 'rate_limit_profile', 'declared_degradation_modes',
  ]),
  RateLimitProfile: new Set(['max_rps', 'burst', 'retry_backoff_strategy']),
  DegradationMode: new Set(['fault_kind', 'fallback_behavior', 'preserves_partial_bundle']),
} as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isVendorKey(key: string): boolean {
  return VENDOR_KEY_PATTERNS.some((pattern) => pattern.test(key));
}

function isVendorValue(value: string): boolean {
  return VENDOR_VALUE_PATTERNS.some((pattern) => pattern.test(value));
}

function checkAllowedKeys(
  obj: unknown,
  allowed: ReadonlySet<string>,
  basePath: string,
  leaks: string[],
): void {
  if (!isRecord(obj)) return;
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      leaks.push(`${basePath}.${key}`);
    }
  }
}

function checkStringValue(value: unknown, path: string, leaks: string[]): void {
  if (typeof value === 'string' && isVendorValue(value)) {
    leaks.push(path);
  }
}

function scanArbitraryCanonicalValue(
  value: unknown,
  path: string,
  leaks: string[],
  checkKeysForVendor = true,
): void {
  if (typeof value === 'string') {
    if (isVendorValue(value)) {
      leaks.push(path);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      scanArbitraryCanonicalValue(value[i], `${path}[${i}]`, leaks, checkKeysForVendor);
    }
    return;
  }
  if (isRecord(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (EXTENSION_BAG_KEYS.has(k)) continue;
      if (checkKeysForVendor && isVendorKey(k)) {
        leaks.push(`${path}.${k}`);
        continue;
      }
      scanArbitraryCanonicalValue(v, `${path}.${k}`, leaks, checkKeysForVendor);
    }
  }
}

function auditOpaqueFragment(fragment: OpaqueFragment | null | undefined, path: string, leaks: string[]): void {
  if (!fragment) return;
  checkAllowedKeys(fragment, ALLOWED_KEYS.OpaqueFragment, path, leaks);
  // source_dialect_hint, raw_payload_ref, extracted_free_variables, side_effect_markers are quarantined
  checkAllowedKeys(fragment.fragment_hash, ALLOWED_KEYS.IRDigest, `${path}.fragment_hash`, leaks);
  checkAllowedKeys(fragment.raw_payload_ref, ALLOWED_KEYS.BlobRef, `${path}.raw_payload_ref`, leaks);
  checkAllowedKeys(
    fragment.raw_payload_ref?.content_digest,
    ALLOWED_KEYS.IRDigest,
    `${path}.raw_payload_ref.content_digest`,
    leaks,
  );
}

function auditFieldType(fieldType: IRFieldType | undefined, path: string, leaks: string[]): void {
  if (!fieldType || !isRecord(fieldType)) return;
  scanArbitraryCanonicalValue(fieldType, path, leaks, true);
}

function auditFieldSpec(spec: IRFieldSpec, path: string, leaks: string[]): void {
  checkAllowedKeys(spec, ALLOWED_KEYS.IRFieldSpec, path, leaks);
  checkStringValue(spec.field_name, `${path}.field_name`, leaks);
  if (isVendorKey(spec.field_name)) {
    leaks.push(`${path}.field_name`);
  }
  auditFieldType(spec.field_type, `${path}.field_type`, leaks);
  scanArbitraryCanonicalValue(spec.default_value, `${path}.default_value`, leaks, true);
  checkStringValue(spec.deprecation_note, `${path}.deprecation_note`, leaks);
}

function isOpaquePredicate(predicate: IRPredicate): predicate is OpaquePredicate {
  return 'fragment_ref' in predicate && !('kind' in predicate);
}

function isBranchNode(tree: IRDecisionTree): tree is BranchNode {
  return 'predicate' in tree;
}

function auditPredicate(predicate: IRPredicate | null | undefined, path: string, leaks: string[]): void {
  if (!predicate || typeof predicate !== 'object') return;
  if (isOpaquePredicate(predicate)) {
    checkAllowedKeys(predicate, ALLOWED_KEYS.OpaquePredicate, path, leaks);
    checkStringValue(predicate.predicate_id, `${path}.predicate_id`, leaks);
    auditOpaqueFragment(predicate.fragment_ref, `${path}.fragment_ref`, leaks);
    return;
  }
  for (const [k, v] of Object.entries(predicate)) {
    if (isVendorKey(k)) {
      leaks.push(`${path}.${k}`);
      continue;
    }
    if (k === 'left' || k === 'right' || k === 'operand') {
      auditPredicate(v as IRPredicate, `${path}.${k}`, leaks);
    } else if ((k === 'operands' || k === 'children') && Array.isArray(v)) {
      v.forEach((child, idx) => auditPredicate(child as IRPredicate, `${path}.${k}[${idx}]`, leaks));
    } else {
      scanArbitraryCanonicalValue(v, `${path}.${k}`, leaks, true);
    }
  }
}

function auditDecisionTree(tree: IRDecisionTree | undefined, path: string, leaks: string[]): void {
  if (!tree || typeof tree !== 'object') return;
  if (isBranchNode(tree)) {
    checkAllowedKeys(tree, ALLOWED_KEYS.BranchNode, path, leaks);
    auditPredicate(tree.predicate, `${path}.predicate`, leaks);
    auditDecisionTree(tree.on_true, `${path}.on_true`, leaks);
    auditDecisionTree(tree.on_false, `${path}.on_false`, leaks);
  } else {
    checkAllowedKeys(tree, ALLOWED_KEYS.LeafNode, path, leaks);
    scanArbitraryCanonicalValue(tree.action, `${path}.action`, leaks, true);
  }
}

function auditCompositionNode(node: IRCompositionNode, path: string, leaks: string[]): void {
  checkAllowedKeys(node, ALLOWED_KEYS.IRCompositionNode, path, leaks);
  checkStringValue(node.node_id, `${path}.node_id`, leaks);
  checkStringValue(node.slot_name, `${path}.slot_name`, leaks);
  checkStringValue(node.personalization_policy_ref, `${path}.personalization_policy_ref`, leaks);

  if (node.component_intent) {
    checkAllowedKeys(node.component_intent, ALLOWED_KEYS.ComponentSignature, `${path}.component_intent`, leaks);
    checkStringValue(node.component_intent.component_name, `${path}.component_intent.component_name`, leaks);
    checkStringValue(node.component_intent.intent_category, `${path}.component_intent.intent_category`, leaks);
    checkStringValue(node.component_intent.prop_schema_ref, `${path}.component_intent.prop_schema_ref`, leaks);
  }

  if (isRecord(node.props)) {
    for (const [propKey, propVal] of Object.entries(node.props)) {
      const propPath = `${path}.props.${propKey}`;
      if (isVendorKey(propKey)) {
        leaks.push(propPath);
        continue;
      }
      checkAllowedKeys(propVal, ALLOWED_KEYS.IRTypedValue, propPath, leaks);
      if (isRecord(propVal)) {
        checkStringValue(propVal.value_type, `${propPath}.value_type`, leaks);
        scanArbitraryCanonicalValue(propVal.value, `${propPath}.value`, leaks, true);
      }
    }
  }

  if (Array.isArray(node.data_bindings)) {
    node.data_bindings.forEach((binding, idx) => {
      const bPath = `${path}.data_bindings[${idx}]`;
      checkAllowedKeys(binding, ALLOWED_KEYS.IRDataBinding, bPath, leaks);
      checkStringValue(binding.target_prop, `${bPath}.target_prop`, leaks);
      checkStringValue(binding.source_entity_id, `${bPath}.source_entity_id`, leaks);
      checkStringValue(binding.source_field_path, `${bPath}.source_field_path`, leaks);
      if (isVendorKey(binding.source_field_path)) {
        leaks.push(`${bPath}.source_field_path`);
      }
      checkStringValue(binding.transform_expr, `${bPath}.transform_expr`, leaks);
    });
  }

  auditOpaqueFragment(
    node.residual_template_ast_or_markup,
    `${path}.residual_template_ast_or_markup`,
    leaks,
  );

  if (Array.isArray(node.children)) {
    node.children.forEach((child, idx) => auditCompositionNode(child, `${path}.children[${idx}]`, leaks));
  }
}

function auditSchema(schema: IRSchema, path: string, leaks: string[]): void {
  checkAllowedKeys(schema, ALLOWED_KEYS.IRSchema, path, leaks);
  checkStringValue(schema.schema_id, `${path}.schema_id`, leaks);
  checkStringValue(schema.logical_name, `${path}.logical_name`, leaks);
  if (Array.isArray(schema.fields)) {
    schema.fields.forEach((field, idx) => auditFieldSpec(field, `${path}.fields[${idx}]`, leaks));
  }
}

function auditEntity(entity: IREntity, path: string, leaks: string[]): void {
  checkAllowedKeys(entity, ALLOWED_KEYS.IREntity, path, leaks);
  checkStringValue(entity.entity_id, `${path}.entity_id`, leaks);
  checkStringValue(entity.schema_id, `${path}.schema_id`, leaks);
  checkStringValue(entity.canonical_slug, `${path}.canonical_slug`, leaks);
  checkStringValue(entity.lifecycle_state_ref, `${path}.lifecycle_state_ref`, leaks);
  checkStringValue(entity.parent_entity_id, `${path}.parent_entity_id`, leaks);
  scanArbitraryCanonicalValue(entity.shared_fields, `${path}.shared_fields`, leaks, true);
  if (isRecord(entity.localized_fields)) {
    for (const [locale, fields] of Object.entries(entity.localized_fields)) {
      scanArbitraryCanonicalValue(fields, `${path}.localized_fields.${locale}`, leaks, true);
    }
  }
}

function auditCompositionTree(tree: IRCompositionTree, path: string, leaks: string[]): void {
  checkAllowedKeys(tree, ALLOWED_KEYS.IRCompositionTree, path, leaks);
  checkStringValue(tree.tree_id, `${path}.tree_id`, leaks);
  checkStringValue(tree.target_entity_id, `${path}.target_entity_id`, leaks);
  checkStringValue(tree.channel_hint, `${path}.channel_hint`, leaks);
  if (isRecord(tree.root_slots)) {
    for (const [slotName, nodes] of Object.entries(tree.root_slots)) {
      if (isVendorKey(slotName)) {
        leaks.push(`${path}.root_slots.${slotName}`);
      }
      if (Array.isArray(nodes)) {
        nodes.forEach((node, idx) =>
          auditCompositionNode(node, `${path}.root_slots.${slotName}[${idx}]`, leaks),
        );
      }
    }
  }
}

function auditExperiencePolicy(policy: IRExperiencePolicy, path: string, leaks: string[]): void {
  checkAllowedKeys(policy, ALLOWED_KEYS.IRExperiencePolicy, path, leaks);
  checkStringValue(policy.policy_id, `${path}.policy_id`, leaks);
  checkAllowedKeys(policy.target_scope, ALLOWED_KEYS.PolicyScopeRef, `${path}.target_scope`, leaks);
  auditDecisionTree(policy.decision_tree, `${path}.decision_tree`, leaks);
  scanArbitraryCanonicalValue(policy.default_action, `${path}.default_action`, leaks, true);
}

function auditWorkflow(wf: IRWorkflow, path: string, leaks: string[]): void {
  checkAllowedKeys(wf, ALLOWED_KEYS.IRWorkflow, path, leaks);
  checkStringValue(wf.workflow_id, `${path}.workflow_id`, leaks);
  checkStringValue(wf.name, `${path}.name`, leaks);
  if (Array.isArray(wf.states)) {
    wf.states.forEach((s, idx) => {
      checkAllowedKeys(s, ALLOWED_KEYS.IRWorkflowState, `${path}.states[${idx}]`, leaks);
      checkStringValue(s.state_id, `${path}.states[${idx}].state_id`, leaks);
      checkStringValue(s.name, `${path}.states[${idx}].name`, leaks);
    });
  }
  if (Array.isArray(wf.transitions)) {
    wf.transitions.forEach((t, idx) => {
      const tPath = `${path}.transitions[${idx}]`;
      checkAllowedKeys(t, ALLOWED_KEYS.IRWorkflowTransition, tPath, leaks);
      checkStringValue(t.transition_id, `${tPath}.transition_id`, leaks);
      checkStringValue(t.trigger_name, `${tPath}.trigger_name`, leaks);
      if (Array.isArray(t.guard_predicates)) {
        t.guard_predicates.forEach((p, pIdx) => auditPredicate(p, `${tPath}.guard_predicates[${pIdx}]`, leaks));
      }
    });
  }
  if (Array.isArray(wf.in_flight_instances)) {
    wf.in_flight_instances.forEach((inst, idx) => {
      const iPath = `${path}.in_flight_instances[${idx}]`;
      checkAllowedKeys(inst, ALLOWED_KEYS.IRInFlightWorkflowSnapshot, iPath, leaks);
      checkAllowedKeys(inst.entered_at, ALLOWED_KEYS.TimestampUTC, `${iPath}.entered_at`, leaks);
      checkAllowedKeys(inst.payload_digest, ALLOWED_KEYS.IRDigest, `${iPath}.payload_digest`, leaks);
    });
  }
}

function auditRouteTable(routes: IRRouteTable, path: string, leaks: string[]): void {
  checkAllowedKeys(routes, ALLOWED_KEYS.IRRouteTable, path, leaks);
  checkStringValue(routes.table_id, `${path}.table_id`, leaks);
  if (Array.isArray(routes.host_bindings)) {
    routes.host_bindings.forEach((hb, idx) => {
      checkAllowedKeys(hb, ALLOWED_KEYS.IRHostBinding, `${path}.host_bindings[${idx}]`, leaks);
      checkStringValue(hb.host_pattern, `${path}.host_bindings[${idx}].host_pattern`, leaks);
      checkStringValue(hb.site_key, `${path}.host_bindings[${idx}].site_key`, leaks);
    });
  }
  if (Array.isArray(routes.entries)) {
    routes.entries.forEach((entry: IRRouteEntry, idx) => {
      const ePath = `${path}.entries[${idx}]`;
      checkAllowedKeys(entry, ALLOWED_KEYS.IRRouteEntry, ePath, leaks);
      checkAllowedKeys(entry.specificity_tuple, ALLOWED_KEYS.RouteSpecificityTuple, `${ePath}.specificity_tuple`, leaks);
      checkStringValue(entry.route_id, `${ePath}.route_id`, leaks);
      checkStringValue(entry.path_pattern, `${ePath}.path_pattern`, leaks);
      checkStringValue(entry.redirect_target_url, `${ePath}.redirect_target_url`, leaks);
      checkStringValue(entry.canonical_url, `${ePath}.canonical_url`, leaks);
      scanArbitraryCanonicalValue(entry.query_matchers, `${ePath}.query_matchers`, leaks, true);
      scanArbitraryCanonicalValue(entry.hreflang_alternates, `${ePath}.hreflang_alternates`, leaks, true);
    });
  }
}

function auditAsset(asset: IRAsset, path: string, leaks: string[]): void {
  checkAllowedKeys(asset, ALLOWED_KEYS.IRAsset, path, leaks);
  checkStringValue(asset.asset_id, `${path}.asset_id`, leaks);
  checkStringValue(asset.filename, `${path}.filename`, leaks);
  if (asset.focal_rect) {
    checkAllowedKeys(asset.focal_rect, ALLOWED_KEYS.FocalRect, `${path}.focal_rect`, leaks);
  }
  if (isRecord(asset.localized_metadata)) {
    for (const [loc, meta] of Object.entries(asset.localized_metadata)) {
      checkAllowedKeys(meta, ALLOWED_KEYS.AssetLocaleMeta, `${path}.localized_metadata.${loc}`, leaks);
      scanArbitraryCanonicalValue(meta, `${path}.localized_metadata.${loc}`, leaks, true);
    }
  }
  if (asset.content_blob_ref) {
    checkAllowedKeys(asset.content_blob_ref, ALLOWED_KEYS.BlobRef, `${path}.content_blob_ref`, leaks);
    checkAllowedKeys(asset.content_blob_ref.content_digest, ALLOWED_KEYS.IRDigest, `${path}.content_blob_ref.content_digest`, leaks);
  }
  if (Array.isArray(asset.usage_edges)) {
    asset.usage_edges.forEach((edge, idx) => {
      checkAllowedKeys(edge, ALLOWED_KEYS.AssetUsageEdge, `${path}.usage_edges[${idx}]`, leaks);
      checkStringValue(edge.source_node_id, `${path}.usage_edges[${idx}].source_node_id`, leaks);
      checkStringValue(edge.field_path, `${path}.usage_edges[${idx}].field_path`, leaks);
    });
  }
}

function auditIdentityPolicy(policy: IRIdentityPolicy, path: string, leaks: string[]): void {
  checkAllowedKeys(policy, ALLOWED_KEYS.IRIdentityPolicy, path, leaks);
  checkStringValue(policy.policy_id, `${path}.policy_id`, leaks);
  checkStringValue(policy.external_role_name, `${path}.external_role_name`, leaks);
  if (policy.oidc_mapping) {
    checkAllowedKeys(policy.oidc_mapping, ALLOWED_KEYS.OIDCMappingDescriptor, `${path}.oidc_mapping`, leaks);
  }
  if (Array.isArray(policy.abac_rules)) {
    policy.abac_rules.forEach((rule, idx) => {
      const rPath = `${path}.abac_rules[${idx}]`;
      checkAllowedKeys(rule, ALLOWED_KEYS.IRABACRule, rPath, leaks);
      checkStringValue(rule.resource_selector, `${rPath}.resource_selector`, leaks);
      auditPredicate(rule.condition, `${rPath}.condition`, leaks);
    });
  }
}

function auditSideEffect(effect: IRSideEffect, path: string, leaks: string[]): void {
  checkAllowedKeys(effect, ALLOWED_KEYS.IRSideEffect, path, leaks);
  checkStringValue(effect.effect_id, `${path}.effect_id`, leaks);
  checkStringValue(effect.name, `${path}.name`, leaks);
  checkStringValue(effect.trigger_binding, `${path}.trigger_binding`, leaks);
  if (effect.endpoint_descriptor) {
    checkAllowedKeys(effect.endpoint_descriptor, ALLOWED_KEYS.EndpointDescriptor, `${path}.endpoint_descriptor`, leaks);
    checkStringValue(effect.endpoint_descriptor.target_url_or_path, `${path}.endpoint_descriptor.target_url_or_path`, leaks);
  }
  if (effect.search_schema) {
    checkAllowedKeys(effect.search_schema, ALLOWED_KEYS.IRSearchIndexSpec, `${path}.search_schema`, leaks);
    scanArbitraryCanonicalValue(effect.search_schema, `${path}.search_schema`, leaks, true);
  }
  if (effect.form_schema) {
    checkAllowedKeys(effect.form_schema, ALLOWED_KEYS.IRFormSpec, `${path}.form_schema`, leaks);
    if (Array.isArray(effect.form_schema.fields)) {
      effect.form_schema.fields.forEach((f, idx) =>
        auditFieldSpec(f, `${path}.form_schema.fields[${idx}]`, leaks),
      );
    }
    if (Array.isArray(effect.form_schema.validation_rules)) {
      effect.form_schema.validation_rules.forEach((r, idx) =>
        checkAllowedKeys(r, ALLOWED_KEYS.IRRefinementPredicate, `${path}.form_schema.validation_rules[${idx}]`, leaks),
      );
    }
  }
  auditOpaqueFragment(effect.quarantined_opaque, `${path}.quarantined_opaque`, leaks);
}

function auditBundle(bundle: IRBundle, leaks: string[]): void {
  checkAllowedKeys(bundle, ALLOWED_KEYS.IRBundle, 'bundle', leaks);
  checkAllowedKeys(bundle.bundle_hash, ALLOWED_KEYS.IRDigest, 'bundle.bundle_hash', leaks);
  checkAllowedKeys(bundle.snapshot_epoch, ALLOWED_KEYS.TimestampUTC, 'bundle.snapshot_epoch', leaks);

  bundle.schemas?.forEach((s, i) => auditSchema(s, `bundle.schemas[${i}]`, leaks));
  bundle.entities?.forEach((e, i) => auditEntity(e, `bundle.entities[${i}]`, leaks));
  bundle.compositions?.forEach((c, i) => auditCompositionTree(c, `bundle.compositions[${i}]`, leaks));
  bundle.experience_policies?.forEach((p, i) => auditExperiencePolicy(p, `bundle.experience_policies[${i}]`, leaks));
  bundle.workflows?.forEach((w, i) => auditWorkflow(w, `bundle.workflows[${i}]`, leaks));
  if (bundle.routes) {
    auditRouteTable(bundle.routes, 'bundle.routes', leaks);
  }
  bundle.assets?.forEach((a, i) => auditAsset(a, `bundle.assets[${i}]`, leaks));
  bundle.identity_policies?.forEach((p, i) => auditIdentityPolicy(p, `bundle.identity_policies[${i}]`, leaks));
  bundle.side_effects?.forEach((se, i) => auditSideEffect(se, `bundle.side_effects[${i}]`, leaks));

  // SourceProvenance records in provenance_index are quarantined containers:
  // validate structural keys only while excluding source_system_kind, source_locator, source_revision, extraction_notes values.
  if (isRecord(bundle.provenance_index)) {
    for (const [nodeId, prov] of Object.entries(bundle.provenance_index)) {
      const pPath = `bundle.provenance_index.${nodeId}`;
      checkAllowedKeys(prov, ALLOWED_KEYS.SourceProvenance, pPath, leaks);
      if (isRecord(prov)) {
        checkAllowedKeys(prov.source_hash, ALLOWED_KEYS.IRDigest, `${pPath}.source_hash`, leaks);
        checkAllowedKeys(prov.extracted_at, ALLOWED_KEYS.TimestampUTC, `${pPath}.extracted_at`, leaks);
      }
    }
  }

  bundle.dangling_refs?.forEach((ref, i) => {
    checkAllowedKeys(ref, ALLOWED_KEYS.DanglingExternalRef, `bundle.dangling_refs[${i}]`, leaks);
  });
}

function auditTraceEntry(entry: BehavioralTraceEntry, path: string, leaks: string[]): void {
  checkAllowedKeys(entry, ALLOWED_KEYS.BehavioralTraceEntry, path, leaks);
  if (entry.request) {
    checkAllowedKeys(entry.request, ALLOWED_KEYS.CanonicalHTTPRequest, `${path}.request`, leaks);
    checkAllowedKeys(entry.request.body_digest, ALLOWED_KEYS.IRDigest, `${path}.request.body_digest`, leaks);
    scanArbitraryCanonicalValue(entry.request.sanitized_headers, `${path}.request.sanitized_headers`, leaks, true);
  }
  scanArbitraryCanonicalValue(entry.headers, `${path}.headers`, leaks, true);
  entry.redirect_chain?.forEach((hop, idx) => {
    checkAllowedKeys(hop, ALLOWED_KEYS.RedirectHop, `${path}.redirect_chain[${idx}]`, leaks);
    checkStringValue(hop.url, `${path}.redirect_chain[${idx}].url`, leaks);
    checkStringValue(hop.location, `${path}.redirect_chain[${idx}].location`, leaks);
  });
  checkAllowedKeys(entry.rendered_dom_digest, ALLOWED_KEYS.IRDigest, `${path}.rendered_dom_digest`, leaks);
  if (entry.rendered_dom_snapshot) {
    checkAllowedKeys(entry.rendered_dom_snapshot, ALLOWED_KEYS.BlobRef, `${path}.rendered_dom_snapshot`, leaks);
    checkAllowedKeys(
      entry.rendered_dom_snapshot.content_digest,
      ALLOWED_KEYS.IRDigest,
      `${path}.rendered_dom_snapshot.content_digest`,
      leaks,
    );
  }
  if (entry.semantic_extract) {
    const sPath = `${path}.semantic_extract`;
    checkAllowedKeys(entry.semantic_extract, ALLOWED_KEYS.StructuredContentDigest, sPath, leaks);
    scanArbitraryCanonicalValue(entry.semantic_extract.json_ld_blocks, `${sPath}.json_ld_blocks`, leaks, true);
    scanArbitraryCanonicalValue(entry.semantic_extract.hreflang_links, `${sPath}.hreflang_links`, leaks, true);
  }
  entry.persona_matrix_outcomes?.forEach((p, idx) => {
    checkAllowedKeys(p, ALLOWED_KEYS.PersonaEvaluationTrace, `${path}.persona_matrix_outcomes[${idx}]`, leaks);
    checkAllowedKeys(
      p.observed_variant_digest,
      ALLOWED_KEYS.IRDigest,
      `${path}.persona_matrix_outcomes[${idx}].observed_variant_digest`,
      leaks,
    );
  });
  entry.synthetic_probe_results?.forEach((r, idx) => {
    checkAllowedKeys(r, ALLOWED_KEYS.SideEffectProbeOutcome, `${path}.synthetic_probe_results[${idx}]`, leaks);
    checkAllowedKeys(r.input_digest, ALLOWED_KEYS.IRDigest, `${path}.synthetic_probe_results[${idx}].input_digest`, leaks);
    checkAllowedKeys(
      r.response_digest,
      ALLOWED_KEYS.IRDigest,
      `${path}.synthetic_probe_results[${idx}].response_digest`,
      leaks,
    );
  });
}

function auditTraceBundle(traceBundle: IRBehavioralTraceBundle, leaks: string[]): void {
  checkAllowedKeys(traceBundle, ALLOWED_KEYS.IRBehavioralTraceBundle, 'trace_bundle', leaks);
  checkAllowedKeys(traceBundle.bundle_hash, ALLOWED_KEYS.IRDigest, 'trace_bundle.bundle_hash', leaks);
  checkAllowedKeys(traceBundle.captured_at, ALLOWED_KEYS.TimestampUTC, 'trace_bundle.captured_at', leaks);
  if (isRecord(traceBundle.traces)) {
    for (const [key, entry] of Object.entries(traceBundle.traces)) {
      auditTraceEntry(entry, `trace_bundle.traces[${JSON.stringify(key)}]`, leaks);
    }
  }
}

function auditManifest(manifest: AdapterCapabilityManifest, leaks: string[]): void {
  checkAllowedKeys(manifest, ALLOWED_KEYS.AdapterCapabilityManifest, 'manifest', leaks);
  if (manifest.rate_limit_profile) {
    checkAllowedKeys(manifest.rate_limit_profile, ALLOWED_KEYS.RateLimitProfile, 'manifest.rate_limit_profile', leaks);
  }
  if (Array.isArray(manifest.declared_degradation_modes)) {
    manifest.declared_degradation_modes.forEach((mode, idx) => {
      checkAllowedKeys(mode, ALLOWED_KEYS.DegradationMode, `manifest.declared_degradation_modes[${idx}]`, leaks);
    });
  }
}

/**
 * OC-CTR-SPI-002 AuditZeroVendorLeakage (INV-SPI-001):
 * Walks IRBundle, IRBehavioralTraceBundle, and AdapterCapabilityManifest ASTs
 * excluding SourceProvenance, OpaqueFragment quarantine fields, and unknown_fields/unknown_extensions,
 * reporting any vendor-proprietary fields or leaked vendor identifiers outside quarantine boundaries.
 */
export function AuditZeroVendorLeakage(
  input: LeakageAuditInput,
  _ctx?: ContractExecutionContext,
): LeakageAuditReport {
  const leaks: string[] = [];

  if (input.bundle) {
    auditBundle(input.bundle, leaks);
  }
  if (input.trace_bundle) {
    auditTraceBundle(input.trace_bundle, leaks);
  }
  if (input.manifest) {
    auditManifest(input.manifest, leaks);
  }

  const uniqueSorted = Array.from(new Set(leaks)).sort();
  return {
    clean: uniqueSorted.length === 0,
    leaked_paths: uniqueSorted,
  };
}

/**
 * Enforcing helper that throws E_SPI_VENDOR_LEAKAGE_DETECTED if AuditZeroVendorLeakage reports any leaks.
 */
export function assertZeroVendorLeakage(input: LeakageAuditInput, adapterId?: string): void {
  const report = AuditZeroVendorLeakage(input);
  if (!report.clean) {
    throw createSpiError(
      'E_SPI_VENDOR_LEAKAGE_DETECTED',
      `Vendor-proprietary fields or identifiers leaked outside quarantine/extension bags at: ${report.leaked_paths.join(', ')}`,
      adapterId ?? input.manifest?.adapter_id,
    );
  }
}
