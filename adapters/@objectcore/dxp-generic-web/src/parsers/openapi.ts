import type {
  IRCanonicalValue,
  IRFieldSpec,
  IRFieldType,
  IRRefinementPredicate,
  IRSchema,
  TimestampUTC,
} from '@objectcore/ir-contracts';
import {
  computeSpecificityTuple,
  emptyUnknownBag,
  makeNodeId,
  makeProvenance,
  normalizeUrlHostAndPath,
} from '../id-utils.js';
import type { OpenApiDocFixture } from '../types.js';
import type { ExtractedIRSet } from './extracted-set.js';

function mapOpenApiPropToFieldType(
  prop: Record<string, unknown>,
  schemasByName: Map<string, string>,
): IRFieldType {
  if (typeof prop.$ref === 'string') {
    const refName = prop.$ref.split('/').pop() ?? 'ReferencedType';
    const refSchemaId = schemasByName.get(refName);
    return {
      kind: 'Product',
      schema_ref: refSchemaId ?? refName,
    };
  }
  if (Array.isArray(prop.oneOf) || Array.isArray(prop.anyOf)) {
    const rawVariants = (prop.oneOf ?? prop.anyOf) as Array<Record<string, unknown>>;
    return {
      kind: 'Sum',
      variants: rawVariants.map((v) => mapOpenApiPropToFieldType(v, schemasByName)),
    };
  }

  const predicates: IRRefinementPredicate[] = [];
  if (typeof prop.minLength === 'number') {
    predicates.push({
      predicate_kind: 'length_min',
      expression: `len >= ${prop.minLength}`,
      error_message: `Minimum length is ${prop.minLength}`,
    });
  }
  if (typeof prop.maxLength === 'number') {
    predicates.push({
      predicate_kind: 'length_max',
      expression: `len <= ${prop.maxLength}`,
      error_message: `Maximum length is ${prop.maxLength}`,
    });
  }
  if (typeof prop.pattern === 'string' && prop.pattern.length > 0) {
    predicates.push({
      predicate_kind: 'regex',
      expression: prop.pattern,
      error_message: null,
    });
  }
  if (Array.isArray(prop.enum) && prop.enum.length > 0) {
    predicates.push({
      predicate_kind: 'enum',
      expression: prop.enum.map((v) => String(v)).join('|'),
      error_message: null,
    });
  }
  if (typeof prop.minimum === 'number') {
    predicates.push({
      predicate_kind: 'range_min',
      expression: `val >= ${prop.minimum}`,
      error_message: null,
    });
  }
  if (typeof prop.maximum === 'number') {
    predicates.push({
      predicate_kind: 'range_max',
      expression: `val <= ${prop.maximum}`,
      error_message: null,
    });
  }

  let base: IRFieldType;
  const t = typeof prop.type === 'string' ? prop.type : 'string';
  if (t === 'array') {
    const items = (prop.items && typeof prop.items === 'object' ? prop.items : { type: 'string' }) as Record<string, unknown>;
    base = {
      kind: 'Collection',
      element_type: mapOpenApiPropToFieldType(items, schemasByName),
    };
  } else if (t === 'object') {
    base = { kind: 'Product', fields: [] };
  } else if (t === 'integer' || t === 'number' || t === 'boolean' || t === 'string') {
    base = { kind: 'Primitive', primitive: t };
  } else {
    base = { kind: 'UnknownType', source_type_hint: t };
  }

  if (predicates.length > 0) {
    return {
      kind: 'Refinement',
      base,
      predicates,
    };
  }
  return base;
}

function buildFieldSpecsFromSchema(
  schemaDef: Record<string, unknown>,
  schemasByName: Map<string, string>,
): IRFieldSpec[] {
  const properties = (schemaDef.properties && typeof schemaDef.properties === 'object'
    ? schemaDef.properties
    : {}) as Record<string, Record<string, unknown>>;
  const requiredSet = new Set<string>(
    Array.isArray(schemaDef.required) ? schemaDef.required.map((r) => String(r)) : [],
  );

  const fields: IRFieldSpec[] = [];
  for (const propName of Object.keys(properties).sort()) {
    const prop = properties[propName] ?? {};
    const defaultVal = prop.default !== undefined ? (prop.default as IRCanonicalValue) : null;
    fields.push({
      field_name: propName,
      field_type: mapOpenApiPropToFieldType(prop, schemasByName),
      required: requiredSet.has(propName),
      localized: propName === 'title' || propName === 'description' || propName === 'body',
      shared_across_versions: false,
      default_value: defaultVal,
      deprecation_note: prop.deprecated === true ? 'Deprecated in OpenAPI schema' : null,
    });
  }
  return fields;
}

export function extractFromOpenApi(params: {
  doc: OpenApiDocFixture;
  baseEndpoint: string;
  defaultLocale: string;
  ts: TimestampUTC;
  out: ExtractedIRSet;
}): void {
  const { doc, baseEndpoint, defaultLocale, ts, out } = params;
  const serverUrl = doc.servers?.[0]?.url ?? baseEndpoint;
  const { host, scheme } = normalizeUrlHostAndPath(serverUrl, 'api.example.com');
  const sourceSystemKind = 'generic-openapi-rest';
  const apiVersion = doc.info?.version ?? '1.0.0';

  const rawSchemas = doc.components?.schemas ?? {};
  const schemaNames = Object.keys(rawSchemas).sort();
  const schemasByName = new Map<string, string>();
  for (const name of schemaNames) {
    schemasByName.set(name, makeNodeId('schemas_content', `openapi:schema:${name}`));
  }

  for (const name of schemaNames) {
    const schemaId = schemasByName.get(name)!;
    const def = rawSchemas[name] ?? {};
    const parentIds: string[] = [];
    if (Array.isArray(def.allOf)) {
      for (const item of def.allOf as Array<Record<string, unknown>>) {
        if (typeof item.$ref === 'string') {
          const refName = item.$ref.split('/').pop() ?? '';
          const refId = schemasByName.get(refName);
          if (refId) parentIds.push(refId);
        }
      }
    }

    const schema: IRSchema = {
      schema_id: schemaId,
      logical_name: name,
      version: apiVersion,
      inheritance_parent_ids: parentIds,
      composition_mixin_ids: [],
      fields: buildFieldSpecsFromSchema(def, schemasByName),
      unknown_fields: emptyUnknownBag(),
    };
    out.schemas.push(schema);
    out.provenance_index[schemaId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: `${serverUrl.replace(/\/$/, '')}/openapi.json#/components/schemas/${name}`,
      sourceRevision: apiVersion,
      extractedAt: ts,
      fidelityTier: 'api_projection',
      confidenceScore: 0.96,
      extractionNotes: [`Extracted from OpenAPI ${doc.openapi} components.schemas`],
    });

    // Extract workflow if schema defines a status enum
    const props = (def.properties ?? {}) as Record<string, Record<string, unknown>>;
    const statusProp = props.status ?? props.workflow_state;
    if (statusProp && Array.isArray(statusProp.enum) && statusProp.enum.length > 0) {
      const enumValues = statusProp.enum;
      const wfId = makeNodeId('workflows', `openapi:wf:${name}`);
      const states = enumValues.map((val, idx) => {
        const sName = String(val);
        const lower = sName.toLowerCase();
        const isPub = lower === 'published' || lower === 'live' || lower === 'active';
        return {
          state_id: makeNodeId('workflows', `openapi:wf:${name}:state:${sName}`),
          name: sName,
          is_terminal: isPub || idx === enumValues.length - 1,
          is_published_equivalent: isPub,
          auto_actions: [],
        };
      });
      const initialStateId = states[0]!.state_id;
      const transitions = [];
      for (let i = 0; i < states.length - 1; i++) {
        transitions.push({
          transition_id: makeNodeId('workflows', `openapi:wf:${name}:tr:${i}`),
          from_state_id: states[i]!.state_id,
          to_state_id: states[i + 1]!.state_id,
          trigger_name: `advance_to_${states[i + 1]!.name.toLowerCase()}`,
          allowed_role_ids: [],
          guard_predicates: [],
          side_effect_refs: [],
          requires_comment: false,
        });
      }
      out.workflows.push({
        workflow_id: wfId,
        name: `${name}Lifecycle`,
        initial_state_id: initialStateId,
        states,
        transitions,
        in_flight_instances: [],
        unknown_fields: emptyUnknownBag(),
      });
      out.provenance_index[wfId] = makeProvenance({
        sourceSystemKind,
        sourceLocator: `${serverUrl.replace(/\/$/, '')}/openapi.json#/components/schemas/${name}/properties/status`,
        sourceRevision: apiVersion,
        extractedAt: ts,
        fidelityTier: 'api_projection',
        confidenceScore: 0.92,
        extractionNotes: ['Inferred lifecycle states from OpenAPI enum'],
      });
    }
  }

  // Extract entities from sample_records if present
  const sampleRecords = doc.sample_records ?? {};
  for (const schemaName of Object.keys(sampleRecords).sort()) {
    const schemaId = schemasByName.get(schemaName) ?? out.schemas[0]?.schema_id;
    if (!schemaId) continue;
    const records = sampleRecords[schemaName] ?? [];
    for (let i = 0; i < records.length; i++) {
      const rec = records[i]!;
      const slug = typeof rec.slug === 'string' ? rec.slug : `/${schemaName.toLowerCase()}/${i + 1}`;
      const entityId = makeNodeId('schemas_content', `openapi:entity:${schemaName}:${slug}`);
      const titleVal = rec.title ?? `${schemaName} ${i + 1}`;
      out.entities.push({
        entity_id: entityId,
        schema_id: schemaId,
        canonical_slug: slug.startsWith('/') ? slug : `/${slug}`,
        version_id: 'v1',
        lifecycle_state_ref: typeof rec.status === 'string' ? rec.status : 'published',
        is_fallback_shared: true,
        localized_fields: {
          [defaultLocale]: { title: titleVal },
        },
        shared_fields: rec,
        parent_entity_id: null,
        unknown_fields: emptyUnknownBag(),
      });
      out.provenance_index[entityId] = makeProvenance({
        sourceSystemKind,
        sourceLocator: `${serverUrl.replace(/\/$/, '')}${slug.startsWith('/') ? slug : `/${slug}`}`,
        sourceRevision: apiVersion,
        extractedAt: ts,
        fidelityTier: 'api_projection',
        confidenceScore: 0.95,
        extractionNotes: ['Extracted from OpenAPI REST response sample'],
      });
    }
  }

  // Extract Identity Policies from securitySchemes (secret-free)
  const securitySchemes = doc.components?.securitySchemes ?? {};
  for (const schemeKey of Object.keys(securitySchemes).sort()) {
    const schemeDef = securitySchemes[schemeKey] ?? {};
    const schemeType = String(schemeDef.type ?? 'http');
    const policyId = makeNodeId('identity_policies', `openapi:sec:${schemeKey}`);
    const issuerHint =
      typeof schemeDef.openIdConnectUrl === 'string'
        ? schemeDef.openIdConnectUrl
        : `${serverUrl.replace(/\/$/, '')}/.well-known/openid-configuration`;

    out.identity_policies.push({
      policy_id: policyId,
      subject_kind: schemeType === 'openIdConnect' || schemeType === 'oauth2' ? 'claim_principal' : 'role',
      external_role_name: schemeKey,
      oidc_mapping: {
        issuer_hint: issuerHint,
        claim_key: 'scope',
        claim_values: ['read:content'],
        suggested_capability_class: 'read_author',
      },
      abac_rules: [
        {
          resource_selector: 'route:/api/*',
          allowed_actions: ['read'],
          condition: null,
          effect: 'allow',
        },
      ],
      privilege_scope_summary: `OpenAPI ${schemeType} scheme "${schemeKey}"`,
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[policyId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: `${serverUrl.replace(/\/$/, '')}/openapi.json#/components/securitySchemes/${schemeKey}`,
      sourceRevision: apiVersion,
      extractedAt: ts,
      fidelityTier: 'api_projection',
      confidenceScore: 0.94,
      extractionNotes: ['Extracted secret-free OIDC/securityScheme descriptor'],
    });
  }

  // Extract Routes and Side Effects from paths
  const paths = doc.paths ?? {};
  let rank = 0;
  for (const pathPattern of Object.keys(paths).sort()) {
    const methodsObj = paths[pathPattern] ?? {};
    if (methodsObj.get && typeof methodsObj.get === 'object') {
      const getOp = methodsObj.get as Record<string, unknown>;
      const routeId = makeNodeId('routes', `openapi:route:${host}:${pathPattern}`);
      const targetEntity = out.entities.find((e) => e.canonical_slug === pathPattern)?.entity_id ?? null;
      const isSearch = pathPattern.toLowerCase().includes('search');
      out.route_entries.push({
        route_id: routeId,
        host_pattern: host,
        path_pattern: pathPattern,
        query_matchers: {},
        locale: defaultLocale,
        precedence_rank: rank++,
        specificity_tuple: computeSpecificityTuple(pathPattern),
        disposition: 'Serve200',
        target_entity_id: targetEntity,
        redirect_target_url: null,
        status_code: 200,
        canonical_url: `${scheme}://${host}${pathPattern}`,
        hreflang_alternates: { [defaultLocale]: `${scheme}://${host}${pathPattern}` },
        preserve_query_string: isSearch,
      });

      if (isSearch) {
        const searchId = makeNodeId('side_effects', `openapi:search:${pathPattern}`);
        const opSummary = typeof getOp.summary === 'string' ? getOp.summary : 'ApiSearch';
        out.side_effects.push({
          effect_id: searchId,
          kind: 'search_index',
          name: opSummary,
          trigger_binding: 'on_query',
          endpoint_descriptor: {
            method: 'GET',
            target_url_or_path: pathPattern,
            auth_mode: 'public_readonly',
          },
          search_schema: {
            index_name: 'openapi_search',
            analyzer_kind: 'standard',
            tokenized_fields: ['title', 'body'],
            facet_fields: ['locale'],
            boost_weights: { title: 2 },
            synonym_sets: {},
          },
          form_schema: null,
          pii_classification: 'none',
          idempotency_hint: 'read_only_probe',
          quarantined_opaque: null,
          unknown_fields: emptyUnknownBag(),
        });
        out.provenance_index[searchId] = makeProvenance({
          sourceSystemKind,
          sourceLocator: `${serverUrl.replace(/\/$/, '')}${pathPattern}`,
          sourceRevision: apiVersion,
          extractedAt: ts,
          fidelityTier: 'api_projection',
          confidenceScore: 0.95,
          extractionNotes: ['OpenAPI GET search endpoint'],
        });
      }
    }

    for (const method of ['post', 'put', 'patch', 'delete'] as const) {
      const op = methodsObj[method];
      if (!op || typeof op !== 'object') continue;
      const opObj = op as Record<string, unknown>;
      const opId = typeof opObj.operationId === 'string' ? opObj.operationId : `${method}_${pathPattern}`;
      const effectId = makeNodeId('side_effects', `openapi:effect:${method}:${pathPattern}`);
      const isForm = pathPattern.toLowerCase().includes('contact') || pathPattern.toLowerCase().includes('form') || pathPattern.toLowerCase().includes('submit');
      out.side_effects.push({
        effect_id: effectId,
        kind: isForm ? 'form_submission' : 'external_api',
        name: opId,
        trigger_binding: 'on_submit',
        endpoint_descriptor: {
          method: method.toUpperCase(),
          target_url_or_path: pathPattern,
          auth_mode: Array.isArray(opObj.security) && opObj.security.length > 0 ? 'bearer_vault_ref' : 'anonymous_dry_run',
        },
        search_schema: null,
        form_schema: isForm
          ? {
              form_id: opId,
              fields: [
                {
                  field_name: 'email',
                  field_type: { kind: 'Primitive', primitive: 'string' },
                  required: true,
                  localized: false,
                  shared_across_versions: true,
                  default_value: null,
                  deprecation_note: null,
                },
              ],
              validation_rules: [],
              submit_actions: [opId],
              anti_spam_kind: 'honeypot',
            }
          : null,
        pii_classification: isForm ? 'moderate_contact' : 'low_pseudonymous',
        idempotency_hint: 'non_probing',
        quarantined_opaque: null,
        unknown_fields: emptyUnknownBag(),
      });
      out.provenance_index[effectId] = makeProvenance({
        sourceSystemKind,
        sourceLocator: `${serverUrl.replace(/\/$/, '')}${pathPattern}`,
        sourceRevision: apiVersion,
        extractedAt: ts,
        fidelityTier: 'api_projection',
        confidenceScore: 0.95,
        extractionNotes: [`OpenAPI ${method.toUpperCase()} endpoint`],
      });
    }
  }

  // Extract webhooks if present
  const webhooks = doc.webhooks ?? {};
  for (const whName of Object.keys(webhooks).sort()) {
    const effectId = makeNodeId('side_effects', `openapi:webhook:${whName}`);
    out.side_effects.push({
      effect_id: effectId,
      kind: 'webhook',
      name: whName,
      trigger_binding: 'on_event',
      endpoint_descriptor: {
        method: 'POST',
        target_url_or_path: `/webhooks/${whName}`,
        auth_mode: 'signed_webhook',
      },
      search_schema: null,
      form_schema: null,
      pii_classification: 'low_pseudonymous',
      idempotency_hint: 'non_probing',
      quarantined_opaque: null,
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[effectId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: `${serverUrl.replace(/\/$/, '')}/openapi.json#/webhooks/${whName}`,
      sourceRevision: apiVersion,
      extractedAt: ts,
      fidelityTier: 'api_projection',
      confidenceScore: 0.94,
      extractionNotes: ['OpenAPI 3.1 webhook declaration'],
    });
  }
}
