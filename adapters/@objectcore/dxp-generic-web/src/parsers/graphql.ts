import type { IRFieldSpec, IRFieldType, TimestampUTC } from '@objectcore/ir-contracts';
import { emptyUnknownBag, makeNodeId, makeProvenance } from '../id-utils.js';
import type { GraphQLIntrospectionFixture, GraphQLTypeRef } from '../types.js';
import type { ExtractedIRSet } from './extracted-set.js';

function unwrapGraphQLType(
  ref: GraphQLTypeRef,
  enumNames: Map<string, string[]>,
  objectSchemaIds: Map<string, string>,
): { fieldType: IRFieldType; required: boolean } {
  let required = false;
  let current: GraphQLTypeRef | null | undefined = ref;
  if (current.kind === 'NON_NULL') {
    required = true;
    current = current.ofType;
  }

  if (!current) {
    return { fieldType: { kind: 'UnknownType', source_type_hint: 'null' }, required };
  }

  if (current.kind === 'LIST') {
    const inner = current.ofType
      ? unwrapGraphQLType(current.ofType, enumNames, objectSchemaIds).fieldType
      : ({ kind: 'UnknownType', source_type_hint: 'list_item' } as IRFieldType);
    return {
      fieldType: { kind: 'Collection', element_type: inner },
      required,
    };
  }

  const name = current.name ?? 'String';
  if (current.kind === 'ENUM' && enumNames.has(name)) {
    const vals = enumNames.get(name)!;
    return {
      fieldType: {
        kind: 'Refinement',
        base: { kind: 'Primitive', primitive: 'string' },
        predicates: [
          {
            predicate_kind: 'enum',
            expression: vals.join('|'),
            error_message: null,
          },
        ],
      },
      required,
    };
  }

  if ((current.kind === 'OBJECT' || current.kind === 'INPUT_OBJECT') && objectSchemaIds.has(name)) {
    return {
      fieldType: { kind: 'Product', schema_ref: objectSchemaIds.get(name)! },
      required,
    };
  }

  switch (name) {
    case 'Int':
    case 'Float':
      return { fieldType: { kind: 'Primitive', primitive: 'number' }, required };
    case 'Boolean':
      return { fieldType: { kind: 'Primitive', primitive: 'boolean' }, required };
    case 'String':
    case 'ID':
      return { fieldType: { kind: 'Primitive', primitive: 'string' }, required };
    default:
      return { fieldType: { kind: 'UnknownType', source_type_hint: name }, required };
  }
}

export function extractFromGraphQL(params: {
  introspection: GraphQLIntrospectionFixture;
  baseEndpoint: string;
  defaultLocale: string;
  ts: TimestampUTC;
  out: ExtractedIRSet;
}): void {
  const { introspection, baseEndpoint, defaultLocale, ts, out } = params;
  const schema = introspection.__schema;
  const queryTypeName = schema.queryType?.name ?? 'Query';
  const mutationTypeName = schema.mutationType?.name ?? 'Mutation';
  const sourceSystemKind = 'generic-graphql';
  const gqlUrl = `${baseEndpoint.replace(/\/$/, '')}/graphql`;

  const enumNames = new Map<string, string[]>();
  const objectSchemaIds = new Map<string, string>();

  for (const t of schema.types) {
    if (t.name.startsWith('__')) continue;
    if (t.kind === 'ENUM' && t.enumValues) {
      enumNames.set(
        t.name,
        t.enumValues.map((e) => e.name),
      );
    } else if ((t.kind === 'OBJECT' || t.kind === 'INPUT_OBJECT') && t.name !== queryTypeName && t.name !== mutationTypeName) {
      objectSchemaIds.set(t.name, makeNodeId('schemas_content', `gql:schema:${t.name}`));
    }
  }

  for (const t of schema.types) {
    if (t.name.startsWith('__')) continue;

    if (t.kind === 'ENUM' && t.enumValues && /status|state|workflow/i.test(t.name)) {
      const wfId = makeNodeId('workflows', `gql:wf:${t.name}`);
      const states = t.enumValues.map((ev, idx) => {
        const isPub = /published|live|active/i.test(ev.name);
        return {
          state_id: makeNodeId('workflows', `gql:wf:${t.name}:state:${ev.name}`),
          name: ev.name,
          is_terminal: isPub || idx === t.enumValues!.length - 1,
          is_published_equivalent: isPub,
          auto_actions: [],
        };
      });
      if (states.length > 0) {
        const transitions = [];
        for (let i = 0; i < states.length - 1; i++) {
          transitions.push({
            transition_id: makeNodeId('workflows', `gql:wf:${t.name}:tr:${i}`),
            from_state_id: states[i]!.state_id,
            to_state_id: states[i + 1]!.state_id,
            trigger_name: `transition_${states[i + 1]!.name.toLowerCase()}`,
            allowed_role_ids: [],
            guard_predicates: [],
            side_effect_refs: [],
            requires_comment: false,
          });
        }
        out.workflows.push({
          workflow_id: wfId,
          name: t.name,
          initial_state_id: states[0]!.state_id,
          states,
          transitions,
          in_flight_instances: [],
          unknown_fields: emptyUnknownBag(),
        });
        out.provenance_index[wfId] = makeProvenance({
          sourceSystemKind,
          sourceLocator: `${gqlUrl}#__type:${t.name}`,
          extractedAt: ts,
          fidelityTier: 'api_projection',
          confidenceScore: 0.93,
          extractionNotes: ['Extracted workflow from GraphQL ENUM introspection'],
        });
      }
      continue;
    }

    if ((t.kind === 'OBJECT' || t.kind === 'INPUT_OBJECT') && objectSchemaIds.has(t.name)) {
      const schemaId = objectSchemaIds.get(t.name)!;
      const rawFields = t.fields ?? t.inputFields ?? [];
      const fields: IRFieldSpec[] = rawFields
        .map((f) => {
          const { fieldType, required } = unwrapGraphQLType(f.type, enumNames, objectSchemaIds);
          return {
            field_name: f.name,
            field_type: fieldType,
            required,
            localized: f.name === 'title' || f.name === 'description' || f.name === 'summary',
            shared_across_versions: false,
            default_value: null,
            deprecation_note: null,
          };
        })
        .sort((a, b) => (a.field_name < b.field_name ? -1 : a.field_name > b.field_name ? 1 : 0));

      out.schemas.push({
        schema_id: schemaId,
        logical_name: t.name,
        version: '1.0.0',
        inheritance_parent_ids: [],
        composition_mixin_ids: [],
        fields,
        unknown_fields: emptyUnknownBag(),
      });
      out.provenance_index[schemaId] = makeProvenance({
        sourceSystemKind,
        sourceLocator: `${gqlUrl}#__type:${t.name}`,
        extractedAt: ts,
        fidelityTier: 'api_projection',
        confidenceScore: 0.96,
        extractionNotes: ['Extracted from GraphQL __schema introspection'],
      });
    }

    if (t.name === queryTypeName && t.fields) {
      for (const qf of t.fields) {
        if (/search/i.test(qf.name)) {
          const effectId = makeNodeId('side_effects', `gql:query:${qf.name}`);
          out.side_effects.push({
            effect_id: effectId,
            kind: 'search_index',
            name: qf.name,
            trigger_binding: 'on_query',
            endpoint_descriptor: {
              method: 'POST',
              target_url_or_path: '/graphql',
              auth_mode: 'public_readonly',
            },
            search_schema: {
              index_name: qf.name,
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
          out.provenance_index[effectId] = makeProvenance({
            sourceSystemKind,
            sourceLocator: `${gqlUrl}#Query.${qf.name}`,
            extractedAt: ts,
            fidelityTier: 'api_projection',
            confidenceScore: 0.95,
            extractionNotes: ['GraphQL search query field'],
          });
        }
      }
    }

    if (t.name === mutationTypeName && t.fields) {
      for (const mf of t.fields) {
        const effectId = makeNodeId('side_effects', `gql:mutation:${mf.name}`);
        out.side_effects.push({
          effect_id: effectId,
          kind: 'external_api',
          name: mf.name,
          trigger_binding: 'on_submit',
          endpoint_descriptor: {
            method: 'POST',
            target_url_or_path: '/graphql',
            auth_mode: 'bearer_vault_ref',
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
          sourceLocator: `${gqlUrl}#Mutation.${mf.name}`,
          extractedAt: ts,
          fidelityTier: 'api_projection',
          confidenceScore: 0.95,
          extractionNotes: ['GraphQL mutation field quarantined as non_probing'],
        });
      }
    }
  }

  // Sample entities
  const sampleEntities = introspection.sample_entities ?? {};
  for (const typeName of Object.keys(sampleEntities).sort()) {
    const schemaId = objectSchemaIds.get(typeName) ?? out.schemas[0]?.schema_id;
    if (!schemaId) continue;
    const rows = sampleEntities[typeName] ?? [];
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i]!;
      const slug = typeof row.slug === 'string' ? row.slug : `/${typeName.toLowerCase()}/${i + 1}`;
      const entityId = makeNodeId('schemas_content', `gql:entity:${typeName}:${slug}`);
      out.entities.push({
        entity_id: entityId,
        schema_id: schemaId,
        canonical_slug: slug.startsWith('/') ? slug : `/${slug}`,
        version_id: 'v1',
        lifecycle_state_ref: typeof row.status === 'string' ? row.status : 'published',
        is_fallback_shared: true,
        localized_fields: {
          [defaultLocale]: { title: row.title ?? `${typeName} ${i + 1}` },
        },
        shared_fields: row,
        parent_entity_id: null,
        unknown_fields: emptyUnknownBag(),
      });
      out.provenance_index[entityId] = makeProvenance({
        sourceSystemKind,
        sourceLocator: `${gqlUrl}#${typeName}/${slug}`,
        extractedAt: ts,
        fidelityTier: 'api_projection',
        confidenceScore: 0.95,
        extractionNotes: ['Extracted from GraphQL read-only query'],
      });
    }
  }
}
