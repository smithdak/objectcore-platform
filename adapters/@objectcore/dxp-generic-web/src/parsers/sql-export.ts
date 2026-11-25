import type {
  IRFieldSpec,
  IRFieldType,
  IRRefinementPredicate,
  TimestampUTC,
} from '@objectcore/ir-contracts';
import {
  emptyUnknownBag,
  makeBlake3BlobDigest,
  makeNodeId,
  makePhash16,
  makeProvenance,
  makeSha256BlobDigest,
} from '../id-utils.js';
import type { SqlColumnSpec, SqlExportFixture } from '../types.js';
import type { ExtractedIRSet } from './extracted-set.js';

function mapSqlColToFieldType(col: SqlColumnSpec): IRFieldType {
  let base: IRFieldType;
  switch (col.data_type) {
    case 'number':
      base = { kind: 'Primitive', primitive: 'number' };
      break;
    case 'boolean':
      base = { kind: 'Primitive', primitive: 'boolean' };
      break;
    case 'json':
      base = { kind: 'Product', fields: [] };
      break;
    case 'timestamp':
    case 'string':
    default:
      base = { kind: 'Primitive', primitive: 'string' };
      break;
  }

  const predicates: IRRefinementPredicate[] = [];
  if (typeof col.max_length === 'number') {
    predicates.push({
      predicate_kind: 'length_max',
      expression: `len <= ${col.max_length}`,
      error_message: null,
    });
  }
  if (Array.isArray(col.enum_values) && col.enum_values.length > 0) {
    predicates.push({
      predicate_kind: 'enum',
      expression: col.enum_values.join('|'),
      error_message: null,
    });
  }

  return predicates.length > 0 ? { kind: 'Refinement', base, predicates } : base;
}

export function extractFromSqlExport(params: {
  sqlExport: SqlExportFixture;
  baseEndpoint: string;
  defaultLocale: string;
  ts: TimestampUTC;
  out: ExtractedIRSet;
}): void {
  const { sqlExport, baseEndpoint, defaultLocale, ts, out } = params;
  const sourceSystemKind = 'generic-readonly-sql';
  const dialect = sqlExport.database_dialect ?? 'sql-readonly-export';
  const entitySlugToId = new Map<string, string>();

  const tables = [...sqlExport.tables].sort((a, b) =>
    a.table_name < b.table_name ? -1 : a.table_name > b.table_name ? 1 : 0,
  );

  for (const table of tables) {
    const schemaId = makeNodeId('schemas_content', `sql:table:${table.table_name}`);
    const fields: IRFieldSpec[] = [...table.columns]
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      .map((col) => ({
        field_name: col.name,
        field_type: mapSqlColToFieldType(col),
        required: !col.nullable,
        localized: col.localized === true,
        shared_across_versions: false,
        default_value: null,
        deprecation_note: null,
      }));

    out.schemas.push({
      schema_id: schemaId,
      logical_name: table.table_name,
      version: '1.0.0',
      inheritance_parent_ids: [],
      composition_mixin_ids: [],
      fields,
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[schemaId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: `${baseEndpoint.replace(/\/$/, '')}/sql/${table.table_name}`,
      sourceRevision: sqlExport.watermark_iso ?? null,
      extractedAt: ts,
      fidelityTier: 'api_projection',
      confidenceScore: 0.98,
      extractionNotes: [`Read-only SQL export (${dialect})`],
    });

    for (let i = 0; i < table.rows.length; i++) {
      const row = table.rows[i]!;
      const pkVal = row[table.primary_key] ?? `${i + 1}`;
      const rawSlug = typeof row.slug === 'string' ? row.slug : `/${table.table_name}/${String(pkVal)}`;
      const slug = rawSlug.startsWith('/') ? rawSlug : `/${rawSlug}`;
      const entityId = makeNodeId('schemas_content', `sql:row:${table.table_name}:${String(pkVal)}`);
      entitySlugToId.set(slug, entityId);

      const localized: Record<string, Record<string, typeof row[string]>> = {
        [defaultLocale]: {},
      };
      const shared: Record<string, typeof row[string]> = {};
      for (const col of table.columns) {
        const val = row[col.name];
        if (val === undefined) continue;
        if (col.localized) {
          localized[defaultLocale]![col.name] = val;
        } else {
          shared[col.name] = val;
        }
      }
      if (Object.keys(localized[defaultLocale]!).length === 0) {
        localized[defaultLocale] = { title: typeof row.title === 'string' ? row.title : `${table.table_name} ${String(pkVal)}` };
      }

      out.entities.push({
        entity_id: entityId,
        schema_id: schemaId,
        canonical_slug: slug,
        version_id: `rev-${String(row[table.watermark_column ?? 'updated_at'] ?? '1')}`,
        lifecycle_state_ref: typeof row.status === 'string' ? row.status : 'published',
        is_fallback_shared: true,
        localized_fields: localized,
        shared_fields: shared,
        parent_entity_id: null,
        unknown_fields: emptyUnknownBag(),
      });
      out.provenance_index[entityId] = makeProvenance({
        sourceSystemKind,
        sourceLocator: `${baseEndpoint.replace(/\/$/, '')}/sql/${table.table_name}#${String(pkVal)}`,
        sourceRevision: sqlExport.watermark_iso ?? null,
        extractedAt: ts,
        fidelityTier: 'api_projection',
        confidenceScore: 0.97,
        extractionNotes: ['Read-only SQL row snapshot'],
      });
    }
  }

  // Workflows from SQL export
  for (const wf of sqlExport.workflows ?? []) {
    const wfId = makeNodeId('workflows', `sql:wf:${wf.name}`);
    const stateIdMap = new Map<string, string>();
    const states = wf.states.map((s) => {
      const sid = makeNodeId('workflows', `sql:wf:${wf.name}:state:${s.name}`);
      stateIdMap.set(s.name, sid);
      return {
        state_id: sid,
        name: s.name,
        is_terminal: Boolean(s.is_terminal),
        is_published_equivalent: Boolean(s.is_published_equivalent),
        auto_actions: [],
      };
    });
    if (states.length === 0) continue;

    const transitions = wf.transitions
      .filter((tr) => stateIdMap.has(tr.from) && stateIdMap.has(tr.to))
      .map((tr, idx) => ({
        transition_id: makeNodeId('workflows', `sql:wf:${wf.name}:tr:${idx}`),
        from_state_id: stateIdMap.get(tr.from)!,
        to_state_id: stateIdMap.get(tr.to)!,
        trigger_name: tr.trigger,
        allowed_role_ids: [],
        guard_predicates: [],
        side_effect_refs: [],
        requires_comment: false,
      }));

    const inFlight = (wf.in_flight ?? [])
      .filter((inst) => stateIdMap.has(inst.state) && entitySlugToId.has(inst.entity_slug))
      .map((inst, idx) => ({
        instance_id: `sql-wf-inst-${idx + 1}`,
        target_entity_id: entitySlugToId.get(inst.entity_slug)!,
        entity_revision: inst.revision,
        current_state_id: stateIdMap.get(inst.state)!,
        entered_at: ts,
        assigned_principal_refs: ['role:editor'],
        pending_approvals: inst.pending_approvals ?? 0,
        payload_digest: makeBlake3BlobDigest(`${wf.name}:${inst.entity_slug}:${inst.revision}`),
      }));

    out.workflows.push({
      workflow_id: wfId,
      name: wf.name,
      initial_state_id: states[0]!.state_id,
      states,
      transitions,
      in_flight_instances: inFlight,
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[wfId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: `${baseEndpoint.replace(/\/$/, '')}/sql/workflows/${wf.name}`,
      sourceRevision: sqlExport.watermark_iso ?? null,
      extractedAt: ts,
      fidelityTier: 'api_projection',
      confidenceScore: 0.96,
      extractionNotes: ['Read-only SQL workflow state & in-flight snapshot'],
    });
  }

  // Media assets from SQL export
  for (const media of sqlExport.media ?? []) {
    const assetId = makeNodeId('assets', `sql:asset:${media.filename}`);
    const digest = makeSha256BlobDigest(media.content_text);
    const byteLen = Buffer.byteLength(media.content_text, 'utf8');
    const entityId = media.entity_slug ? entitySlugToId.get(media.entity_slug) : out.entities[0]?.entity_id;

    out.assets.push({
      asset_id: assetId,
      sha256_hex: digest.digest_hex,
      phash_hex: makePhash16(media.filename),
      byte_length: byteLen,
      mime_type: media.mime_type,
      filename: media.filename,
      width_px: media.width_px ?? null,
      height_px: media.height_px ?? null,
      duration_ms: null,
      focal_rect: media.focal_rect ?? { x_norm: 0.1, y_norm: 0.1, width_norm: 0.8, height_norm: 0.8 },
      localized_metadata: {
        [defaultLocale]: {
          alt_text: media.alt_text ?? media.filename,
          title: media.filename,
          caption: null,
          copyright: null,
        },
      },
      content_blob_ref: {
        blob_id: `blob-${digest.digest_hex.slice(0, 12)}`,
        content_digest: digest,
        byte_length: byteLen,
        media_type: media.mime_type,
        storage_scheme: 'cas-blob',
      },
      usage_edges: entityId
        ? [{ source_node_id: entityId, field_path: 'shared_fields.media', crop_preset: null }]
        : [],
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[assetId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: `${baseEndpoint.replace(/\/$/, '')}/sql/media/${media.filename}`,
      sourceRevision: sqlExport.watermark_iso ?? null,
      extractedAt: ts,
      fidelityTier: 'api_projection',
      confidenceScore: 0.97,
      extractionNotes: ['Read-only SQL media blob table'],
    });
  }
}
