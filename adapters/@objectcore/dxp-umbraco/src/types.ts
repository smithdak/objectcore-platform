import type {
  ConnectionSpec,
  FaultInjectionKind,
  IRCanonicalValue,
  IRDeltaEventKind,
  IRDomainKind,
  IdempotencyHint,
  PIIClassification,
} from '@objectcore/ir-contracts';
import type { UmbracoExtractionMode } from '@objectcore/protocol-contracts';

/** Supported Umbraco Data Type / Property Editor classification. */
export type UmbracoPropertyEditorKind =
  | 'Umbraco.TextBox'
  | 'Umbraco.TextArea'
  | 'Umbraco.Integer'
  | 'Umbraco.Decimal'
  | 'Umbraco.TrueFalse'
  | 'Umbraco.DropDown.Flexible'
  | 'Umbraco.MediaPicker3'
  | 'Umbraco.BlockList'
  | 'Umbraco.BlockGrid'
  | 'Umbraco.RichText';

export interface UmbracoPropertyDefinition {
  /** Umbraco property alias (e.g. "headline", "umbracoUrlAlias", "umbracoNaviHide"). */
  alias: string;
  editor: UmbracoPropertyEditorKind;
  required: boolean;
  varies_by_culture: boolean;
  varies_by_segment: boolean;
  default_value: IRCanonicalValue | null;
  validation_regex?: string | null;
  max_length?: number | null;
  min_value?: number | null;
  max_value?: number | null;
  allowed_values?: string[] | null;
  /** Optional raw DataType GUID or prevalue note quarantined to SourceProvenance. */
  data_type_key?: string;
}

export interface UmbracoDocumentType {
  /** Umbraco Document/Element Type alias (quarantined in SourceProvenance). */
  alias: string;
  key: string;
  logical_name: string;
  is_element: boolean;
  parent_aliases: string[];
  composition_aliases: string[];
  properties: UmbracoPropertyDefinition[];
}

export interface UmbracoBlockGridAreaItem {
  area_alias: string;
  column_span: number;
  row_span: number;
  blocks: UmbracoBlockItem[];
}

export interface UmbracoBlockItem {
  block_key: string;
  content_type_alias: string;
  slot_kind: 'block_list' | 'block_grid';
  column_span?: number;
  row_span?: number;
  segment_key?: string | null;
  content_properties: Record<string, IRCanonicalValue>;
  settings_properties: Record<string, IRCanonicalValue>;
  areas?: UmbracoBlockGridAreaItem[];
}

export interface UmbracoRazorTemplate {
  template_alias: string;
  template_key: string;
  /** Pure model-bound views map to "hybrid"; views with SurfaceController/imperative helpers map to "opaque_imperative". */
  has_surface_controller: boolean;
  markup: string;
  free_variables: string[];
  side_effect_markers: string[];
}

export interface UmbracoContentNode {
  /** Umbraco UDI, e.g. "umb://document/<hex>" (strictly quarantined to SourceProvenance). */
  udi: string;
  key: string;
  doc_type_alias: string;
  parent_udi: string | null;
  name: string;
  url_segment: string;
  url_alias: string | null;
  historical_redirect_urls: string[];
  lifecycle_state: 'Draft' | 'InReview' | 'ScheduledPublish' | 'Published' | 'Archived';
  scheduled_publish_window?: {
    start_iso: string;
    end_iso: string;
  } | null;
  revision: string;
  update_date_iso: string;
  invariant_properties: Record<string, IRCanonicalValue>;
  culture_variants: Record<string, Record<string, IRCanonicalValue>>;
  blocks: UmbracoBlockItem[];
  template_alias: string | null;
  media_refs: Array<{
    field_alias: string;
    media_udi: string;
    crop_preset: string | null;
  }>;
  member_protection_groups?: string[];
}

export interface UmbracoSegmentRule {
  segment_key: string;
  target_content_udi: string;
  target_block_key: string;
  condition_kind: 'segment_ref' | 'context_compare' | 'geo_fence' | 'temporal_window';
  claim_or_country: string;
  expected_value: string;
  action_kind: 'render_variant' | 'hide_node';
  variant_ref: string | null;
}

export interface UmbracoWorkflowDefinition {
  workflow_key: string;
  name: string;
  approval_role_keys: string[];
  enable_scheduled_publish: boolean;
}

export interface UmbracoDomainBinding {
  domain_name: string;
  scheme: 'https' | 'http';
  port: number | null;
  culture: string;
  root_content_udi: string | null;
  site_key: string;
}

export interface UmbracoMediaItem {
  udi: string;
  key: string;
  filename: string;
  mime_type: string;
  width_px: number | null;
  height_px: number | null;
  payload_text_or_bytes: string;
  phash_hex: string | null;
  focal_point: {
    left: number;
    top: number;
    crop_width_norm?: number;
    crop_height_norm?: number;
  } | null;
  localized_alt: Record<string, { alt_text: string | null; title: string | null; caption: string | null; copyright?: string | null }>;
}

export interface UmbracoUserGroup {
  group_key: string;
  name: string;
  oidc_issuer_hint: string | null;
  oidc_claim_values: string[];
  permissions: Array<'read' | 'create' | 'update' | 'delete' | 'publish' | 'admin'>;
  start_content_udi: string | null;
  is_member_group: boolean;
}

export interface UmbracoFormDefinition {
  form_key: string;
  name: string;
  submit_endpoint: string;
  fields: Array<{
    alias: string;
    type: 'string' | 'number' | 'boolean';
    required: boolean;
    regex?: string | null;
  }>;
  submit_actions: string[];
  anti_spam_kind: string | null;
  pii_classification: PIIClassification;
  uses_custom_surface_controller?: boolean;
  custom_workflow_source?: string;
}

export interface UmbracoExamineIndexConfig {
  index_key: string;
  index_name: string;
  search_endpoint: string;
  analyzer_kind: string;
  tokenized_fields: string[];
  facet_fields: string[];
  boost_weights: Record<string, number>;
  synonym_sets: Record<string, string[]>;
}

export interface UmbracoSurfaceControllerSpec {
  controller_key: string;
  name: string;
  route_path: string;
  method: 'GET' | 'POST';
  source_code: string;
  free_variables: string[];
  side_effect_markers: string[];
  pii_classification: PIIClassification;
}

export interface UmbracoDeltaRecord {
  key: string;
  event_kind: IRDeltaEventKind;
  domain: IRDomainKind;
  target_udi: string;
  update_date_iso: string;
  revision: string;
  summary_fields: Record<string, IRCanonicalValue> | null;
}

export interface UmbracoSourceSnapshot {
  source_version: string;
  document_types: UmbracoDocumentType[];
  templates: UmbracoRazorTemplate[];
  content_nodes: UmbracoContentNode[];
  segment_rules: UmbracoSegmentRule[];
  workflow: UmbracoWorkflowDefinition;
  domains: UmbracoDomainBinding[];
  media_items: UmbracoMediaItem[];
  user_groups: UmbracoUserGroup[];
  forms: UmbracoFormDefinition[];
  examine_indexes: UmbracoExamineIndexConfig[];
  surface_controllers: UmbracoSurfaceControllerSpec[];
  pending_deltas: UmbracoDeltaRecord[];
  /** Indicates webhook CDC availability; when false, delta() uses polling_watermark (updateDate + key). */
  webhooks_enabled: boolean;
}

/** Optional read-only transport hook for live or mocked Umbraco endpoints. */
export interface UmbracoSourceTransport {
  probeCapabilities?(
    conn: ConnectionSpec,
    mode: UmbracoExtractionMode,
  ): Promise<{ sourceVersion: string; webhooksEnabled: boolean }> | { sourceVersion: string; webhooksEnabled: boolean };
  fetchSnapshot(
    conn: ConnectionSpec,
    mode: UmbracoExtractionMode,
  ): Promise<UmbracoSourceSnapshot> | UmbracoSourceSnapshot;
  fetchDeltas?(
    conn: ConnectionSpec,
    mode: UmbracoExtractionMode,
    sinceCursor: string,
    maxEvents: number,
  ): Promise<{ records: UmbracoDeltaRecord[]; webhooksAvailable: boolean }> | { records: UmbracoDeltaRecord[]; webhooksAvailable: boolean };
  refreshAuth?(conn: ConnectionSpec): Promise<boolean> | boolean;
  probeRoute?(
    conn: ConnectionSpec,
    path: string,
    locale: string,
    headers: Record<string, string>,
  ): Promise<{ status: number; html: string; headers?: Record<string, string> }> | { status: number; html: string; headers?: Record<string, string> };
}

export interface UmbracoAdapterOptions {
  adapterId?: string;
  adapterSemver?: string;
  extractionMode?: UmbracoExtractionMode;
  includeUnpublishedDrafts?: boolean;
  preserveBlockGridAreas?: boolean;
  sourceSnapshot?: UmbracoSourceSnapshot;
  transport?: UmbracoSourceTransport;
  /** Maximum bounded retries for 429 rate limits (default 2). */
  maxRateLimitRetries?: number;
  /** Simulated fault hook for deterministic fault-injection testing. */
  injectedFault?: FaultInjectionKind | null;
}
