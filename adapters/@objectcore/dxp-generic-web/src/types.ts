import type {
  ConnectionSpec,
  FaultInjectionKind,
  IRCanonicalValue,
  IRDigest,
  IRFidelityTier,
  SourceProvenance,
  TimestampUTC,
} from '@objectcore/ir-contracts';
import type { GenericDiscoveryMode } from '@objectcore/protocol-contracts';

export interface DomPageFixture {
  url: string;
  path: string;
  locale?: string;
  status?: number;
  redirect_target_url?: string | null;
  etag?: string | null;
  last_modified?: string | null;
  headers?: Record<string, string>;
  html: string;
  persona_variants?: ReadonlyArray<{
    persona_id: string;
    match_header?: string;
    match_value?: string;
    geo_country?: string | null;
    slot_name?: string;
    variant_heading?: string;
    html?: string;
  }>;
  blocked_asset_urls?: string[];
}

export interface SqlColumnSpec {
  name: string;
  data_type: 'string' | 'number' | 'boolean' | 'timestamp' | 'json';
  nullable?: boolean;
  max_length?: number;
  enum_values?: string[];
  localized?: boolean;
}

export interface SqlTableFixture {
  table_name: string;
  primary_key: string;
  watermark_column?: string;
  columns: SqlColumnSpec[];
  rows: Array<Record<string, IRCanonicalValue>>;
}

export interface SqlExportFixture {
  database_dialect?: string;
  watermark_iso?: string;
  tables: SqlTableFixture[];
  workflows?: Array<{
    name: string;
    states: Array<{ name: string; is_terminal?: boolean; is_published_equivalent?: boolean }>;
    transitions: Array<{ from: string; to: string; trigger: string; roles?: string[] }>;
    in_flight?: Array<{ entity_slug: string; revision: string; state: string; pending_approvals?: number }>;
  }>;
  media?: Array<{
    filename: string;
    mime_type: string;
    content_text: string;
    width_px?: number;
    height_px?: number;
    alt_text?: string;
    entity_slug?: string;
    focal_rect?: { x_norm: number; y_norm: number; width_norm: number; height_norm: number };
  }>;
}

export interface OpenApiDocFixture {
  openapi: string;
  info?: { title?: string; version?: string };
  servers?: Array<{ url: string }>;
  paths?: Record<string, Record<string, unknown>>;
  webhooks?: Record<string, Record<string, unknown>>;
  components?: {
    schemas?: Record<string, Record<string, unknown>>;
    securitySchemes?: Record<string, Record<string, unknown>>;
  };
  sample_records?: Record<string, Array<Record<string, IRCanonicalValue>>>;
}

export interface GraphQLTypeRef {
  kind: 'NON_NULL' | 'LIST' | 'SCALAR' | 'OBJECT' | 'INPUT_OBJECT' | 'ENUM' | 'INTERFACE' | 'UNION';
  name?: string | null;
  ofType?: GraphQLTypeRef | null;
}

export interface GraphQLIntrospectionFixture {
  __schema: {
    queryType?: { name: string };
    mutationType?: { name: string } | null;
    types: Array<{
      kind: 'OBJECT' | 'INPUT_OBJECT' | 'ENUM' | 'SCALAR' | 'INTERFACE' | 'UNION';
      name: string;
      fields?: Array<{
        name: string;
        type: GraphQLTypeRef;
        args?: Array<{ name: string; type: GraphQLTypeRef }>;
      }> | null;
      inputFields?: Array<{
        name: string;
        type: GraphQLTypeRef;
      }> | null;
      enumValues?: Array<{ name: string }> | null;
    }>;
  };
  sample_entities?: Record<string, Array<Record<string, IRCanonicalValue>>>;
}

export interface OidcDiscoveryFixture {
  issuer: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  jwks_uri?: string;
  claims_supported?: string[];
  roles_claim_key?: string;
  role_mappings?: Array<{
    role_name: string;
    claim_values: string[];
    capability_class: 'read_author' | 'reviewer' | 'publisher' | 'admin_restricted';
    allowed_paths?: string[];
    denied_paths?: string[];
  }>;
}

export interface GenericWebSourceInput {
  discovery_mode?: GenericDiscoveryMode;
  base_url?: string;
  robots_txt?: string | null;
  sitemap_xml?: string | null;
  respect_robots_txt?: boolean;
  max_crawl_depth?: number;
  sitemap_urls?: string[];
  openapi?: OpenApiDocFixture | null;
  graphql?: GraphQLIntrospectionFixture | null;
  sql_export?: SqlExportFixture | null;
  dom_pages?: DomPageFixture[];
  oidc_discovery?: OidcDiscoveryFixture | null;
  delta_changes?: Array<{
    domain: 'schemas_content' | 'routes' | 'assets' | 'workflows' | 'compositions' | 'experience_policies' | 'identity_policies' | 'side_effects';
    event_kind: 'Upsert' | 'Delete' | 'RouteChange' | 'WorkflowTransition' | 'AssetMutation';
    slug_or_key: string;
    locator: string;
    etag?: string;
    last_modified?: string;
  }>;
}

export type GenericWebFetchFn = (
  url: string,
  init: { method: 'GET' | 'HEAD' | 'POST'; headers: Record<string, string>; body?: string; timeoutMs: number },
) => Promise<{
  status: number;
  headers: Record<string, string>;
  bodyText: string;
}>;

export type GenericWebSourceProvider = (
  conn: ConnectionSpec,
  discoveryMode: GenericDiscoveryMode,
) => Promise<GenericWebSourceInput | null> | GenericWebSourceInput | null;

export interface GenericWebDxpAdapterOptions {
  adapterId?: string;
  adapterSemver?: string;
  defaultDiscoveryMode?: GenericDiscoveryMode;
  sourcesByConnectionId?: Record<string, GenericWebSourceInput>;
  sourceProvider?: GenericWebSourceProvider;
  fetchFn?: GenericWebFetchFn;
  /** Optional simulated fault mode for deterministic fault-injection testing. */
  simulateFault?: FaultInjectionKind | null;
}

export interface ParsedDomainArtifacts {
  fidelityTier: IRFidelityTier;
  confidenceScore: number;
  sourceSystemKind: string;
  provenanceByNodeId: Record<string, SourceProvenance>;
  ts: TimestampUTC;
  makeDigest: (content: string) => IRDigest;
}
