export {
  GENERIC_WEB_ADAPTER_ID,
  GENERIC_WEB_ADAPTER_SEMVER,
  GENERIC_WEB_SPI_SEMVER,
  GenericWebDxpAdapter,
  buildGenericWebManifest,
  createGenericWebDxpAdapter,
} from './adapter.js';
export { executeBehavioralBaseline } from './baseline.js';
export {
  buildDeltaBatch,
  buildSnapshotChunk,
  makeDeterministicTimestamp,
  resolveDiscoveryMode,
  resolveFidelityTier,
  resolveGenericSource,
} from './bundle-builder.js';
export { buildDefaultGenericSource } from './default-sources.js';
export { createDxpError, type GenericWebDxpErrorCode } from './errors.js';
export {
  computeSpecificityTuple,
  makeBlake3BlobDigest,
  makeNodeId,
  makePhash16,
  makeProvenance,
  makeSha256BlobDigest,
  normalizeUrlHostAndPath,
} from './id-utils.js';
export {
  extractFromDomPages,
  extractHtmlSemanticSummary,
  extractJsonLdBlocks,
} from './parsers/dom-html.js';
export { extractFromGraphQL } from './parsers/graphql.js';
export { extractFromOpenApi } from './parsers/openapi.js';
export {
  isPathAllowedByRobots,
  parseRobotsTxt,
  parseSitemapXml,
  type RobotsPolicy,
  type SitemapEntry,
} from './parsers/robots-sitemap.js';
export { extractFromSqlExport } from './parsers/sql-export.js';
export type {
  DomPageFixture,
  GenericWebDxpAdapterOptions,
  GenericWebFetchFn,
  GenericWebSourceInput,
  GenericWebSourceProvider,
  GraphQLIntrospectionFixture,
  GraphQLTypeRef,
  OidcDiscoveryFixture,
  OpenApiDocFixture,
  SqlColumnSpec,
  SqlExportFixture,
  SqlTableFixture,
} from './types.js';
