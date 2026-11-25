import type {
  AdapterCapabilityManifest,
  AdapterConformanceReport,
  AdapterWarning,
  CapabilityClassHint,
  CaptureBaselineInput,
  CdcModeUsed,
  Checkpoint,
  ConnectionSpec,
  ContractExecutionContext,
  DXPAdapterContract,
  DXPAdapterRegistrationDescriptor,
  DeltaBatchResult,
  DeltaInput,
  IRABACAction,
  IRBehavioralTraceBundle,
  IRCanonicalValue,
  IRDeltaEventKind,
  IRDomainKind,
  OcCtrSpi001Contract,
  PIIClassification,
  ProbeInput,
  SelfTestInput,
  SemVer,
  SnapshotChunkResult,
  SnapshotInput,
  SubjectKind,
  SyntheticFixtureSpec,
  TimestampUTC,
} from '@objectcore/ir-contracts';
import type {
  AdapterRegistrationInput,
  OcCtrDxp003Contract,
  OptimizelyAdapterConfig,
  OptimizelyBaselineRequest,
  OptimizelyCloudEdition,
  OptimizelyDeltaRequest,
  OptimizelyRegistrationReceipt,
  OptimizelyRegistrySubmission,
  OptimizelySnapshotRequest,
} from '@objectcore/protocol-contracts';

/** Optimizely VersionStatus values mapped to S10 IRWorkflow states. */
export type OptimizelyVersionStatus =
  | 'CheckedOut'
  | 'CheckedIn'
  | 'AwaitingApproval'
  | 'Rejected'
  | 'Published'
  | 'DelayedPublish';

/** Optimizely PropertyDefinition primitive/validation descriptor. */
export interface OptimizelyPropertyDefinition {
  name: string;
  dataType: 'string' | 'xhtml' | 'number' | 'boolean' | 'content_ref' | 'url' | 'select_one';
  required: boolean;
  cultureSpecific: boolean;
  defaultValue: IRCanonicalValue | null;
  validations: Array<{
    kind: 'regex' | 'range' | 'length';
    expression: string;
    errorMessage: string | null;
  }>;
}

/** Optimizely ContentType definition (PageData, BlockData, MediaData, Commerce). */
export interface OptimizelyContentType {
  guid: string;
  name: string;
  baseType: 'PageData' | 'BlockData' | 'MediaData' | 'ProductContent' | 'CatalogNode';
  parentTypeName: string | null;
  mixinTypeNames: string[];
  properties: OptimizelyPropertyDefinition[];
}

/** Optimizely ContentArea item / Visual Builder section / ViewComponent block. */
export interface OptimizelyContentAreaBlock {
  blockKey: string;
  blockTypeName: string;
  intentCategory: string;
  displayOption: string;
  purity: 'pure_data' | 'hybrid' | 'opaque_imperative';
  props: Record<string, { valueType: string; value: IRCanonicalValue }>;
  boundFieldPaths: Array<{ targetProp: string; sourceFieldPath: string }>;
  allowedRoles: string[];
  visitorGroupId: string | null;
  razorSnippet: string | null;
  dialectHint: string | null;
  freeVariables: string[];
  sideEffectMarkers: string[];
  nestedBlocks: OptimizelyContentAreaBlock[];
}

/** Optimizely ContentArea slot collection. */
export interface OptimizelyContentAreaSlot {
  slotName: string;
  items: OptimizelyContentAreaBlock[];
}

/** Optimizely localized branch payload for a content item. */
export interface OptimizelyLanguageBranch {
  locale: string;
  urlSegment: string;
  fields: Record<string, IRCanonicalValue>;
}

/** Optimizely Content item (Page / Commerce product / Catalog node). */
export interface OptimizelyContentItem {
  contentId: number;
  workId: number;
  contentGuid: string;
  contentTypeName: string;
  name: string;
  parentContentId: number | null;
  masterLanguage: string;
  simpleAddress: string | null;
  versionStatus: OptimizelyVersionStatus;
  pendingApprovals: number;
  assignedReviewers: string[];
  enteredApprovalAtIso: string;
  sharedFields: Record<string, IRCanonicalValue>;
  languageBranches: OptimizelyLanguageBranch[];
  contentAreas: OptimizelyContentAreaSlot[];
  isCommerce: boolean;
  /** Optional broken ContentReference IDs to verify WARN dangling_refs quarantine. */
  brokenMediaRefs?: Array<{ fieldPath: string; missingNumericId: number }>;
}

/** Optimizely VisitorGroup criterion descriptor. */
export type OptimizelyVisitorGroupCriterion =
  | {
      kind: 'geo';
      countryCode: string;
      regionCode: string | null;
    }
  | {
      kind: 'time_window';
      startIso: string;
      endIso: string;
    }
  | {
      kind: 'role_membership';
      roleName: string;
    }
  | {
      kind: 'session_query';
      attributeKey: string;
      operator: 'eq' | 'contains';
      expectedValue: string;
    }
  | {
      kind: 'custom_criterion';
      criterionTypeName: string;
      rawExpression: string;
      fallbackResult: boolean;
    };

/** Optimizely VisitorGroup personalization rule. */
export interface OptimizelyVisitorGroup {
  id: string;
  name: string;
  matchType: 'All' | 'Any';
  criteria: OptimizelyVisitorGroupCriterion[];
  variantKey: string;
  priority: number;
}

/** Optimizely SiteDefinition host, start page, and redirect configuration. */
export interface OptimizelySiteDefinition {
  siteKey: string;
  hosts: Array<{
    hostName: string;
    scheme: 'https' | 'http';
    port: number | null;
    defaultLocale: string;
  }>;
  startPageContentId: number | null;
  redirects: Array<{
    id: string;
    fromPath: string;
    toUrl: string;
    statusCode: 301 | 302 | 307 | 308;
    locale: string | null;
    preserveQuery: boolean;
  }>;
}

/** Optimizely MediaData / ImageData item. */
export interface OptimizelyMediaItem {
  contentId: number;
  workId: number;
  guid: string;
  filename: string;
  mimeType: string;
  payloadSeed: string;
  phashHex: string | null;
  widthPx: number | null;
  heightPx: number | null;
  durationMs: number | null;
  focalPoint: { x: number; y: number; width: number; height: number } | null;
  localizedMetadata: Record<
    string,
    { altText: string | null; title: string | null; caption: string | null; copyright: string | null }
  >;
  referencedByContentIds: Array<{ contentId: number; fieldPath: string; cropPreset: string | null }>;
}

/** Optimizely Virtual Role / Content AccessControlList policy. */
export interface OptimizelyAccessControlPolicy {
  policyKey: string;
  subjectKind: SubjectKind;
  principalName: string;
  isInherited: boolean;
  oidcIssuerHint: string | null;
  oidcClaimKey: string;
  oidcClaimValues: string[];
  suggestedCapabilityClass: CapabilityClassHint;
  privilegeSummary: string;
  entries: Array<{
    resourceSelector: string;
    actions: IRABACAction[];
    effect: 'allow' | 'deny';
  }>;
}

/** Optimizely FormContainerBlock descriptor. */
export interface OptimizelyFormContainer {
  formId: string;
  name: string;
  endpointPath: string;
  fields: OptimizelyPropertyDefinition[];
  submitActors: string[];
  antiSpamKind: string | null;
  piiClassification: PIIClassification;
  customActorScript: string | null;
}

/** Optimizely Search & Navigation (Find) index specification. */
export interface OptimizelyFindIndex {
  indexName: string;
  endpointPath: string;
  analyzerKind: string;
  tokenizedFields: string[];
  facetFields: string[];
  boostWeights: Record<string, number>;
  synonymSets: Record<string, string[]>;
}

/** Optimizely Commerce pricing / checkout hook descriptor. */
export interface OptimizelyCommerceHook {
  hookId: string;
  name: string;
  triggerBinding: string;
  method: string;
  endpointPath: string;
  authMode: string;
  rawScriptHint: string;
  sideEffectMarkers: string[];
}

/** Optimizely incremental change event from Content Events webhook or Graph Saved cursor. */
export interface OptimizelyContentChangeEvent {
  changeId: string;
  sequenceOffset: number;
  eventKind: IRDeltaEventKind;
  domain: IRDomainKind;
  contentId: number;
  workId: number;
  occurredAt: TimestampUTC;
  savedCursor: string;
  summaryJson: string | null;
}

/** Complete read-only source dataset representing an Optimizely Content Cloud / SaaS / Commerce snapshot. */
export interface OptimizelySourceDataset {
  edition: OptimizelyCloudEdition;
  siteDefinitions: OptimizelySiteDefinition[];
  contentTypes: OptimizelyContentType[];
  contentItems: OptimizelyContentItem[];
  visitorGroups: OptimizelyVisitorGroup[];
  mediaItems: OptimizelyMediaItem[];
  accessControls: OptimizelyAccessControlPolicy[];
  forms: OptimizelyFormContainer[];
  searchIndexes: OptimizelyFindIndex[];
  commerceHooks: OptimizelyCommerceHook[];
  deltaEvents: OptimizelyContentChangeEvent[];
}

/** Behavioral probe response from an Optimizely Delivery/Graph/Web route. */
export interface OptimizelyRouteProbeResponse {
  status: number;
  headers: Record<string, string>;
  redirectChain: Array<{ url: string; status: number; location: string }>;
  htmlBody: string;
  title: string;
  metaDescription: string | null;
  canonicalUrl: string | null;
  hreflangLinks: Record<string, string>;
  headingsOutline: string[];
  jsonLdBlocks: IRCanonicalValue[];
  ariaLandmarks: string[];
  internalLinks: string[];
  matchedPolicyId: string | null;
  varyHeaders: string[];
}

/** Delta fetch outcome returned by OptimizelySourceTransport. */
export interface OptimizelyDeltaFetchResult {
  events: OptimizelyContentChangeEvent[];
  cdcModeUsed: CdcModeUsed;
  nextCursor: string;
}

/** Pluggable read-only transport interface for Optimizely Graph & Content Delivery APIs. */
export interface OptimizelySourceTransport {
  fetchSnapshotDataset(
    conn: ConnectionSpec,
    config: OptimizelyAdapterConfig,
    ctx?: ContractExecutionContext,
  ): Promise<OptimizelySourceDataset> | OptimizelySourceDataset;

  fetchDeltaEvents(
    conn: ConnectionSpec,
    config: OptimizelyAdapterConfig,
    since: Checkpoint,
    maxEvents: number,
    ctx?: ContractExecutionContext,
  ): Promise<OptimizelyDeltaFetchResult> | OptimizelyDeltaFetchResult;

  probeBehavioralRoute(
    conn: ConnectionSpec,
    routePath: string,
    query: string,
    locale: string,
    personaId: string,
    viewport: string,
    headers: Record<string, string>,
    ctx?: ContractExecutionContext,
  ): Promise<OptimizelyRouteProbeResponse> | OptimizelyRouteProbeResponse;

  refreshBearerToken?(
    conn: ConnectionSpec,
    ctx?: ContractExecutionContext,
  ): Promise<boolean> | boolean;
}

/** Bounded retry / degradation options for Optimizely fault handling. */
export interface OptimizelyDegradationPolicy {
  maxRateLimitRetries?: number;
  allowSingleAuthRefresh?: boolean;
  allowCdcPollingFallback?: boolean;
  onRetryDelayMs?: (delayMs: number) => Promise<void> | void;
}

/** Constructor options for createOptimizelyDxpAdapter(). */
export interface OptimizelyAdapterOptions {
  adapterId?: string;
  adapterSemver?: SemVer;
  defaultEdition?: OptimizelyCloudEdition;
  transport?: OptimizelySourceTransport;
  dataset?: OptimizelySourceDataset;
  degradationPolicy?: OptimizelyDegradationPolicy;
}

/** Partitioned IRBundle chunk output before SPI envelope wrapping. */
export interface PartitionedOptimizelyChunk {
  chunkIndex: number;
  totalChunks: number;
  partialBundle: import('@objectcore/ir-contracts').IRBundle;
  warnings: AdapterWarning[];
}

/** Combined Optimizely DXP adapter implementing both OC-CTR-DXP-003 and OC-CTR-SPI-001. */
export interface OptimizelyDxpAdapter extends OcCtrDxp003Contract, OcCtrSpi001Contract {
  readonly adapter_id: string;
  readonly adapter_semver: SemVer;
  getContractDescriptor(): DXPAdapterContract;
  probe(input: ProbeInput, ctx?: ContractExecutionContext): AdapterCapabilityManifest;
  snapshot(input: SnapshotInput, ctx?: ContractExecutionContext): Promise<SnapshotChunkResult>;
  delta(input: DeltaInput, ctx?: ContractExecutionContext): Promise<DeltaBatchResult>;
  captureBehavioralBaseline(
    input: CaptureBaselineInput,
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle>;
  selfTestConformance(
    input: SelfTestInput,
    ctx?: ContractExecutionContext,
  ): Promise<AdapterConformanceReport>;
  GetAdapterRegistrationDescriptor(
    input: AdapterRegistrationInput,
    ctx?: ContractExecutionContext,
  ): DXPAdapterRegistrationDescriptor;
  ExecuteProbe(
    input: OptimizelyAdapterConfig,
    ctx?: ContractExecutionContext,
  ): AdapterCapabilityManifest;
  ExecuteSnapshot(
    input: OptimizelySnapshotRequest,
    ctx?: ContractExecutionContext,
  ): Promise<SnapshotChunkResult>;
  ExecuteDelta(
    input: OptimizelyDeltaRequest,
    ctx?: ContractExecutionContext,
  ): Promise<DeltaBatchResult>;
  ExecuteBehavioralBaseline(
    input: OptimizelyBaselineRequest,
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle>;
  ExecuteSelfTestConformance(
    input: SyntheticFixtureSpec,
    ctx?: ContractExecutionContext,
  ): Promise<AdapterConformanceReport>;
  RegisterWithExtensionRegistry(
    input: OptimizelyRegistrySubmission,
    ctx?: ContractExecutionContext,
  ): OptimizelyRegistrationReceipt;
}
