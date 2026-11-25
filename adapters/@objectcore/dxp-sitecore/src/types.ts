import type {
  CapabilityClassHint,
  ContractExecutionContext,
  DanglingRefSeverity,
  FocalRect,
  IRABACAction,
  IRCanonicalValue,
  IRDeltaEventKind,
  IRDomainKind,
  IRFidelityTier,
  OcCtrSpi001Contract,
  PIIClassification,
  PolicyEvalMode,
  SubjectKind,
} from '@objectcore/ir-contracts';
import type {
  OcCtrDxp001Contract,
  SitecoreAdapterConfig,
  SitecoreTopologyMode,
} from '@objectcore/protocol-contracts';

export type SitecoreFieldTypeKind =
  | 'Single-Line Text'
  | 'Rich Text'
  | 'Multi-Line Text'
  | 'Integer'
  | 'Number'
  | 'Checkbox'
  | 'Datetime'
  | 'Droplink'
  | 'Multilist'
  | 'General Link'
  | 'Image'
  | 'File';

export interface SitecoreFieldSpec {
  fieldGuid: string;
  name: string;
  type: SitecoreFieldTypeKind;
  required: boolean;
  shared: boolean;
  unversioned: boolean;
  standardValue: IRCanonicalValue | null;
  sectionName: string;
  regexPattern?: string;
  minLength?: number;
  maxLength?: number;
  minValue?: number;
  maxValue?: number;
  deprecationNote?: string | null;
}

export interface SitecoreTemplateSpec {
  templateId: string;
  logicalName: string;
  path: string;
  version: string;
  baseTemplateIds: string[];
  mixinTemplateIds: string[];
  fields: SitecoreFieldSpec[];
}

export interface SitecoreItemSpec {
  itemId: string;
  templateId: string;
  path: string;
  canonicalSlug: string;
  name: string;
  parentItemId: string | null;
  version: number;
  locale: string;
  workflowStateId: string | null;
  isFallbackShared: boolean;
  sharedFields: Record<string, IRCanonicalValue>;
  localizedFields: Record<string, Record<string, IRCanonicalValue>>;
  sortOrder: number;
  insertOptionTemplateIds: string[];
  revisionId: string;
  updatedIso: string;
  partitionGroup?: number;
}

export type SitecoreRenderingKind = 'json_jss' | 'razor_view' | 'mvc_controller';

export interface SitecoreDataBindingSpec {
  targetProp: string;
  sourceItemId: string | null;
  sourceFieldPath: string;
  transformExpr: string | null;
}

export interface SitecoreRenderingInstance {
  instanceUid: string;
  renderingId: string;
  componentName: string;
  intentCategory: string;
  kind: SitecoreRenderingKind;
  placeholderKey: string;
  orderIndex: number;
  datasourceItemId: string | null;
  parameters: Record<string, { valueType: string; value: IRCanonicalValue }>;
  dataBindings: SitecoreDataBindingSpec[];
  caching: {
    varyByData: boolean;
    varyByUser: boolean;
  };
  residualSourceCode?: string;
  extractedFreeVariables?: string[];
  sideEffectMarkers?: string[];
  personalizationRuleSetId: string | null;
}

export interface SitecoreLayoutSpec {
  layoutId: string;
  itemId: string;
  locale: string;
  channelHint: string;
  placeholderSettingsKeys: string[];
  sharedRenderings: SitecoreRenderingInstance[];
  finalLayoutDeltaRenderings: SitecoreRenderingInstance[];
}

export type SitecoreRuleCondition =
  | { kind: 'geo_country'; country: string }
  | { kind: 'audience_segment'; segmentId: string }
  | { kind: 'context_compare'; key: string; op: string; value: string }
  | { kind: 'temporal_window'; startIso: string; endIso: string }
  | { kind: 'and'; children: SitecoreRuleCondition[] }
  | { kind: 'or'; children: SitecoreRuleCondition[] }
  | { kind: 'not'; child: SitecoreRuleCondition }
  | {
      kind: 'imperative_custom';
      ruleClassName: string;
      rawExpression: string;
      fallbackResult: boolean;
      timeoutMs?: number;
    };

export type SitecoreRuleAction =
  | { kind: 'render_variant'; variantKey: string; datasourceItemId?: string }
  | { kind: 'hide_node' }
  | { kind: 'redirect'; url: string; statusCode: number }
  | { kind: 'set_context_attr'; key: string; value: string }
  | { kind: 'no_op' };

export interface SitecoreRuleSpec {
  ruleUid: string;
  condition: SitecoreRuleCondition;
  action: SitecoreRuleAction;
  priority: number;
}

export interface SitecoreRuleSetSpec {
  ruleSetId: string;
  targetRenderingUid: string;
  placeholderKey: string;
  evaluationMode: PolicyEvalMode;
  rules: SitecoreRuleSpec[];
  defaultAction: SitecoreRuleAction;
}

export interface SitecoreWorkflowStateSpec {
  stateId: string;
  name: string;
  isFinal: boolean;
  isInitial: boolean;
  autoActionIds: string[];
}

export interface SitecoreWorkflowCommandSpec {
  commandId: string;
  fromStateId: string;
  toStateId: string;
  name: string;
  allowedRoleIds: string[];
  requiresComment: boolean;
}

export interface SitecoreWorkflowInFlightSpec {
  instanceId: string;
  itemId: string;
  revisionId: string;
  currentStateId: string;
  enteredIso: string;
  assignedPrincipals: string[];
  pendingApprovals: number;
  payloadSeed: string;
}

export interface SitecoreWorkflowSpec {
  workflowId: string;
  name: string;
  states: SitecoreWorkflowStateSpec[];
  commands: SitecoreWorkflowCommandSpec[];
  inFlightItems: SitecoreWorkflowInFlightSpec[];
}

export interface SitecoreSiteGroupingSpec {
  siteKey: string;
  hostPattern: string;
  scheme: 'https' | 'http';
  port: number | null;
  defaultLocale: string;
  rootItemId: string;
  virtualFolder: string;
  languageEmbedding: 'always' | 'asNeeded' | 'never';
}

export interface SitecoreAliasSpec {
  aliasId: string;
  hostPattern: string;
  aliasPath: string;
  targetItemId: string;
  locale: string;
  canonicalUrl: string;
}

export interface SitecoreRedirectMapSpec {
  redirectId: string;
  hostPattern: string;
  sourcePath: string;
  targetUrl: string;
  statusCode: number;
  preserveQueryString: boolean;
  locale: string | null;
}

export interface SitecoreAssetUsageRef {
  referencingItemId: string;
  fieldPath: string;
  cropPreset: string | null;
}

export interface SitecoreMediaAssetSpec {
  mediaId: string;
  sitecorePath: string;
  filename: string;
  mimeType: string;
  rawContent: string;
  phashHex: string | null;
  widthPx: number | null;
  heightPx: number | null;
  durationMs: number | null;
  focalRect: FocalRect | null;
  localizedMeta: Record<
    string,
    {
      altText: string | null;
      title: string | null;
      caption: string | null;
      copyright: string | null;
    }
  >;
  usageRefs: SitecoreAssetUsageRef[];
  partitionGroup?: number;
}

export interface SitecoreAceSpec {
  resourceSelector: string;
  allowedActions: IRABACAction[];
  effect: 'allow' | 'deny';
  condition: SitecoreRuleCondition | null;
}

export interface SitecoreSecurityRoleSpec {
  roleId: string;
  domainAndName: string;
  canonicalRoleName: string;
  subjectKind: SubjectKind;
  issuerHint: string | null;
  claimKey: string;
  claimValues: string[];
  capabilityClass: CapabilityClassHint;
  privilegeSummary: string;
  aces: SitecoreAceSpec[];
}

export interface SitecoreFormSpec {
  formId: string;
  name: string;
  submitPath: string;
  antiSpamKind: string | null;
  piiClassification: PIIClassification;
  submitActions: string[];
  customSubmitActionSource: string | null;
  fields: SitecoreFieldSpec[];
  validationRules: Array<{
    predicateKind: string;
    expression: string;
    errorMessage: string | null;
  }>;
}

export interface SitecoreSearchIndexSpec {
  indexId: string;
  name: string;
  endpointPath: string;
  analyzerKind: string;
  tokenizedFields: string[];
  facetFields: string[];
  boostWeights: Record<string, number>;
  synonymSets: Record<string, string[]>;
  computedFieldSource: string | null;
}

export interface SitecoreWebhookSpec {
  webhookId: string;
  name: string;
  triggerBinding: string;
  method: string;
  targetUrl: string;
  authMode: string;
  piiClassification: PIIClassification;
  rawHandlerSource: string | null;
}

export interface SitecoreDanglingSourceRef {
  referencingSourceId: string;
  referencingField: string;
  missingTargetGuid: string;
  sourceLocatorHint: string;
  severity: DanglingRefSeverity;
}

export interface SitecoreDeltaEventSpec {
  eventKey: string;
  sequenceOffset: number;
  eventKind: IRDeltaEventKind;
  domain: IRDomainKind;
  targetSourceId: string;
  occurredIso: string;
  revisionId: string;
  sourceLocator: string;
  updatedFragmentJson: string | null;
}

export interface SitecoreRouteProbeResult {
  status: number;
  title: string;
  metaDescription: string | null;
  headingsOutline: string[];
  redirectChain: Array<{ url: string; status: number; location: string }>;
  ariaLandmarks: string[];
  internalLinks: string[];
}

export interface SitecoreSourceCorpus {
  sourceSystemVersion: string;
  databaseScope: string;
  topologyMode: SitecoreTopologyMode;
  fidelityTier: IRFidelityTier;
  templates: SitecoreTemplateSpec[];
  items: SitecoreItemSpec[];
  layouts: SitecoreLayoutSpec[];
  ruleSets: SitecoreRuleSetSpec[];
  workflows: SitecoreWorkflowSpec[];
  siteGroupings: SitecoreSiteGroupingSpec[];
  aliases: SitecoreAliasSpec[];
  redirectMaps: SitecoreRedirectMapSpec[];
  mediaAssets: SitecoreMediaAssetSpec[];
  securityRoles: SitecoreSecurityRoleSpec[];
  forms: SitecoreFormSpec[];
  searchIndexes: SitecoreSearchIndexSpec[];
  webhooks: SitecoreWebhookSpec[];
  danglingSourceRefs: SitecoreDanglingSourceRef[];
  deltaEvents: SitecoreDeltaEventSpec[];
  routeResponses?: Record<string, SitecoreRouteProbeResult>;
}

export interface SitecoreTransportResponse<T> {
  status: number;
  retryAfterMs?: number;
  payload?: T;
  checksumHex?: string;
}

export interface SitecoreTransportHooks {
  /** Simulates/executes read-only endpoint probe; supports 429 and 401 fault simulation. */
  probeEndpoint?: (
    config: SitecoreAdapterConfig,
    attempt: number,
    authRefreshed: boolean,
  ) => Promise<SitecoreTransportResponse<{ supportsWebhooks: boolean }>> | SitecoreTransportResponse<{ supportsWebhooks: boolean }>;
  /** Simulates/executes chunk extraction; supports 429, 401, and partial chunk checksum corruption. */
  fetchCorpus?: (
    config: SitecoreAdapterConfig,
    attempt: number,
    authRefreshed: boolean,
  ) => Promise<SitecoreTransportResponse<SitecoreSourceCorpus>> | SitecoreTransportResponse<SitecoreSourceCorpus>;
  /** Simulates/executes EventQueue/webhook native CDC fetch; falling back to watermark polling on failure. */
  fetchNativeCdc?: (
    config: SitecoreAdapterConfig,
    sinceCursor: string,
    attempt: number,
    authRefreshed: boolean,
  ) => Promise<SitecoreTransportResponse<SitecoreDeltaEventSpec[]>> | SitecoreTransportResponse<SitecoreDeltaEventSpec[]>;
  /** Simulates/executes __Updated + revision watermark polling fallback. */
  fetchWatermarkPolling?: (
    config: SitecoreAdapterConfig,
    sinceWatermarkIso: string,
  ) => Promise<SitecoreTransportResponse<SitecoreDeltaEventSpec[]>> | SitecoreTransportResponse<SitecoreDeltaEventSpec[]>;
  /** Refreshes OAuth2 token once against vault auth_secret_ref on 401 expiry. */
  refreshAuthToken?: (authSecretRef: string) => Promise<boolean> | boolean;
  /** Optional clock override when ContractExecutionContext is omitted. */
  sleepMs?: (ms: number) => Promise<void> | void;
}

export interface SitecoreAdapterOptions {
  adapterId?: string;
  adapterSemver?: string;
  defaultTopologyMode?: SitecoreTopologyMode;
  defaultDatabaseScope?: string;
  defaultIncludeFinalLayoutDelta?: boolean;
  corpus?: SitecoreSourceCorpus;
  transport?: SitecoreTransportHooks;
  maxRateLimitRetries?: number;
  baseBackoffMs?: number;
  ctx?: ContractExecutionContext;
}

export interface SitecoreDxpAdapter extends OcCtrDxp001Contract, OcCtrSpi001Contract {}
