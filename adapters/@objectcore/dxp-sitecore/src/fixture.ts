import type { SitecoreTopologyMode } from '@objectcore/protocol-contracts';
import type { SitecoreSourceCorpus } from './types.js';

export const DEFAULT_SITECORE_FIXTURE_TIMESTAMP = '2026-01-01T00:00:00.000Z';

/**
 * Builds a deterministic, offline-safe Sitecore XM / XP / XM Cloud source corpus
 * spanning all 8 canonical IR domains with two self-contained item partitions so
 * both single-chunk and multi-chunk checkpoint-resume flows execute deterministically.
 */
export function buildDefaultSitecoreCorpus(
  topologyMode: SitecoreTopologyMode = 'XM_CLOUD_EDGE',
  databaseScope = 'experience-edge',
): SitecoreSourceCorpus {
  const baseTemplateGuid = '{11111111-1111-4111-8111-111111111101}';
  const articleTemplateGuid = '{11111111-1111-4111-8111-111111111102}';
  const campaignTemplateGuid = '{11111111-1111-4111-8111-111111111103}';

  const homeItemGuid = '{22222222-2222-4222-8222-222222222201}';
  const campaignItemGuid = '{22222222-2222-4222-8222-222222222202}';

  const heroRenderingUid = '{33333333-3333-4333-8333-333333333301}';
  const headerViewUid = '{33333333-3333-4333-8333-333333333302}';
  const analyticsCtrlUid = '{33333333-3333-4333-8333-333333333303}';
  const campaignHeroUid = '{33333333-3333-4333-8333-333333333304}';

  const heroRuleSetGuid = '{44444444-4444-4444-8444-444444444401}';
  const campaignRuleSetGuid = '{44444444-4444-4444-8444-444444444402}';

  const workflowGuid = '{55555555-5555-4555-8555-555555555501}';
  const wfDraftGuid = '{55555555-5555-4555-8555-555555555511}';
  const wfReviewGuid = '{55555555-5555-4555-8555-555555555512}';
  const wfFinalGuid = '{55555555-5555-4555-8555-555555555513}';

  const authorRoleGuid = '{66666666-6666-4666-8666-666666666601}';
  const reviewerRoleGuid = '{66666666-6666-4666-8666-666666666602}';

  const heroMediaGuid = '{77777777-7777-4777-8777-777777777701}';
  const campaignMediaGuid = '{77777777-7777-4777-8777-777777777702}';

  return {
    sourceSystemVersion: 'Sitecore XM Cloud 2025.1',
    databaseScope,
    topologyMode,
    fidelityTier: 'full_ast',
    templates: [
      {
        templateId: baseTemplateGuid,
        logicalName: 'BasePage',
        path: '/sitecore/templates/Foundation/Experience/BasePage',
        version: '1.0.0',
        baseTemplateIds: [],
        mixinTemplateIds: [],
        fields: [
          {
            fieldGuid: '{aaaaaaaa-0001-4000-8000-000000000001}',
            name: 'pageTitle',
            type: 'Single-Line Text',
            required: true,
            shared: false,
            unversioned: false,
            standardValue: 'Untitled Page',
            sectionName: 'Content',
            minLength: 1,
            maxLength: 160,
          },
          {
            fieldGuid: '{aaaaaaaa-0001-4000-8000-000000000002}',
            name: 'canonicalSlug',
            type: 'Single-Line Text',
            required: true,
            shared: true,
            unversioned: false,
            standardValue: '/',
            sectionName: 'Routing',
            regexPattern: '^/[a-z0-9\\-/]*$',
          },
        ],
      },
      {
        templateId: articleTemplateGuid,
        logicalName: 'ArticlePage',
        path: '/sitecore/templates/Project/Corporate/ArticlePage',
        version: '1.0.0',
        baseTemplateIds: [baseTemplateGuid],
        mixinTemplateIds: [],
        fields: [
          {
            fieldGuid: '{aaaaaaaa-0002-4000-8000-000000000001}',
            name: 'headline',
            type: 'Single-Line Text',
            required: true,
            shared: false,
            unversioned: false,
            standardValue: 'Welcome to ObjectCore',
            sectionName: 'Editorial',
            minLength: 3,
            maxLength: 120,
          },
          {
            fieldGuid: '{aaaaaaaa-0002-4000-8000-000000000002}',
            name: 'bodyRichText',
            type: 'Rich Text',
            required: false,
            shared: false,
            unversioned: false,
            standardValue: '<p>Default editorial summary.</p>',
            sectionName: 'Editorial',
          },
          {
            fieldGuid: '{aaaaaaaa-0002-4000-8000-000000000003}',
            name: 'heroImage',
            type: 'Image',
            required: false,
            shared: true,
            unversioned: false,
            standardValue: null,
            sectionName: 'Media',
          },
        ],
      },
      {
        templateId: campaignTemplateGuid,
        logicalName: 'LandingCampaignPage',
        path: '/sitecore/templates/Project/Corporate/LandingCampaignPage',
        version: '1.0.0',
        baseTemplateIds: [],
        mixinTemplateIds: [],
        fields: [
          {
            fieldGuid: '{aaaaaaaa-0003-4000-8000-000000000001}',
            name: 'campaignTitle',
            type: 'Single-Line Text',
            required: true,
            shared: false,
            unversioned: false,
            standardValue: 'Campaign Launch',
            sectionName: 'Campaign',
            minLength: 1,
            maxLength: 140,
          },
          {
            fieldGuid: '{aaaaaaaa-0003-4000-8000-000000000002}',
            name: 'conversionTarget',
            type: 'Integer',
            required: false,
            shared: true,
            unversioned: false,
            standardValue: 100,
            sectionName: 'Metrics',
            minValue: 0,
            maxValue: 1000000,
          },
        ],
      },
    ],
    items: [
      {
        itemId: homeItemGuid,
        templateId: articleTemplateGuid,
        path: '/sitecore/content/Global/Corporate/Home',
        canonicalSlug: '/home',
        name: 'Home',
        parentItemId: null,
        version: 1,
        locale: 'en-US',
        workflowStateId: wfFinalGuid,
        isFallbackShared: true,
        sharedFields: {
          canonicalSlug: '/home',
          navigationVisible: true,
        },
        localizedFields: {
          'en-US': {
            pageTitle: 'ObjectCore Sitecore Home',
            headline: 'Unified Experience Platform',
            bodyRichText: '<p>Composable experience delivery.</p>',
          },
        },
        sortOrder: 100,
        insertOptionTemplateIds: [articleTemplateGuid],
        revisionId: 'rev-home-0001',
        updatedIso: '2026-01-01T00:00:00.000Z',
        partitionGroup: 0,
      },
      {
        itemId: campaignItemGuid,
        templateId: campaignTemplateGuid,
        path: '/sitecore/content/Global/Corporate/Campaign',
        canonicalSlug: '/campaign',
        name: 'Campaign',
        parentItemId: null,
        version: 1,
        locale: 'en-US',
        workflowStateId: wfFinalGuid,
        isFallbackShared: false,
        sharedFields: {
          conversionTarget: 500,
        },
        localizedFields: {
          'en-US': {
            campaignTitle: 'Winter Platform Launch',
          },
        },
        sortOrder: 200,
        insertOptionTemplateIds: [],
        revisionId: 'rev-campaign-0001',
        updatedIso: '2026-01-01T00:00:00.000Z',
        partitionGroup: 1,
      },
    ],
    layouts: [
      {
        layoutId: '{88888888-0001-4000-8000-000000000001}',
        itemId: homeItemGuid,
        locale: 'en-US',
        channelHint: 'web',
        placeholderSettingsKeys: ['header', 'main', 'sidebar'],
        sharedRenderings: [
          {
            instanceUid: heroRenderingUid,
            renderingId: '{99999999-0001-4000-8000-000000000001}',
            componentName: 'HeroBanner',
            intentCategory: 'hero',
            kind: 'json_jss',
            placeholderKey: 'main',
            orderIndex: 0,
            datasourceItemId: homeItemGuid,
            parameters: {
              variant: { valueType: 'string', value: 'shared-default' },
              fullBleed: { valueType: 'boolean', value: true },
            },
            dataBindings: [
              {
                targetProp: 'heading',
                sourceItemId: homeItemGuid,
                sourceFieldPath: 'headline',
                transformExpr: null,
              },
            ],
            caching: { varyByData: true, varyByUser: false },
            personalizationRuleSetId: heroRuleSetGuid,
          },
          {
            instanceUid: headerViewUid,
            renderingId: '{99999999-0002-4000-8000-000000000002}',
            componentName: 'GlobalHeader',
            intentCategory: 'navigation',
            kind: 'razor_view',
            placeholderKey: 'header',
            orderIndex: 0,
            datasourceItemId: null,
            parameters: {
              sticky: { valueType: 'boolean', value: true },
            },
            dataBindings: [],
            caching: { varyByData: true, varyByUser: false },
            residualSourceCode: '@model HeaderViewModel\n<header>@Html.DisplayFor(m => m.Title)</header>',
            extractedFreeVariables: ['Model.Title'],
            sideEffectMarkers: [],
            personalizationRuleSetId: null,
          },
        ],
        finalLayoutDeltaRenderings: [
          {
            instanceUid: heroRenderingUid,
            renderingId: '{99999999-0001-4000-8000-000000000001}',
            componentName: 'HeroBanner',
            intentCategory: 'hero',
            kind: 'json_jss',
            placeholderKey: 'main',
            orderIndex: 0,
            datasourceItemId: homeItemGuid,
            parameters: {
              variant: { valueType: 'string', value: 'final-localized-hero' },
              fullBleed: { valueType: 'boolean', value: true },
            },
            dataBindings: [
              {
                targetProp: 'heading',
                sourceItemId: homeItemGuid,
                sourceFieldPath: 'headline',
                transformExpr: null,
              },
            ],
            caching: { varyByData: true, varyByUser: true },
            personalizationRuleSetId: heroRuleSetGuid,
          },
          {
            instanceUid: analyticsCtrlUid,
            renderingId: '{99999999-0003-4000-8000-000000000003}',
            componentName: 'LegacyTelemetryPanel',
            intentCategory: 'telemetry',
            kind: 'mvc_controller',
            placeholderKey: 'sidebar',
            orderIndex: 0,
            datasourceItemId: null,
            parameters: {},
            dataBindings: [],
            caching: { varyByData: false, varyByUser: true },
            residualSourceCode: 'public class TelemetryController : Controller { public ActionResult Index() => View(); }',
            extractedFreeVariables: ['HttpContext.Request.Cookies'],
            sideEffectMarkers: ['http_session_read'],
            personalizationRuleSetId: null,
          },
        ],
      },
      {
        layoutId: '{88888888-0002-4000-8000-000000000002}',
        itemId: campaignItemGuid,
        locale: 'en-US',
        channelHint: 'web',
        placeholderSettingsKeys: ['main'],
        sharedRenderings: [
          {
            instanceUid: campaignHeroUid,
            renderingId: '{99999999-0004-4000-8000-000000000004}',
            componentName: 'CampaignSpotlight',
            intentCategory: 'hero',
            kind: 'json_jss',
            placeholderKey: 'main',
            orderIndex: 0,
            datasourceItemId: campaignItemGuid,
            parameters: {
              theme: { valueType: 'string', value: 'contrast' },
            },
            dataBindings: [
              {
                targetProp: 'title',
                sourceItemId: campaignItemGuid,
                sourceFieldPath: 'campaignTitle',
                transformExpr: null,
              },
            ],
            caching: { varyByData: true, varyByUser: false },
            personalizationRuleSetId: campaignRuleSetGuid,
          },
        ],
        finalLayoutDeltaRenderings: [],
      },
    ],
    ruleSets: [
      {
        ruleSetId: heroRuleSetGuid,
        targetRenderingUid: heroRenderingUid,
        placeholderKey: 'main',
        evaluationMode: 'first_match',
        rules: [
          {
            ruleUid: '{bbbbbbbb-0001-4000-8000-000000000001}',
            priority: 10,
            condition: {
              kind: 'and',
              children: [
                { kind: 'geo_country', country: 'US' },
                { kind: 'audience_segment', segmentId: 'enterprise-buyer' },
              ],
            },
            action: { kind: 'render_variant', variantKey: 'enterprise-us-hero' },
          },
          {
            ruleUid: '{bbbbbbbb-0001-4000-8000-000000000002}',
            priority: 20,
            condition: {
              kind: 'imperative_custom',
              ruleClassName: 'Corporate.Rules.CustomSessionRuleCondition',
              rawExpression: 'Session.Profile["Tier"] == "VIP"',
              fallbackResult: false,
              timeoutMs: 25,
            },
            action: { kind: 'hide_node' },
          },
        ],
        defaultAction: { kind: 'no_op' },
      },
      {
        ruleSetId: campaignRuleSetGuid,
        targetRenderingUid: campaignHeroUid,
        placeholderKey: 'main',
        evaluationMode: 'priority_lattice',
        rules: [
          {
            ruleUid: '{bbbbbbbb-0002-4000-8000-000000000001}',
            priority: 10,
            condition: {
              kind: 'temporal_window',
              startIso: '2026-01-01T00:00:00.000Z',
              endIso: '2026-12-31T23:59:59.000Z',
            },
            action: { kind: 'render_variant', variantKey: 'active-campaign-2026' },
          },
        ],
        defaultAction: { kind: 'no_op' },
      },
    ],
    workflows: [
      {
        workflowId: workflowGuid,
        name: 'CorporateEditorialWorkflow',
        states: [
          { stateId: wfDraftGuid, name: 'Draft', isFinal: false, isInitial: true, autoActionIds: [] },
          { stateId: wfReviewGuid, name: 'AwaitingApproval', isFinal: false, isInitial: false, autoActionIds: [] },
          { stateId: wfFinalGuid, name: 'Final', isFinal: true, isInitial: false, autoActionIds: [] },
        ],
        commands: [
          {
            commandId: '{55555555-5555-4555-8555-555555555521}',
            fromStateId: wfDraftGuid,
            toStateId: wfReviewGuid,
            name: 'Submit',
            allowedRoleIds: [authorRoleGuid],
            requiresComment: false,
          },
          {
            commandId: '{55555555-5555-4555-8555-555555555522}',
            fromStateId: wfReviewGuid,
            toStateId: wfFinalGuid,
            name: 'Approve',
            allowedRoleIds: [reviewerRoleGuid],
            requiresComment: true,
          },
        ],
        inFlightItems: [
          {
            instanceId: 'wf-inst-home-v1',
            itemId: homeItemGuid,
            revisionId: 'rev-home-0001',
            currentStateId: wfFinalGuid,
            enteredIso: '2026-01-01T00:00:00.000Z',
            assignedPrincipals: ['role:content_reviewer'],
            pendingApprovals: 0,
            payloadSeed: 'home-editorial-payload-v1',
          },
        ],
      },
    ],
    siteGroupings: [
      {
        siteKey: 'corporate',
        hostPattern: 'www.example.com',
        scheme: 'https',
        port: null,
        defaultLocale: 'en-US',
        rootItemId: homeItemGuid,
        virtualFolder: '/',
        languageEmbedding: 'asNeeded',
      },
    ],
    aliases: [
      {
        aliasId: '{cccccccc-0001-4000-8000-000000000001}',
        hostPattern: 'www.example.com',
        aliasPath: '/launch',
        targetItemId: homeItemGuid,
        locale: 'en-US',
        canonicalUrl: 'https://www.example.com/home',
      },
    ],
    redirectMaps: [
      {
        redirectId: '{dddddddd-0001-4000-8000-000000000001}',
        hostPattern: 'www.example.com',
        sourcePath: '/legacy-home',
        targetUrl: 'https://www.example.com/home',
        statusCode: 301,
        preserveQueryString: true,
        locale: 'en-US',
      },
    ],
    mediaAssets: [
      {
        mediaId: heroMediaGuid,
        sitecorePath: '/sitecore/media library/Project/Corporate/hero-banner',
        filename: 'hero-banner.png',
        mimeType: 'image/png',
        rawContent: 'sitecore-hero-banner-binary-fixture-v1',
        phashHex: 'a5a55a5af0f00f0f',
        widthPx: 1440,
        heightPx: 720,
        durationMs: null,
        focalRect: { x_norm: 0.25, y_norm: 0.2, width_norm: 0.5, height_norm: 0.6 },
        localizedMeta: {
          'en-US': {
            altText: 'Corporate platform hero banner',
            title: 'Hero Banner',
            caption: null,
            copyright: 'Example Corp',
          },
        },
        usageRefs: [
          {
            referencingItemId: homeItemGuid,
            fieldPath: 'localized_fields.en-US.heroImage',
            cropPreset: 'hero_desktop',
          },
        ],
        partitionGroup: 0,
      },
      {
        mediaId: campaignMediaGuid,
        sitecorePath: '/sitecore/media library/Project/Corporate/campaign-banner',
        filename: 'campaign-banner.webp',
        mimeType: 'image/webp',
        rawContent: 'sitecore-campaign-banner-binary-fixture-v1',
        phashHex: '1234567890abcdef',
        widthPx: 1200,
        heightPx: 630,
        durationMs: null,
        focalRect: { x_norm: 0.1, y_norm: 0.1, width_norm: 0.8, height_norm: 0.8 },
        localizedMeta: {
          'en-US': {
            altText: 'Winter campaign spotlight graphic',
            title: 'Campaign Banner',
            caption: null,
            copyright: 'Example Corp',
          },
        },
        usageRefs: [
          {
            referencingItemId: campaignItemGuid,
            fieldPath: 'shared_fields.campaignBanner',
            cropPreset: 'campaign_card',
          },
        ],
        partitionGroup: 1,
      },
    ],
    securityRoles: [
      {
        roleId: authorRoleGuid,
        domainAndName: 'sitecore\\Author',
        canonicalRoleName: 'content_author',
        subjectKind: 'role',
        issuerHint: 'https://identity.example.com',
        claimKey: 'roles',
        claimValues: ['content_author'],
        capabilityClass: 'read_author',
        privilegeSummary: 'Author and submit editorial content while denied direct publish/admin',
        aces: [
          {
            resourceSelector: 'entity:*',
            allowedActions: ['publish', 'admin'],
            effect: 'deny',
            condition: null,
          },
          {
            resourceSelector: 'entity:*',
            allowedActions: ['read', 'create', 'update'],
            effect: 'allow',
            condition: null,
          },
        ],
      },
      {
        roleId: reviewerRoleGuid,
        domainAndName: 'sitecore\\Reviewer',
        canonicalRoleName: 'content_reviewer',
        subjectKind: 'role',
        issuerHint: 'https://identity.example.com',
        claimKey: 'roles',
        claimValues: ['content_reviewer'],
        capabilityClass: 'reviewer',
        privilegeSummary: 'Review and approve editorial workflow transitions',
        aces: [
          {
            resourceSelector: 'entity:*',
            allowedActions: ['read', 'publish'],
            effect: 'allow',
            condition: null,
          },
        ],
      },
    ],
    forms: [
      {
        formId: '{eeeeeeee-0001-4000-8000-000000000001}',
        name: 'ContactUsForm',
        submitPath: '/api/forms/contact',
        antiSpamKind: 'honeypot',
        piiClassification: 'moderate_contact',
        submitActions: ['SendEmailMessage', 'CustomCrmSyncAction'],
        customSubmitActionSource:
          'public class CustomCrmSyncAction : SubmitActionBase<string> { protected override bool Execute(string data, FormSubmitContext ctx) => true; }',
        fields: [
          {
            fieldGuid: '{eeeeeeee-0001-4000-8000-000000000011}',
            name: 'email',
            type: 'Single-Line Text',
            required: true,
            shared: true,
            unversioned: false,
            standardValue: null,
            sectionName: 'FormFields',
            regexPattern: '^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$',
          },
        ],
        validationRules: [
          {
            predicateKind: 'regex',
            expression: '^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$',
            errorMessage: 'Valid email address required',
          },
        ],
      },
    ],
    searchIndexes: [
      {
        indexId: '{ffffffff-0001-4000-8000-000000000001}',
        name: 'corporate_web_index',
        endpointPath: '/api/search/corporate',
        analyzerKind: 'standard',
        tokenizedFields: ['pageTitle', 'headline', 'bodyRichText'],
        facetFields: ['locale', 'templateName'],
        boostWeights: { pageTitle: 3, headline: 2 },
        synonymSets: { platform: ['dxp', 'experience-os'] },
        computedFieldSource: null,
      },
    ],
    webhooks: [
      {
        webhookId: '{ffffffff-0002-4000-8000-000000000001}',
        name: 'PublishCompletedWebhook',
        triggerBinding: 'publish:end',
        method: 'POST',
        targetUrl: 'https://hooks.example.com/publish-completed',
        authMode: 'hmac_header_vault_ref',
        piiClassification: 'none',
        rawHandlerSource: 'EventQueue.Subscribe("publish:end", handler)',
      },
    ],
    danglingSourceRefs: [],
    deltaEvents: [
      {
        eventKey: 'delta-home-upsert',
        sequenceOffset: 1,
        eventKind: 'Upsert',
        domain: 'schemas_content',
        targetSourceId: homeItemGuid,
        occurredIso: '2026-01-01T00:01:00.000Z',
        revisionId: 'rev-home-0002',
        sourceLocator: `sitecore://${databaseScope}/sitecore/content/Global/Corporate/Home`,
        updatedFragmentJson: '{"headline":"Updated Experience Platform"}',
      },
      {
        eventKey: 'delta-route-change',
        sequenceOffset: 2,
        eventKind: 'RouteChange',
        domain: 'routes',
        targetSourceId: homeItemGuid,
        occurredIso: '2026-01-01T00:02:00.000Z',
        revisionId: 'rev-route-0002',
        sourceLocator: `sitecore://${databaseScope}/sitecore/system/Aliases/launch`,
        updatedFragmentJson: '{"path":"/launch"}',
      },
    ],
    routeResponses: {
      '/home': {
        status: 200,
        title: 'ObjectCore Sitecore Home',
        metaDescription: 'Composable experience delivery.',
        headingsOutline: ['Unified Experience Platform'],
        redirectChain: [],
        ariaLandmarks: ['banner', 'main', 'complementary'],
        internalLinks: ['/campaign', '/launch'],
      },
      '/campaign': {
        status: 200,
        title: 'Winter Platform Launch',
        metaDescription: 'Winter campaign spotlight.',
        headingsOutline: ['Winter Platform Launch'],
        redirectChain: [],
        ariaLandmarks: ['main'],
        internalLinks: ['/home'],
      },
    },
  };
}
