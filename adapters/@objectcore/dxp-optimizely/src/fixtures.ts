import { computeDomainDigest } from '@objectcore/canonical-ir';
import {
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type SyntheticFixtureSpec,
} from '@objectcore/ir-contracts';
import type { OptimizelySourceDataset } from './types.js';

/**
 * Deterministic offline Optimizely Content Cloud / SaaS Visual Builder / Commerce dataset
 * exercising all 8 canonical S10 IR domains with zero network dependencies.
 */
export const DEFAULT_OPTIMIZELY_DATASET: OptimizelySourceDataset = {
  edition: 'PAAS_CMS_12',
  siteDefinitions: [
    {
      siteKey: 'global-web',
      hosts: [
        {
          hostName: 'www.acme-digital.example',
          scheme: 'https',
          port: null,
          defaultLocale: 'en-US',
        },
      ],
      startPageContentId: 101,
      redirects: [
        {
          id: 'redir-legacy-news',
          fromPath: '/legacy-news',
          toUrl: '/insights',
          statusCode: 301,
          locale: 'en-US',
          preserveQuery: true,
        },
      ],
    },
  ],
  contentTypes: [
    {
      guid: '8d9c7f12-34ab-4c89-9d01-000000000101',
      name: 'LandingPage',
      baseType: 'PageData',
      parentTypeName: null,
      mixinTypeNames: [],
      properties: [
        {
          name: 'title',
          dataType: 'string',
          required: true,
          cultureSpecific: true,
          defaultValue: null,
          validations: [
            {
              kind: 'length',
              expression: 'min=1,max=160',
              errorMessage: 'Title must be between 1 and 160 characters',
            },
          ],
        },
        {
          name: 'hero_summary',
          dataType: 'xhtml',
          required: false,
          cultureSpecific: true,
          defaultValue: null,
          validations: [],
        },
        {
          name: 'display_priority',
          dataType: 'number',
          required: true,
          cultureSpecific: false,
          defaultValue: 10,
          validations: [
            {
              kind: 'range',
              expression: 'min=0,max=100',
              errorMessage: 'Display priority must be in [0, 100]',
            },
          ],
        },
      ],
    },
    {
      guid: '8d9c7f12-34ab-4c89-9d01-000000000102',
      name: 'EditorialArticlePage',
      baseType: 'PageData',
      parentTypeName: 'LandingPage',
      mixinTypeNames: [],
      properties: [
        {
          name: 'title',
          dataType: 'string',
          required: true,
          cultureSpecific: true,
          defaultValue: null,
          validations: [
            {
              kind: 'regex',
              expression: '^[A-Za-z0-9\\s\\-:,\\.]{3,160}$',
              errorMessage: 'Title contains unsupported characters',
            },
          ],
        },
        {
          name: 'category',
          dataType: 'string',
          required: true,
          cultureSpecific: false,
          defaultValue: 'insights',
          validations: [],
        },
        {
          name: 'featured_image',
          dataType: 'content_ref',
          required: false,
          cultureSpecific: false,
          defaultValue: null,
          validations: [],
        },
      ],
    },
    {
      guid: '8d9c7f12-34ab-4c89-9d01-000000000103',
      name: 'HeroBannerBlock',
      baseType: 'BlockData',
      parentTypeName: null,
      mixinTypeNames: [],
      properties: [
        {
          name: 'heading',
          dataType: 'string',
          required: true,
          cultureSpecific: true,
          defaultValue: null,
          validations: [],
        },
        {
          name: 'cta_url',
          dataType: 'url',
          required: false,
          cultureSpecific: true,
          defaultValue: null,
          validations: [],
        },
      ],
    },
    {
      guid: '8d9c7f12-34ab-4c89-9d01-000000000104',
      name: 'CatalogProductPage',
      baseType: 'ProductContent',
      parentTypeName: null,
      mixinTypeNames: ['LandingPage'],
      properties: [
        {
          name: 'sku',
          dataType: 'string',
          required: true,
          cultureSpecific: false,
          defaultValue: null,
          validations: [
            {
              kind: 'regex',
              expression: '^[A-Z0-9-]{4,32}$',
              errorMessage: 'SKU must be uppercase alphanumeric with hyphens',
            },
          ],
        },
        {
          name: 'unit_price_cents',
          dataType: 'number',
          required: true,
          cultureSpecific: false,
          defaultValue: 0,
          validations: [
            {
              kind: 'range',
              expression: 'min=0,max=10000000',
              errorMessage: 'Unit price cannot be negative',
            },
          ],
        },
      ],
    },
  ],
  contentItems: [
    {
      contentId: 101,
      workId: 1,
      contentGuid: '10000000-0000-4000-8000-000000000101',
      contentTypeName: 'LandingPage',
      name: 'Home',
      parentContentId: null,
      masterLanguage: 'en-US',
      simpleAddress: null,
      versionStatus: 'Published',
      pendingApprovals: 0,
      assignedReviewers: [],
      enteredApprovalAtIso: '2026-01-01T00:00:00.000Z',
      sharedFields: {
        display_priority: 1,
        section_code: 'root',
      },
      languageBranches: [
        {
          locale: 'en-US',
          urlSegment: 'home',
          fields: {
            title: 'Composable Digital Experience Home',
            hero_summary: '<p>Enterprise content and commerce delivery.</p>',
          },
        },
        {
          locale: 'sv-SE',
          urlSegment: 'hem',
          fields: {
            title: 'Komponerbar Digital Upplevelse Hem',
            hero_summary: '<p>Innehall och handel i realtid.</p>',
          },
        },
      ],
      contentAreas: [
        {
          slotName: 'main_region',
          items: [
            {
              blockKey: 'hero-primary',
              blockTypeName: 'HeroBannerBlock',
              intentCategory: 'hero',
              displayOption: 'full-width',
              purity: 'pure_data',
              props: {
                display_option: { valueType: 'string', value: 'full-width' },
                heading: { valueType: 'string', value: 'Welcome to Digital Commerce' },
              },
              boundFieldPaths: [{ targetProp: 'heading', sourceFieldPath: 'title' }],
              allowedRoles: ['WebEditors'],
              visitorGroupId: 'vg-nordic-business',
              razorSnippet: null,
              dialectHint: null,
              freeVariables: [],
              sideEffectMarkers: [],
              nestedBlocks: [
                {
                  blockKey: 'hero-nested-callout',
                  blockTypeName: 'HeroBannerBlock',
                  intentCategory: 'callout',
                  displayOption: 'half-width',
                  purity: 'hybrid',
                  props: {
                    display_option: { valueType: 'string', value: 'half-width' },
                    subheading: { valueType: 'string', value: 'Explore Architecture' },
                  },
                  boundFieldPaths: [],
                  allowedRoles: [],
                  visitorGroupId: null,
                  razorSnippet: '@Html.PropertyFor(m => m.CurrentPage.HeroSummary)',
                  dialectHint: 'optimizely-razor-helper',
                  freeVariables: ['CurrentPage.HeroSummary'],
                  sideEffectMarkers: [],
                  nestedBlocks: [],
                },
              ],
            },
            {
              blockKey: 'promo-viewcomponent',
              blockTypeName: 'PromoViewWidget',
              intentCategory: 'recommendation_widget',
              displayOption: 'third-width',
              purity: 'opaque_imperative',
              props: {
                display_option: { valueType: 'string', value: 'third-width' },
              },
              boundFieldPaths: [],
              allowedRoles: [],
              visitorGroupId: 'vg-custom-loyalty',
              razorSnippet: '@await Component.InvokeAsync("DynamicPromoRail", new { maxItems = 4 })',
              dialectHint: 'optimizely-razor-viewcomponent',
              freeVariables: ['maxItems', 'CurrentPrincipal'],
              sideEffectMarkers: ['telemetry_track'],
              nestedBlocks: [],
            },
          ],
        },
      ],
      isCommerce: false,
    },
    {
      contentId: 104,
      workId: 12,
      contentGuid: '10000000-0000-4000-8000-000000000104',
      contentTypeName: 'EditorialArticlePage',
      name: 'Headless Architecture Guide',
      parentContentId: 101,
      masterLanguage: 'en-US',
      simpleAddress: '/guide',
      versionStatus: 'AwaitingApproval',
      pendingApprovals: 2,
      assignedReviewers: ['principal:reviewer-nordics'],
      enteredApprovalAtIso: '2026-01-01T00:00:00.000Z',
      sharedFields: {
        category: 'insights',
        featured_image_ref: 'media-501',
      },
      languageBranches: [
        {
          locale: 'en-US',
          urlSegment: 'insights',
          fields: {
            title: 'Headless Architecture Guide',
          },
        },
      ],
      contentAreas: [
        {
          slotName: 'sidebar_region',
          items: [
            {
              blockKey: 'article-cta',
              blockTypeName: 'HeroBannerBlock',
              intentCategory: 'call_to_action',
              displayOption: 'narrow',
              purity: 'pure_data',
              props: {
                display_option: { valueType: 'string', value: 'narrow' },
                heading: { valueType: 'string', value: 'Download Whitepaper' },
              },
              boundFieldPaths: [{ targetProp: 'heading', sourceFieldPath: 'title' }],
              allowedRoles: [],
              visitorGroupId: null,
              razorSnippet: null,
              dialectHint: null,
              freeVariables: [],
              sideEffectMarkers: [],
              nestedBlocks: [],
            },
          ],
        },
      ],
      isCommerce: false,
    },
    {
      contentId: 201,
      workId: 3,
      contentGuid: '10000000-0000-4000-8000-000000000201',
      contentTypeName: 'CatalogProductPage',
      name: 'Enterprise Edge Sensor',
      parentContentId: 101,
      masterLanguage: 'en-US',
      simpleAddress: null,
      versionStatus: 'Published',
      pendingApprovals: 0,
      assignedReviewers: [],
      enteredApprovalAtIso: '2026-01-01T00:00:00.000Z',
      sharedFields: {
        sku: 'EDGE-SNS-400',
        unit_price_cents: 24900,
      },
      languageBranches: [
        {
          locale: 'en-US',
          urlSegment: 'products/edge-sensor',
          fields: {
            title: 'Enterprise Edge Sensor',
          },
        },
      ],
      contentAreas: [],
      isCommerce: true,
    },
  ],
  visitorGroups: [
    {
      id: 'vg-nordic-business',
      name: 'Nordic Business Hours Audience',
      matchType: 'All',
      criteria: [
        {
          kind: 'geo',
          countryCode: 'SE',
          regionCode: 'AB',
        },
        {
          kind: 'role_membership',
          roleName: 'content_editors',
        },
      ],
      variantKey: 'nordic-b2b-hero',
      priority: 10,
    },
    {
      id: 'vg-custom-loyalty',
      name: 'Custom Loyalty Tier Evaluator',
      matchType: 'Any',
      criteria: [
        {
          kind: 'custom_criterion',
          criterionTypeName: 'CustomLoyaltyScoreCriterion',
          rawExpression: 'LoyaltyService.GetTier(ctx.User) >= Tier.Gold',
          fallbackResult: false,
        },
      ],
      variantKey: 'loyalty-gold-promo',
      priority: 20,
    },
  ],
  mediaItems: [
    {
      contentId: 501,
      workId: 2,
      guid: '50000000-0000-4000-8000-000000000501',
      filename: 'architecture-hero.png',
      mimeType: 'image/png',
      payloadSeed: 'optimizely-deterministic-hero-media-bytes-501',
      phashHex: 'a1b2c3d4e5f60718',
      widthPx: 1600,
      heightPx: 900,
      durationMs: null,
      focalPoint: { x: 0.25, y: 0.2, width: 0.5, height: 0.6 },
      localizedMetadata: {
        'en-US': {
          altText: 'Composable platform architecture diagram',
          title: 'Architecture Hero',
          caption: 'High-level platform overview',
          copyright: 'Acme Digital',
        },
      },
      referencedByContentIds: [
        {
          contentId: 104,
          fieldPath: 'shared_fields.featured_image_ref',
          cropPreset: 'hero_16_9',
        },
      ],
    },
  ],
  accessControls: [
    {
      policyKey: 'acl-editors',
      subjectKind: 'role',
      principalName: 'content_editors',
      isInherited: true,
      oidcIssuerHint: 'https://identity.acme-digital.example',
      oidcClaimKey: 'roles',
      oidcClaimValues: ['WebEditors', 'EditorialAuthors'],
      suggestedCapabilityClass: 'read_author',
      privilegeSummary: 'Author and submit editorial pages for approval',
      entries: [
        {
          resourceSelector: 'entity:admin_settings/*',
          actions: ['admin', 'delete'],
          effect: 'deny',
        },
        {
          resourceSelector: 'entity:editorial/*',
          actions: ['read', 'create', 'update'],
          effect: 'allow',
        },
      ],
    },
    {
      policyKey: 'acl-approvers',
      subjectKind: 'group',
      principalName: 'content_approvers',
      isInherited: false,
      oidcIssuerHint: 'https://identity.acme-digital.example',
      oidcClaimKey: 'groups',
      oidcClaimValues: ['EditorialApprovers'],
      suggestedCapabilityClass: 'publisher',
      privilegeSummary: 'Review and publish approved content branches',
      entries: [
        {
          resourceSelector: 'entity:editorial/*',
          actions: ['read', 'publish'],
          effect: 'allow',
        },
      ],
    },
  ],
  forms: [
    {
      formId: 'lead-capture-v1',
      name: 'EnterpriseLeadForm',
      endpointPath: '/api/forms/lead-capture',
      fields: [
        {
          name: 'business_email',
          dataType: 'string',
          required: true,
          cultureSpecific: false,
          defaultValue: null,
          validations: [
            {
              kind: 'regex',
              expression: '^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$',
              errorMessage: 'Valid email address required',
            },
          ],
        },
      ],
      submitActors: ['webhook_crm_actor', 'email_notification_actor'],
      antiSpamKind: 'honeypot',
      piiClassification: 'moderate_contact',
      customActorScript: null,
    },
  ],
  searchIndexes: [
    {
      indexName: 'unified_site_index',
      endpointPath: '/api/search/query',
      analyzerKind: 'multilingual_stemming',
      tokenizedFields: ['title', 'hero_summary', 'category'],
      facetFields: ['category', 'locale'],
      boostWeights: { title: 3, category: 1.5 },
      synonymSets: {
        cms: ['dxp', 'content_platform'],
      },
    },
  ],
  commerceHooks: [
    {
      hookId: 'commerce-pricing-checkout',
      name: 'OrderCheckoutPricingHook',
      triggerBinding: 'on_checkout_calculate',
      method: 'POST',
      endpointPath: '/api/commerce/checkout/calculate',
      authMode: 'oauth2_client_credentials_vault_ref',
      rawScriptHint: 'IPromotionEngine.Evaluate(cart, marketContext);',
      sideEffectMarkers: ['payment_gateway_quote', 'order_ledger_write'],
    },
  ],
  deltaEvents: [
    {
      changeId: 'chg-104-13',
      sequenceOffset: 1,
      eventKind: 'Upsert',
      domain: 'schemas_content',
      contentId: 104,
      workId: 13,
      occurredAt: { iso8601_utc: '2026-01-01T00:05:00.000Z', epoch_ms: 1767225900000 },
      savedCursor: '2026-01-01T00:05:00.000Z#104_13',
      summaryJson: '{"slug":"/insights","revision":"rev-104-13"}',
    },
    {
      changeId: 'chg-101-2',
      sequenceOffset: 2,
      eventKind: 'WorkflowTransition',
      domain: 'workflows',
      contentId: 101,
      workId: 2,
      occurredAt: { iso8601_utc: '2026-01-01T00:06:00.000Z', epoch_ms: 1767225960000 },
      savedCursor: '2026-01-01T00:06:00.000Z#101_2',
      summaryJson: '{"from":"AwaitingApproval","to":"Published"}',
    },
  ],
};

/** Returns a deep-cloned dataset with a broken ContentReference to verify dangling_refs WARN quarantine. */
export function createBrokenRefOptimizelyDataset(): OptimizelySourceDataset {
  const cloned = structuredClone(DEFAULT_OPTIMIZELY_DATASET);
  cloned.contentItems[1]!.brokenMediaRefs = [
    {
      fieldPath: 'shared_fields.secondary_media_ref',
      missingNumericId: 99999,
    },
  ];
  return cloned;
}

/** Builds a deterministic offline SyntheticFixtureSpec for ConformanceHarness verification. */
export function createDefaultOptimizelyFixture(
  fixtureId = 'fixture-optimizely-conformance-001',
): SyntheticFixtureSpec {
  return {
    fixture_id: fixtureId,
    ir_version: '1.0.0',
    expected_domains: [...IRDomainKind_VARIANTS],
    source_mock_bundle_ref: {
      blob_id: 'optimizely-offline-fixture-v1',
      content_digest: computeDomainDigest(
        'blake3-256',
        'ir-blob',
        new TextEncoder().encode('optimizely-offline-fixture-v1'),
      ),
      byte_length: 4096,
      media_type: 'application/json',
      storage_scheme: 'cas-blob',
    },
    expected_route_probes: {
      probe_set_id: 'optimizely-route-probes-v1',
      routes: [
        { path: '/home', query: '', locales: ['en-US', 'sv-SE'] },
        { path: '/insights', query: '', locales: ['en-US'] },
        { path: '/guide', query: '', locales: ['en-US'] },
      ],
      persona_profiles: [
        { persona_id: 'anonymous', headers: {}, geo_country: null },
        { persona_id: 'nordic-b2b', headers: { 'X-Geo-Country': 'SE' }, geo_country: 'SE' },
      ],
      synthetic_form_probes: [
        {
          effect_id: 'oc:ir:side_effects:lead-capture-v1',
          endpoint_path: '/api/forms/lead-capture',
          sample_payload: { business_email: 'dryrun@acme-digital.example' },
          require_non_mutating_marker: true,
        },
      ],
      synthetic_search_probes: [
        {
          effect_id: 'oc:ir:side_effects:unified-site-index',
          query_text: 'architecture',
          top_k: 5,
        },
      ],
      viewport_profiles: ['desktop_1440', 'mobile_390'],
      require_non_mutating_marker: true,
    },
    inject_faults: [...FaultInjectionKind_VARIANTS],
  };
}
