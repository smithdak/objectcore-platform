import { computeDomainDigest } from '@objectcore/canonical-ir';
import {
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type SyntheticFixtureSpec,
} from '@objectcore/ir-contracts';
import type { UmbracoSourceSnapshot } from './types.js';

/**
 * Creates a deterministic, rich offline Umbraco CMS source snapshot covering all 8 S10 IR domains:
 * Document Types, Element Types, Compositions, Data Types, Culture/Segment Content Nodes,
 * Block List & Block Grid (areas, spans, settings), Razor + SurfaceController templates,
 * Segment personalization rules, Content lifecycle & scheduled publish workflows,
 * Culture/Hostname domains + umbracoUrlAlias + umbracoRedirectUrl, Media Library + Image Cropper,
 * User Groups + Member Groups/Public Access, Umbraco Forms + Examine search + SurfaceControllers.
 */
export function createDefaultUmbracoSourceSnapshot(): UmbracoSourceSnapshot {
  return {
    source_version: '13.5.2',
    webhooks_enabled: true,
    document_types: [
      {
        alias: 'seoMetadataComposition',
        key: 'a1000000-0000-0000-0000-000000000001',
        logical_name: 'SeoMetadataComposition',
        is_element: true,
        parent_aliases: [],
        composition_aliases: [],
        properties: [
          {
            alias: 'seoTitle',
            editor: 'Umbraco.TextBox',
            required: false,
            varies_by_culture: true,
            varies_by_segment: false,
            default_value: null,
            max_length: 120,
            data_type_key: 'dt-textbox-120',
          },
          {
            alias: 'umbracoUrlAlias',
            editor: 'Umbraco.TextBox',
            required: false,
            varies_by_culture: true,
            varies_by_segment: false,
            default_value: null,
            validation_regex: '^[a-z0-9\\-/]+$',
            data_type_key: 'dt-url-alias',
          },
          {
            alias: 'umbracoNaviHide',
            editor: 'Umbraco.TrueFalse',
            required: false,
            varies_by_culture: false,
            varies_by_segment: false,
            default_value: false,
            data_type_key: 'dt-truefalse',
          },
        ],
      },
      {
        alias: 'heroBannerElement',
        key: 'a1000000-0000-0000-0000-000000000002',
        logical_name: 'HeroBannerElement',
        is_element: true,
        parent_aliases: [],
        composition_aliases: [],
        properties: [
          {
            alias: 'heading',
            editor: 'Umbraco.TextBox',
            required: true,
            varies_by_culture: true,
            varies_by_segment: true,
            default_value: 'Welcome',
            max_length: 160,
            data_type_key: 'dt-textbox-160',
          },
          {
            alias: 'heroMedia',
            editor: 'Umbraco.MediaPicker3',
            required: false,
            varies_by_culture: false,
            varies_by_segment: false,
            default_value: null,
            data_type_key: 'dt-mediapicker-single',
          },
        ],
      },
      {
        alias: 'basePage',
        key: 'a1000000-0000-0000-0000-000000000003',
        logical_name: 'BasePage',
        is_element: false,
        parent_aliases: [],
        composition_aliases: ['seoMetadataComposition'],
        properties: [
          {
            alias: 'pageOrder',
            editor: 'Umbraco.Integer',
            required: false,
            varies_by_culture: false,
            varies_by_segment: false,
            default_value: 0,
            min_value: 0,
            max_value: 10000,
            data_type_key: 'dt-integer-order',
          },
        ],
      },
      {
        alias: 'homePage',
        key: 'a1000000-0000-0000-0000-000000000004',
        logical_name: 'HomePage',
        is_element: false,
        parent_aliases: ['basePage'],
        composition_aliases: ['seoMetadataComposition'],
        properties: [
          {
            alias: 'headline',
            editor: 'Umbraco.TextBox',
            required: true,
            varies_by_culture: true,
            varies_by_segment: true,
            default_value: null,
            max_length: 200,
            data_type_key: 'dt-textbox-200',
          },
          {
            alias: 'layoutGrid',
            editor: 'Umbraco.BlockGrid',
            required: false,
            varies_by_culture: true,
            varies_by_segment: false,
            default_value: null,
            data_type_key: 'dt-blockgrid-main',
          },
        ],
      },
      {
        alias: 'articlePage',
        key: 'a1000000-0000-0000-0000-000000000005',
        logical_name: 'ArticlePage',
        is_element: false,
        parent_aliases: ['basePage'],
        composition_aliases: ['seoMetadataComposition'],
        properties: [
          {
            alias: 'articleCategory',
            editor: 'Umbraco.DropDown.Flexible',
            required: true,
            varies_by_culture: false,
            varies_by_segment: false,
            default_value: 'news',
            allowed_values: ['news', 'engineering', 'release'],
            data_type_key: 'dt-dropdown-category',
          },
          {
            alias: 'bodyBlocks',
            editor: 'Umbraco.BlockList',
            required: false,
            varies_by_culture: true,
            varies_by_segment: false,
            default_value: null,
            data_type_key: 'dt-blocklist-body',
          },
        ],
      },
    ],
    templates: [
      {
        template_alias: 'HomePageView',
        template_key: 't1000000-0000-0000-0000-000000000001',
        has_surface_controller: false,
        markup: '@inherits Umbraco.Cms.Web.Common.Views.UmbracoViewPage<HomePage>\n<section>@Model.Headline</section>',
        free_variables: ['Model.Headline'],
        side_effect_markers: [],
      },
      {
        template_alias: 'ContactSurfaceView',
        template_key: 't1000000-0000-0000-0000-000000000002',
        has_surface_controller: true,
        markup: '@using (Html.BeginUmbracoForm<ContactSurfaceController>("Submit")) { @Html.AntiForgeryToken() }',
        free_variables: ['Model.ContactEmail', 'TempData.Status'],
        side_effect_markers: ['SurfaceController.Submit', 'AntiForgeryToken'],
      },
    ],
    content_nodes: [
      {
        udi: 'umb://document/c1000000000000000000000000000001',
        key: 'c1000000-0000-0000-0000-000000000001',
        doc_type_alias: 'homePage',
        parent_udi: null,
        name: 'Home',
        url_segment: 'home',
        url_alias: 'welcome-home',
        historical_redirect_urls: ['/legacy-home'],
        lifecycle_state: 'Published',
        scheduled_publish_window: null,
        revision: 'rev-101',
        update_date_iso: '2026-01-01T00:00:00.000Z',
        invariant_properties: {
          pageOrder: 1,
          umbracoNaviHide: false,
        },
        culture_variants: {
          'en-US': {
            headline: 'ObjectCore Unified Experience',
            seoTitle: 'Home | Unified Experience',
            umbracoUrlAlias: 'welcome-home',
          },
          'da-DK': {
            headline: 'ObjectCore Samlet Oplevelse',
            seoTitle: 'Hjem | Samlet Oplevelse',
            umbracoUrlAlias: 'velkommen-hjem',
          },
        },
        blocks: [
          {
            block_key: 'b1000000-0000-0000-0000-000000000001',
            content_type_alias: 'heroBannerElement',
            slot_kind: 'block_grid',
            column_span: 12,
            row_span: 1,
            segment_key: null,
            content_properties: {
              heading: 'Enterprise Composable Platform',
              subheading: 'Deterministic Content Delivery',
            },
            settings_properties: {
              theme: 'light',
            },
            areas: [
              {
                area_alias: 'area_left',
                column_span: 8,
                row_span: 1,
                blocks: [
                  {
                    block_key: 'b1000000-0000-0000-0000-000000000002',
                    content_type_alias: 'heroBannerElement',
                    slot_kind: 'block_grid',
                    column_span: 8,
                    row_span: 1,
                    segment_key: 'enterprise-vip',
                    content_properties: {
                      heading: 'Enterprise VIP Briefing',
                    },
                    settings_properties: {
                      emphasis: 'primary',
                    },
                  },
                ],
              },
              {
                area_alias: 'area_right',
                column_span: 4,
                row_span: 1,
                blocks: [
                  {
                    block_key: 'b1000000-0000-0000-0000-000000000003',
                    content_type_alias: 'heroBannerElement',
                    slot_kind: 'block_list',
                    segment_key: null,
                    content_properties: {
                      heading: 'Latest Releases',
                    },
                    settings_properties: {
                      compact: true,
                    },
                  },
                ],
              },
            ],
          },
        ],
        template_alias: 'HomePageView',
        media_refs: [
          {
            field_alias: 'heroMedia',
            media_udi: 'umb://media/m1000000000000000000000000000001',
            crop_preset: 'hero_wide',
          },
        ],
        member_protection_groups: ['RegisteredMembers'],
      },
      {
        udi: 'umb://document/c1000000000000000000000000000002',
        key: 'c1000000-0000-0000-0000-000000000002',
        doc_type_alias: 'articlePage',
        parent_udi: 'umb://document/c1000000000000000000000000000001',
        name: 'Migration Architecture',
        url_segment: 'migration-architecture',
        url_alias: null,
        historical_redirect_urls: ['/old-arch-post'],
        lifecycle_state: 'ScheduledPublish',
        scheduled_publish_window: {
          start_iso: '2026-02-01T00:00:00.000Z',
          end_iso: '2026-12-31T23:59:59.000Z',
        },
        revision: 'rev-102',
        update_date_iso: '2026-01-01T00:00:00.000Z',
        invariant_properties: {
          pageOrder: 2,
          articleCategory: 'engineering',
          umbracoNaviHide: false,
        },
        culture_variants: {
          'en-US': {
            seoTitle: 'Migration Architecture',
          },
        },
        blocks: [
          {
            block_key: 'b1000000-0000-0000-0000-000000000004',
            content_type_alias: 'heroBannerElement',
            slot_kind: 'block_list',
            segment_key: null,
            content_properties: {
              heading: 'Contact Engineering',
            },
            settings_properties: {
              interactive: true,
            },
          },
        ],
        template_alias: 'ContactSurfaceView',
        media_refs: [],
      },
    ],
    segment_rules: [
      {
        segment_key: 'enterprise-vip',
        target_content_udi: 'umb://document/c1000000000000000000000000000001',
        target_block_key: 'b1000000-0000-0000-0000-000000000002',
        condition_kind: 'segment_ref',
        claim_or_country: 'segment',
        expected_value: 'enterprise-vip',
        action_kind: 'render_variant',
        variant_ref: 'vip-briefing-v1',
      },
    ],
    workflow: {
      workflow_key: 'wf-content-flow-standard',
      name: 'StandardEditorialApproval',
      approval_role_keys: ['ug-editors', 'ug-publishers'],
      enable_scheduled_publish: true,
    },
    domains: [
      {
        domain_name: 'example.com',
        scheme: 'https',
        port: null,
        culture: 'en-US',
        root_content_udi: 'umb://document/c1000000000000000000000000000001',
        site_key: 'default',
      },
      {
        domain_name: 'dk.example.com',
        scheme: 'https',
        port: null,
        culture: 'da-DK',
        root_content_udi: 'umb://document/c1000000000000000000000000000001',
        site_key: 'denmark',
      },
    ],
    media_items: [
      {
        udi: 'umb://media/m1000000000000000000000000000001',
        key: 'm1000000-0000-0000-0000-000000000001',
        filename: 'hero-banner.png',
        mime_type: 'image/png',
        width_px: 1600,
        height_px: 900,
        payload_text_or_bytes: 'umbraco-fixture-hero-banner-png-v1',
        phash_hex: 'a1b2c3d4e5f60718',
        focal_point: {
          left: 0.5,
          top: 0.4,
          crop_width_norm: 0.6,
          crop_height_norm: 0.5,
        },
        localized_alt: {
          'en-US': {
            alt_text: 'Platform architecture banner',
            title: 'Hero Banner',
            caption: 'Canonical overview graphic',
          },
          'da-DK': {
            alt_text: 'Platform arkitektur banner',
            title: 'Topbanner',
            caption: null,
          },
        },
      },
    ],
    user_groups: [
      {
        group_key: 'ug-editors',
        name: 'Content Editors',
        oidc_issuer_hint: 'https://idp.example.com',
        oidc_claim_values: ['cms_editor'],
        permissions: ['read', 'create', 'update'],
        start_content_udi: 'umb://document/c1000000000000000000000000000001',
        is_member_group: false,
      },
      {
        group_key: 'ug-publishers',
        name: 'Content Publishers',
        oidc_issuer_hint: 'https://idp.example.com',
        oidc_claim_values: ['cms_publisher'],
        permissions: ['read', 'create', 'update', 'publish'],
        start_content_udi: 'umb://document/c1000000000000000000000000000001',
        is_member_group: false,
      },
      {
        group_key: 'mg-registered',
        name: 'RegisteredMembers',
        oidc_issuer_hint: 'https://idp.example.com',
        oidc_claim_values: ['member_registered'],
        permissions: ['read'],
        start_content_udi: null,
        is_member_group: true,
      },
    ],
    forms: [
      {
        form_key: 'f1000000-0000-0000-0000-000000000001',
        name: 'ContactInquiryForm',
        submit_endpoint: '/forms/contact-inquiry/submit',
        fields: [
          {
            alias: 'contactEmail',
            type: 'string',
            required: true,
            regex: '^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$',
          },
          {
            alias: 'inquiryMessage',
            type: 'string',
            required: true,
            regex: null,
          },
        ],
        submit_actions: ['send_notification_email', 'record_entry'],
        anti_spam_kind: 'honeypot_and_csrf',
        pii_classification: 'moderate_contact',
        uses_custom_surface_controller: false,
      },
    ],
    examine_indexes: [
      {
        index_key: 'idx-external-content',
        index_name: 'ExternalContentIndex',
        search_endpoint: '/api/search/external',
        analyzer_kind: 'standard_lucene',
        tokenized_fields: ['headline', 'seoTitle', 'bodyText'],
        facet_fields: ['articleCategory', 'locale'],
        boost_weights: {
          headline: 3,
          seoTitle: 2,
          bodyText: 1,
        },
        synonym_sets: {
          migration: ['lift', 'modernize'],
        },
      },
    ],
    surface_controllers: [
      {
        controller_key: 'sc-contact-submit',
        name: 'ContactFormSurfaceHandler',
        route_path: '/surface/contact/submit',
        method: 'POST',
        source_code: 'public IActionResult Submit(ContactModel model) { _mailer.Send(model.Email); return CurrentUmbracoPage(); }',
        free_variables: ['model.Email', 'CurrentPage.Id'],
        side_effect_markers: ['smtp_dispatch', 'session_temp_data'],
        pii_classification: 'moderate_contact',
      },
    ],
    pending_deltas: [
      {
        key: 'c1000000-0000-0000-0000-000000000001',
        event_kind: 'Upsert',
        domain: 'schemas_content',
        target_udi: 'umb://document/c1000000000000000000000000000001',
        update_date_iso: '2026-01-01T00:01:00.000Z',
        revision: 'rev-103',
        summary_fields: {
          headline: 'ObjectCore Unified Experience (Updated)',
        },
      },
      {
        key: 'm1000000-0000-0000-0000-000000000001',
        event_kind: 'AssetMutation',
        domain: 'assets',
        target_udi: 'umb://media/m1000000000000000000000000000001',
        update_date_iso: '2026-01-01T00:02:00.000Z',
        revision: 'rev-104',
        summary_fields: {
          filename: 'hero-banner.png',
        },
      },
    ],
  };
}

/**
 * Creates a deterministic offline SyntheticFixtureSpec for ConformanceHarness / selfTestConformance().
 */
export function createDefaultUmbracoFixture(fixtureId = 'umbraco-conformance-v1'): SyntheticFixtureSpec {
  const digest = computeDomainDigest(
    'blake3-256',
    'ir-blob',
    new TextEncoder().encode(`umbraco-fixture:${fixtureId}`),
  );
  return {
    fixture_id: fixtureId,
    ir_version: '1.0.0',
    expected_domains: [...IRDomainKind_VARIANTS],
    source_mock_bundle_ref: {
      blob_id: `fixture-${fixtureId}`,
      content_digest: digest,
      byte_length: 4096,
      media_type: 'application/json',
      storage_scheme: 'cas-blob',
    },
    expected_route_probes: {
      probe_set_id: `probes-${fixtureId}`,
      routes: [
        { path: '/home', query: '', locales: ['en-US', 'da-DK'] },
        { path: '/welcome-home', query: '', locales: ['en-US'] },
        { path: '/migration-architecture', query: '', locales: ['en-US'] },
      ],
      persona_profiles: [
        { persona_id: 'anonymous', headers: {}, geo_country: 'US' },
        { persona_id: 'enterprise-vip', headers: { 'X-Segment': 'enterprise-vip' }, geo_country: 'DK' },
      ],
      synthetic_form_probes: [
        {
          effect_id: 'oc:ir:side_effects:contact-form-dry-run',
          endpoint_path: '/forms/contact-inquiry/submit',
          sample_payload: { contactEmail: 'probe@example.com', inquiryMessage: 'dry-run' },
          require_non_mutating_marker: true,
        },
      ],
      synthetic_search_probes: [
        {
          effect_id: 'oc:ir:side_effects:examine-search-dry-run',
          query_text: 'migration architecture',
          top_k: 5,
        },
      ],
      viewport_profiles: ['desktop_1440', 'mobile_390'],
      require_non_mutating_marker: true,
    },
    inject_faults: [...FaultInjectionKind_VARIANTS],
  };
}
