import { canonicalizeJsonV1Text } from '@objectcore/crypto-proofs';
import type { DogfoodRouteProjection } from '@objectcore/company-contracts';
import { compareUtf16 } from '@objectcore/dual-compiler';
import type { ProofBundle } from '@objectcore/decision-contracts';
import type {
  CrossSurfaceParityProof,
  ExperienceComponentNode,
  HumanAffordanceSpec,
  HumanExperienceIR,
} from '@objectcore/protocol-contracts';
import type { HtmlRenderOptions, WebResponseFormat } from './types.js';

export const DEFAULT_OBJECTCORE_WEB_CSP =
  "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeCssIdentifier(raw: string): string {
  const cleaned = raw.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
  return cleaned.length > 0 ? cleaned : 'token';
}

function sanitizeCssValue(raw: string): string {
  return raw.replace(/[<>{};]/g, '');
}

function renderComponentSection(comp: ExperienceComponentNode): string {
  const props = comp.props ?? {};
  const title =
    typeof props.title === 'string' && props.title.trim().length > 0
      ? props.title
      : typeof props.heading === 'string' && props.heading.trim().length > 0
        ? props.heading
        : comp.source_node_id;
  const body =
    typeof props.summary === 'string' && props.summary.trim().length > 0
      ? props.summary
      : typeof props.body === 'string' && props.body.trim().length > 0
        ? props.body
        : typeof props.statement === 'string' && props.statement.trim().length > 0
          ? props.statement
          : '';
  const routeAttr =
    typeof props.route_path === 'string'
      ? ` data-route-path="${escapeHtml(props.route_path)}"`
      : '';

  const slots =
    comp.slot_children.length > 0
      ? `<ul class="oc-slots">${comp.slot_children
          .map((slot) => `<li>${escapeHtml(slot)}</li>`)
          .join('')}</ul>`
      : '';

  return [
    `<section id="${escapeHtml(comp.component_id)}"`,
    ` data-component-kind="${escapeHtml(comp.component_kind)}"`,
    ` data-source-node-id="${escapeHtml(comp.source_node_id)}"${routeAttr}>`,
    `<h2>${escapeHtml(title)}</h2>`,
    body ? `<p>${escapeHtml(body)}</p>` : '',
    slots,
    '</section>',
  ].join('');
}

function renderAffordanceControl(aff: HumanAffordanceSpec): string {
  const roleAttr = escapeHtml(aff.aria_role || 'button');
  const rootOnly = aff.human_root_only ? 'true' : 'false';
  return [
    `<button type="button"`,
    ` id="${escapeHtml(aff.affordance_id)}"`,
    ` role="${roleAttr}"`,
    ` aria-label="${escapeHtml(aff.accessible_label)}"`,
    ` tabindex="${String(aff.focus_tab_index)}"`,
    ` data-action-id="${escapeHtml(aff.action_id)}"`,
    ` data-required-cap="${escapeHtml(aff.required_cap_action)}"`,
    ` data-human-root-only="${rootOnly}">`,
    `${escapeHtml(aff.accessible_label)}`,
    `</button>`,
  ].join('');
}

/**
 * Deterministically renders a framework-agnostic S06::HumanExperienceIR tree
 * into semantic, WCAG-aligned HTML5 with cryptographic proof metadata.
 */
export function renderHumanHtml(
  humanIr: HumanExperienceIR,
  options: HtmlRenderOptions = {}
): string {
  const lang = escapeHtml(options.lang ?? 'en');
  const routePath = options.route_path ?? '/';
  const title = escapeHtml(options.title ?? `objectcore.ai — ${routePath}`);
  const coordStr = `${humanIr.target_coord.brand}/${humanIr.target_coord.region}/${humanIr.target_coord.locale}/${humanIr.target_coord.channel}`;
  const alternateHref = escapeHtml(
    options.canonical_url
      ? `${options.canonical_url}${options.canonical_url.includes('?') ? '&' : '?'}format=json`
      : `${routePath}${routePath.includes('?') ? '&' : '?'}format=json`
  );

  const tokenCssVars = [...humanIr.verifiable_ir.design_tokens]
    .sort((a, b) => compareUtf16(a.token_id, b.token_id))
    .map(
      (tok) =>
        `--oc-${sanitizeCssIdentifier(tok.token_id)}: ${sanitizeCssValue(tok.bound_value)};`
    )
    .join(' ');

  const sortedLayout = [...humanIr.layout_tree].sort((a, b) =>
    compareUtf16(a.component_id, b.component_id)
  );
  const sortedAffordances = [...humanIr.interactive_affordances].sort(
    (a, b) => a.focus_tab_index - b.focus_tab_index || compareUtf16(a.affordance_id, b.affordance_id)
  );
  const sortedClaims = [...humanIr.claim_disclosures].sort((a, b) =>
    compareUtf16(a.claim_id, b.claim_id)
  );

  const metaTags = [
    `<meta charset="utf-8" />`,
    `<meta name="viewport" content="width=device-width, initial-scale=1" />`,
    `<meta name="objectcore:experience-id" content="${escapeHtml(humanIr.experience_id)}" />`,
    `<meta name="objectcore:tx-commit-hash" content="${escapeHtml(humanIr.tx_commit_hash.digest_hex)}" />`,
    `<meta name="objectcore:target-coord" content="${escapeHtml(coordStr)}" />`,
    `<meta name="objectcore:human-ir-digest" content="${escapeHtml(humanIr.human_ir_digest.digest_hex)}" />`,
    `<meta name="objectcore:directive-digest" content="${escapeHtml(humanIr.directive_digest.digest_hex)}" />`,
    `<meta name="objectcore:verifiable-artifact-digest" content="${escapeHtml(humanIr.verifiable_ir.artifact_digest.digest_hex)}" />`,
    options.agent_ir_digest
      ? `<meta name="objectcore:agent-ir-digest" content="${escapeHtml(options.agent_ir_digest.digest_hex)}" />`
      : '',
    options.parity_proof_digest
      ? `<meta name="objectcore:parity-proof-digest" content="${escapeHtml(options.parity_proof_digest.digest_hex)}" />`
      : '',
    options.proof_bundle_digest
      ? `<meta name="objectcore:proof-bundle-digest" content="${escapeHtml(options.proof_bundle_digest.digest_hex)}" />`
      : '',
  ]
    .filter(Boolean)
    .join('\n    ');

  const sectionsHtml = sortedLayout.map(renderComponentSection).join('\n      ');
  const affordancesHtml =
    sortedAffordances.length > 0
      ? `<nav aria-label="Surface Affordances" class="oc-affordances">${sortedAffordances
          .map(renderAffordanceControl)
          .join('')}</nav>`
      : '';
  const claimsHtml =
    sortedClaims.length > 0
      ? `<section aria-label="Verified Claims" class="oc-claims">${sortedClaims
          .map(
            (claim) =>
              `<aside id="claim:${escapeHtml(claim.claim_id)}" data-claim-id="${escapeHtml(
                claim.claim_id
              )}" data-claim-digest="${escapeHtml(
                claim.claim_digest.digest_hex
              )}" data-evidence-count="${String(claim.evidence_digests.length)}">` +
              `<span>Claim ${escapeHtml(claim.claim_id)}</span>` +
              `<code>${escapeHtml(claim.claim_digest.digest_hex)}</code>` +
              `</aside>`
          )
          .join('')}</section>`
      : '';

  return [
    '<!DOCTYPE html>',
    `<html lang="${lang}">`,
    '  <head>',
    `    ${metaTags}`,
    `    <title>${title}</title>`,
    `    <link rel="alternate" type="application/json" href="${alternateHref}" />`,
    `    <style>:root { ${tokenCssVars} } body { font-family: system-ui, sans-serif; margin: 0; padding: 1.5rem; background: var(--oc-tok-bg-surface, #FFFFFF); color: var(--oc-tok-fg-primary, #111111); }</style>`,
    '  </head>',
    '  <body>',
    `    <header role="banner" data-route="${escapeHtml(routePath)}">`,
    `      <h1>${title}</h1>`,
    `    </header>`,
    '    <main id="landmark-main" role="main">',
    sectionsHtml ? `      ${sectionsHtml}` : '',
    affordancesHtml ? `      ${affordancesHtml}` : '',
    claimsHtml ? `      ${claimsHtml}` : '',
    '    </main>',
    '    <footer role="contentinfo">',
    `      <small>tx=${escapeHtml(humanIr.tx_commit_hash.digest_hex.slice(0, 16))} human_ir=${escapeHtml(
      humanIr.human_ir_digest.digest_hex.slice(0, 16)
    )}</small>`,
    '    </footer>',
    '  </body>',
    '</html>',
  ]
    .filter((line) => line.length > 0)
    .join('\n');
}

/**
 * Deterministically serializes an S22 DogfoodRouteProjection (and optional parity/proof bundle)
 * into OC-CANON-JSON-v1 text for machine/agent consumption.
 */
export function renderAgentJson(
  projection: DogfoodRouteProjection,
  extras?: {
    parity_proof?: CrossSurfaceParityProof;
    proof_bundle?: ProofBundle;
    human_ir?: HumanExperienceIR;
  }
): string {
  const payload: Record<string, unknown> = {
    schema: 'OC-SCHEMA-BOOT-DogfoodRouteProjection@v1.0',
    route_path: projection.route_path,
    tx_commit_hash: projection.tx_commit_hash,
    lattice_coord: projection.lattice_coord,
    human_ir_digest: projection.human_ir_digest,
    agent_surface: projection.agent_surface,
    response_envelope: projection.response_envelope,
  };
  if (extras?.parity_proof) {
    payload.parity_proof = extras.parity_proof;
  }
  if (extras?.proof_bundle) {
    payload.proof_bundle = extras.proof_bundle;
  }
  if (extras?.human_ir) {
    payload.human_experience_digest = extras.human_ir.human_ir_digest;
  }
  return canonicalizeJsonV1Text(payload as never);
}

/**
 * Negotiates 'html' vs 'json' deterministically from explicit format override or Accept header.
 */
export function negotiateResponseFormat(
  acceptHeader?: string,
  explicitFormat: WebResponseFormat = 'auto'
): 'html' | 'json' {
  if (explicitFormat === 'html') return 'html';
  if (explicitFormat === 'json' || explicitFormat === 'agent-json') return 'json';
  if (!acceptHeader || acceptHeader.trim().length === 0) return 'html';
  const normalized = acceptHeader.toLowerCase();
  const jsonIdx = Math.min(
    normalized.includes('application/json')
      ? normalized.indexOf('application/json')
      : Number.POSITIVE_INFINITY,
    normalized.includes('application/vnd.objectcore.agent+json')
      ? normalized.indexOf('application/vnd.objectcore.agent+json')
      : Number.POSITIVE_INFINITY
  );
  const htmlIdx = normalized.includes('text/html')
    ? normalized.indexOf('text/html')
    : Number.POSITIVE_INFINITY;
  if (jsonIdx < htmlIdx) {
    return 'json';
  }
  return 'html';
}
