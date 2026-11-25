import type {
  LiftPolicy,
  QuarantinedEffect,
  QuarantinePIIClass,
  QuarantineReason,
  RemediationPath,
} from '@objectcore/decision-contracts';
import type { CanonicalMap, LatticeCoord } from '@objectcore/graph-contracts';
import type {
  IRBundle,
  IRCompositionNode,
  IRCompositionTree,
  IRDigest,
  IRSideEffect,
  OpaqueFragment,
  PIIClassification,
  SourceProvenance,
} from '@objectcore/ir-contracts';
import {
  compareUtf16,
  computeLiftDigest,
  computeSourceProvenanceDigest,
  convertContentDigestToIrDigest,
  makeDeterministicId,
  makeS02EdgeId,
  makeS02NodeId,
  toCanonicalValue,
} from './canonical.js';
import { isPolicyDropped, type InferredBrlcContext } from './stage3-lattice.js';
import type { PendingEdgeAssertion, PendingNodeAssertion } from './types.js';

export interface DroppedIRItem {
  readonly ir_node_id: string;
  readonly ir_domain: 'compositions' | 'side_effects';
  readonly source_provenance_digest: ReturnType<typeof computeSourceProvenanceDigest>;
}

export interface Stage1DecomposeResult {
  readonly pendingNodes: PendingNodeAssertion[];
  readonly pendingEdges: PendingEdgeAssertion[];
  readonly quarantinedEffects: QuarantinedEffect[];
  readonly droppedItems: DroppedIRItem[];
  readonly extraReverseLinks: Map<string, { irNodeIds: string[]; relatedEdgeIds: string[] }>;
}

const PII_WRITE_MARKERS = /write|mutate|submit|post|persist|store|update|delete|payment|checkout|email|ssn|password/i;
const PII_READ_MARKERS = /user|profile|customer|email|phone|address|session|cookie|geo|pii|account/i;

function classifyFragmentPii(fragment: OpaqueFragment): QuarantinePIIClass {
  const tokens = [
    ...fragment.side_effect_markers,
    ...fragment.extracted_free_variables,
  ].join(' ');
  if (PII_WRITE_MARKERS.test(tokens) && PII_READ_MARKERS.test(tokens)) {
    return 'PII_WRITE';
  }
  if (PII_READ_MARKERS.test(tokens)) {
    return 'PII_READ';
  }
  if (fragment.side_effect_markers.some((m) => PII_WRITE_MARKERS.test(m))) {
    return 'PII_WRITE';
  }
  return 'NONE';
}

function mapSideEffectPii(pii: PIIClassification): QuarantinePIIClass {
  switch (pii) {
    case 'none':
      return 'NONE';
    case 'low_pseudonymous':
    case 'moderate_contact':
      return 'PII_READ';
    case 'high_regulated':
      return 'PII_WRITE';
  }
}

function chooseRemediationPath(
  fragment: OpaqueFragment | null,
  reason: QuarantineReason,
  pii: QuarantinePIIClass
): RemediationPath {
  if (pii === 'PII_WRITE' && reason === 'UNSUPPORTED_SIDE_EFFECT') {
    return 'HMC_WAIVER';
  }
  if (fragment) {
    if (fragment.side_effect_markers.length > 0) {
      return 'EDGE_FUNCTION_SYNTHESIS';
    }
    if (fragment.liftable_confidence >= 0.6) {
      return 'DECLARATIVE_REWRITE';
    }
  }
  return reason === 'HYBRID_IMPERATIVE_RESIDUAL'
    ? 'DECLARATIVE_REWRITE'
    : 'EDGE_FUNCTION_SYNTHESIS';
}

function buildFallbackFragmentDigest(seed: unknown): IRDigest {
  const digest = computeLiftDigest(seed, 'node');
  return convertContentDigestToIrDigest(digest, 'ir-blob');
}

export function createQuarantinedEffectArtifact(params: {
  irNodeId: string;
  reason: QuarantineReason;
  fragment: OpaqueFragment | null;
  sourceProvenance: SourceProvenance | undefined;
  bundleHash: IRDigest;
  coord: LatticeCoord;
  extraIoContract?: Record<string, unknown>;
  overridePii?: QuarantinePIIClass;
}): {
  quarantined: QuarantinedEffect;
  artifactNode: PendingNodeAssertion;
} {
  const {
    irNodeId,
    reason,
    fragment,
    sourceProvenance,
    bundleHash,
    coord,
    extraIoContract,
    overridePii,
  } = params;

  const opaqueFragmentDigest: IRDigest = fragment
    ? { ...fragment.fragment_hash }
    : buildFallbackFragmentDigest({ irNodeId, reason, extraIoContract });

  const sourceProvenanceDigest = computeSourceProvenanceDigest(sourceProvenance, {
    ir_node_id: irNodeId,
    bundle_hash: bundleHash,
  });

  const piiClass =
    overridePii ?? (fragment ? classifyFragmentPii(fragment) : 'NONE');
  const remediationPath = chooseRemediationPath(fragment, reason, piiClass);

  const inferredIoContract: CanonicalMap = toCanonicalValue({
    extracted_free_variables: fragment ? [...fragment.extracted_free_variables].sort(compareUtf16) : [],
    side_effect_markers: fragment ? [...fragment.side_effect_markers].sort(compareUtf16) : [],
    media_type: fragment?.media_type ?? 'application/octet-stream',
    liftable_confidence: fragment?.liftable_confidence ?? 0,
    raw_payload_ref: fragment?.raw_payload_ref ?? null,
    ...(extraIoContract ?? {}),
  }) as CanonicalMap;

  const quarantineId = makeDeterministicId('qrn-', {
    irNodeId,
    reason,
    opaqueFragmentDigest,
  });

  const artifactNodeId = makeS02NodeId('quarantine', {
    quarantineId,
    irNodeId,
    reason,
  });

  const quarantined: QuarantinedEffect = {
    quarantine_id: quarantineId,
    ir_node_id: irNodeId,
    reason,
    opaque_fragment_digest: opaqueFragmentDigest,
    source_provenance_digest: sourceProvenanceDigest,
    inferred_io_contract: inferredIoContract,
    pii_classification: piiClass,
    remediation_path: remediationPath,
    s02_artifact_node_id: artifactNodeId,
  };

  const artifactNode: PendingNodeAssertion = {
    node: {
      node_id: artifactNodeId,
      node_kind: 'MigrationArtifact',
      payload: toCanonicalValue({
        artifact_kind: 'QuarantinedEffect',
        quarantine_id: quarantineId,
        ir_node_id: irNodeId,
        reason,
        opaque_fragment_digest: opaqueFragmentDigest,
        source_provenance_digest: sourceProvenanceDigest,
        inferred_io_contract: inferredIoContract,
        pii_classification: piiClass,
        remediation_path: remediationPath,
      }) as CanonicalMap,
    },
    coord,
    irNodeIds: [irNodeId],
    irDomain: reason === 'UNSUPPORTED_SIDE_EFFECT' ? 'side_effects' : 'compositions',
    quarantineId,
  };

  return { quarantined, artifactNode };
}

/**
 * Stage 1 — Presentation-to-Intent Decomposition (R2-F11, INV-LIFT-003):
 * Lowers pure_data IRCompositionNodes to ExperienceFragment + CompositionEdge,
 * extracts declarative bindings from hybrid nodes while isolating residuals as QuarantinedEffect,
 * and isolates opaque_imperative nodes and unliftable IRSideEffects as QuarantinedEffects.
 */
export function runStage1Decompose(params: {
  bundle: IRBundle;
  liftPolicy: LiftPolicy;
  brlcCtx: InferredBrlcContext;
}): Stage1DecomposeResult {
  const { bundle, liftPolicy, brlcCtx } = params;
  const pendingNodes: PendingNodeAssertion[] = [];
  const pendingEdges: PendingEdgeAssertion[] = [];
  const quarantinedEffects: QuarantinedEffect[] = [];
  const droppedItems: DroppedIRItem[] = [];
  const extraReverseLinks = new Map<string, { irNodeIds: string[]; relatedEdgeIds: string[] }>();

  const addReverseLink = (s02NodeId: string, irNodeId: string, edgeId?: string) => {
    let entry = extraReverseLinks.get(s02NodeId);
    if (!entry) {
      entry = { irNodeIds: [], relatedEdgeIds: [] };
      extraReverseLinks.set(s02NodeId, entry);
    }
    if (!entry.irNodeIds.includes(irNodeId)) entry.irNodeIds.push(irNodeId);
    if (edgeId && !entry.relatedEdgeIds.includes(edgeId)) entry.relatedEdgeIds.push(edgeId);
  };

  const sortedTrees = [...bundle.compositions].sort((a, b) =>
    compareUtf16(a.tree_id, b.tree_id)
  );

  for (const tree of sortedTrees) {
    const treeCoord = brlcCtx.treeCoords.get(tree.tree_id) ?? brlcCtx.defaultCoord;
    if (isPolicyDropped(tree.tree_id, 'compositions', liftPolicy.drop_policy_rules)) {
      droppedItems.push({
        ir_node_id: tree.tree_id,
        ir_domain: 'compositions',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[tree.tree_id],
          { ir_node_id: tree.tree_id, bundle_hash: bundle.bundle_hash }
        ),
      });
      continue;
    }

    const treeNodeId = makeS02NodeId('tree', tree.tree_id);
    pendingNodes.push({
      node: {
        node_id: treeNodeId,
        node_kind: 'CompositionTree',
        payload: toCanonicalValue({
          ir_node_id: tree.tree_id,
          target_entity_id: tree.target_entity_id,
          scope_locale: tree.scope_locale,
          channel_hint: tree.channel_hint,
          slot_names: Object.keys(tree.root_slots).sort(compareUtf16),
        }) as CanonicalMap,
      },
      coord: treeCoord,
      irNodeIds: [tree.tree_id],
      irDomain: 'compositions',
    });

    const visitCompNode = (
      compNode: IRCompositionNode,
      parentS02NodeId: string,
      slotName: string
    ): void => {
      if (isPolicyDropped(compNode.node_id, 'compositions', liftPolicy.drop_policy_rules)) {
        droppedItems.push({
          ir_node_id: compNode.node_id,
          ir_domain: 'compositions',
          source_provenance_digest: computeSourceProvenanceDigest(
            bundle.provenance_index[compNode.node_id] ??
              bundle.provenance_index[tree.tree_id],
            { ir_node_id: compNode.node_id, bundle_hash: bundle.bundle_hash }
          ),
        });
        return;
      }

      const compProv =
        bundle.provenance_index[compNode.node_id] ??
        bundle.provenance_index[tree.tree_id];

      if (compNode.purity === 'opaque_imperative') {
        const { quarantined, artifactNode } = createQuarantinedEffectArtifact({
          irNodeId: compNode.node_id,
          reason: 'OPAQUE_IMPERATIVE_NODE',
          fragment: compNode.residual_template_ast_or_markup,
          sourceProvenance: compProv,
          bundleHash: bundle.bundle_hash,
          coord: treeCoord,
          extraIoContract: {
            component_intent: compNode.component_intent,
            slot_name: compNode.slot_name,
            order_index: compNode.order_index,
            data_bindings: compNode.data_bindings,
          },
        });
        quarantinedEffects.push(quarantined);
        pendingNodes.push(artifactNode);

        const compEdgeId = makeS02EdgeId('comp', {
          parentS02NodeId,
          childS02NodeId: quarantined.s02_artifact_node_id,
          slotName,
          orderIndex: compNode.order_index,
        });
        pendingEdges.push({
          edge: {
            edge_id: compEdgeId,
            edge_kind: 'CompositionEdge',
            participants: {
              parent: [{ node_id: parentS02NodeId, pinned_assertion_id: null }],
              child: [{ node_id: quarantined.s02_artifact_node_id, pinned_assertion_id: null }],
            },
            attributes: toCanonicalValue({
              slot_name: slotName,
              order_index: compNode.order_index,
              quarantined: true,
            }) as CanonicalMap,
          },
          coord: treeCoord,
          relatedS02NodeIds: [parentS02NodeId, quarantined.s02_artifact_node_id],
        });
        addReverseLink(quarantined.s02_artifact_node_id, compNode.node_id, compEdgeId);

        const sortedChildren = [...compNode.children].sort(
          (a, b) => a.order_index - b.order_index || compareUtf16(a.node_id, b.node_id)
        );
        for (const child of sortedChildren) {
          visitCompNode(child, quarantined.s02_artifact_node_id, child.slot_name || slotName);
        }
        return;
      }

      const fragmentNodeId = makeS02NodeId('fragment', compNode.node_id);
      let quarantineId: string | null = null;

      if (compNode.purity === 'hybrid') {
        const { quarantined, artifactNode } = createQuarantinedEffectArtifact({
          irNodeId: compNode.node_id,
          reason: 'HYBRID_IMPERATIVE_RESIDUAL',
          fragment: compNode.residual_template_ast_or_markup,
          sourceProvenance: compProv,
          bundleHash: bundle.bundle_hash,
          coord: treeCoord,
          extraIoContract: {
            component_intent: compNode.component_intent,
            slot_name: compNode.slot_name,
            declarative_bindings_count: compNode.data_bindings.length,
          },
        });
        quarantineId = quarantined.quarantine_id;
        quarantinedEffects.push(quarantined);
        pendingNodes.push(artifactNode);

        const qEdgeId = makeS02EdgeId('quarantine', {
          fragmentNodeId,
          artifactNodeId: quarantined.s02_artifact_node_id,
        });
        pendingEdges.push({
          edge: {
            edge_id: qEdgeId,
            edge_kind: 'QuarantineEdge',
            participants: {
              fragment: [{ node_id: fragmentNodeId, pinned_assertion_id: null }],
              artifact: [{ node_id: quarantined.s02_artifact_node_id, pinned_assertion_id: null }],
            },
            attributes: toCanonicalValue({
              quarantine_id: quarantined.quarantine_id,
              reason: quarantined.reason,
            }) as CanonicalMap,
          },
          coord: treeCoord,
          relatedS02NodeIds: [fragmentNodeId, quarantined.s02_artifact_node_id],
        });
        addReverseLink(fragmentNodeId, compNode.node_id, qEdgeId);
        addReverseLink(quarantined.s02_artifact_node_id, compNode.node_id, qEdgeId);
      }

      pendingNodes.push({
        node: {
          node_id: fragmentNodeId,
          node_kind: 'ExperienceFragment',
          payload: toCanonicalValue({
            ir_node_id: compNode.node_id,
            tree_id: tree.tree_id,
            slot_name: compNode.slot_name,
            order_index: compNode.order_index,
            purity: compNode.purity,
            component_intent: compNode.component_intent,
            props: compNode.props,
            data_bindings: compNode.data_bindings,
            personalization_policy_ref: compNode.personalization_policy_ref,
            quarantine_id: quarantineId,
            unknown_fields: compNode.unknown_fields,
          }) as CanonicalMap,
        },
        coord: treeCoord,
        irNodeIds: [compNode.node_id],
        irDomain: 'compositions',
        quarantineId,
      });

      const compEdgeId = makeS02EdgeId('comp', {
        parentS02NodeId,
        childS02NodeId: fragmentNodeId,
        slotName,
        orderIndex: compNode.order_index,
      });
      pendingEdges.push({
        edge: {
          edge_id: compEdgeId,
          edge_kind: 'CompositionEdge',
          participants: {
            parent: [{ node_id: parentS02NodeId, pinned_assertion_id: null }],
            child: [{ node_id: fragmentNodeId, pinned_assertion_id: null }],
          },
          attributes: toCanonicalValue({
            slot_name: slotName,
            order_index: compNode.order_index,
            purity: compNode.purity,
          }) as CanonicalMap,
        },
        coord: treeCoord,
        relatedS02NodeIds: [parentS02NodeId, fragmentNodeId],
      });
      addReverseLink(fragmentNodeId, compNode.node_id, compEdgeId);

      const sortedChildren = [...compNode.children].sort(
        (a, b) => a.order_index - b.order_index || compareUtf16(a.node_id, b.node_id)
      );
      for (const child of sortedChildren) {
        visitCompNode(child, fragmentNodeId, child.slot_name || slotName);
      }
    };

    for (const slotName of Object.keys(tree.root_slots).sort(compareUtf16)) {
      const slotNodes = [...(tree.root_slots[slotName] ?? [])].sort(
        (a, b) => a.order_index - b.order_index || compareUtf16(a.node_id, b.node_id)
      );
      for (const compNode of slotNodes) {
        visitCompNode(compNode, treeNodeId, slotName);
      }
    }
  }

  // Domain 8: IRSideEffect decomposition & quarantine
  const sortedSideEffects = [...bundle.side_effects].sort((a, b) =>
    compareUtf16(a.effect_id, b.effect_id)
  );

  for (const se of sortedSideEffects) {
    if (isPolicyDropped(se.effect_id, 'side_effects', liftPolicy.drop_policy_rules)) {
      droppedItems.push({
        ir_node_id: se.effect_id,
        ir_domain: 'side_effects',
        source_provenance_digest: computeSourceProvenanceDigest(
          bundle.provenance_index[se.effect_id],
          { ir_node_id: se.effect_id, bundle_hash: bundle.bundle_hash }
        ),
      });
      continue;
    }

    const isQuarantined =
      se.quarantined_opaque !== null ||
      (se.kind === 'form_submission' && se.form_schema === null) ||
      (se.kind === 'search_index' && se.search_schema === null);

    if (isQuarantined) {
      const { quarantined, artifactNode } = createQuarantinedEffectArtifact({
        irNodeId: se.effect_id,
        reason: 'UNSUPPORTED_SIDE_EFFECT',
        fragment: se.quarantined_opaque,
        sourceProvenance: bundle.provenance_index[se.effect_id],
        bundleHash: bundle.bundle_hash,
        coord: brlcCtx.defaultCoord,
        overridePii: mapSideEffectPii(se.pii_classification),
        extraIoContract: {
          side_effect_kind: se.kind,
          name: se.name,
          trigger_binding: se.trigger_binding,
          endpoint_descriptor: se.endpoint_descriptor,
          idempotency_hint: se.idempotency_hint,
        },
      });
      quarantinedEffects.push(quarantined);
      pendingNodes.push(artifactNode);
    } else {
      const seNodeId = makeS02NodeId('side-effect', se.effect_id);
      pendingNodes.push({
        node: {
          node_id: seNodeId,
          node_kind: 'SideEffectContract',
          payload: toCanonicalValue({
            ir_node_id: se.effect_id,
            kind: se.kind,
            name: se.name,
            trigger_binding: se.trigger_binding,
            endpoint_descriptor: se.endpoint_descriptor,
            search_schema: se.search_schema,
            form_schema: se.form_schema,
            pii_classification: se.pii_classification,
            idempotency_hint: se.idempotency_hint,
            unknown_fields: se.unknown_fields,
          }) as CanonicalMap,
        },
        coord: brlcCtx.defaultCoord,
        irNodeIds: [se.effect_id],
        irDomain: 'side_effects',
      });
    }
  }

  return {
    pendingNodes,
    pendingEdges,
    quarantinedEffects,
    droppedItems,
    extraReverseLinks,
  };
}
