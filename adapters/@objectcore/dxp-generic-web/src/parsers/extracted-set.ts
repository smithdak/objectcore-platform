import type {
  DanglingExternalRef,
  IRAsset,
  IRCompositionTree,
  IREntity,
  IRExperiencePolicy,
  IRHostBinding,
  IRIdentityPolicy,
  IRRouteEntry,
  IRSchema,
  IRSideEffect,
  IRWorkflow,
  SourceProvenance,
} from '@objectcore/ir-contracts';

export interface ExtractedIRSet {
  schemas: IRSchema[];
  entities: IREntity[];
  compositions: IRCompositionTree[];
  experience_policies: IRExperiencePolicy[];
  workflows: IRWorkflow[];
  host_bindings: IRHostBinding[];
  route_entries: IRRouteEntry[];
  assets: IRAsset[];
  identity_policies: IRIdentityPolicy[];
  side_effects: IRSideEffect[];
  provenance_index: Record<string, SourceProvenance>;
  dangling_refs: DanglingExternalRef[];
}

export function createEmptyExtractedSet(): ExtractedIRSet {
  return {
    schemas: [],
    entities: [],
    compositions: [],
    experience_policies: [],
    workflows: [],
    host_bindings: [],
    route_entries: [],
    assets: [],
    identity_policies: [],
    side_effects: [],
    provenance_index: {},
    dangling_refs: [],
  };
}
