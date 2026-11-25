import type { AgentAffordanceContract, AgentClaimBinding, AgentPolicyGuard } from '@objectcore/protocol-contracts';
import {
  canonicalizePlainMap,
  compareUtf16,
  computeAgentCardDigest,
  createDefaultA2aResponderIdentity,
  signA2aDigest
} from './canonical.js';
import type { A2aAgentCard, A2aAgentSkill, ProjectAgentCardInput } from './types.js';

function toAgentSkill(contract: AgentAffordanceContract): A2aAgentSkill {
  return {
    skill_id: contract.affordance_id,
    affordance_id: contract.affordance_id,
    action_id: contract.action_id,
    required_cap_action: contract.required_cap_action,
    input_schema_digest: contract.input_schema_digest,
    output_schema_digest: contract.output_schema_digest,
    supports_dry_run: contract.supports_dry_run,
    blast_radius_tier: contract.blast_radius_tier,
    human_root_only: contract.human_root_only
  };
}

/**
 * Deterministically projects an S06::AgentSurfaceIR into a signed A2A Agent Card
 * (Spec 07 §1: projecting AgentAffordanceContract[] into signed Agent Cards).
 */
export function projectAgentCard(input: ProjectAgentCardInput): A2aAgentCard {
  const defaultIdentity =
    input.responder_principal && input.responder_private_key
      ? undefined
      : createDefaultA2aResponderIdentity();

  const responderPrincipal = input.responder_principal ?? defaultIdentity!.principal;
  const responderPrivateKey = input.responder_private_key ?? defaultIdentity!.privateKeyHex;

  const skills = [...input.surface_ir.typed_capabilities]
    .sort((a, b) => compareUtf16(a.affordance_id, b.affordance_id))
    .map(toAgentSkill);

  const policyConstraints: AgentPolicyGuard[] = [...input.surface_ir.policy_constraints].sort(
    (a, b) => compareUtf16(a.guard_id, b.guard_id)
  );

  const claimBindings: AgentClaimBinding[] = [...input.surface_ir.claim_evidence_graph].sort(
    (a, b) => compareUtf16(a.claim_id, b.claim_id)
  );

  const requiredCapabilities = Array.from(
    new Set(skills.map((s) => s.required_cap_action))
  ).sort(compareUtf16);

  const protocolVersion = input.protocol_version ?? { major: 1, minor: 0, patch: 0 };
  const cardId = `a2a-card-${input.surface_ir.agent_ir_digest.digest_hex.slice(0, 16)}`;

  const preserved =
    input._preservedExtensions && Object.keys(input._preservedExtensions).length > 0
      ? canonicalizePlainMap(input._preservedExtensions)
      : undefined;

  const cardBody: Omit<A2aAgentCard, 'card_digest' | 'card_signature'> = {
    card_id: cardId,
    agent_id: input.agent_id,
    name: input.name,
    description: input.description ?? `ObjectCore A2A Agent Card for ${input.agent_id}`,
    protocol_family: 'A2A',
    transport_id: input.transport_id,
    protocol_version: protocolVersion,
    tx_commit_hash: input.surface_ir.tx_commit_hash,
    target_coord: input.surface_ir.target_coord,
    agent_ir_digest: input.surface_ir.agent_ir_digest,
    skills,
    policy_constraints: policyConstraints,
    claim_bindings: claimBindings,
    required_capabilities: requiredCapabilities,
    supported_verbs: ['QUERY', 'SIMULATE_BRANCH_ACTION', 'ACT'],
    responder_principal: responderPrincipal,
    ...(preserved !== undefined ? { _preservedExtensions: preserved } : {})
  };

  const card_digest = computeAgentCardDigest(cardBody);
  const card_signature = signA2aDigest(card_digest, responderPrincipal, responderPrivateKey);

  return {
    ...cardBody,
    card_digest,
    card_signature
  };
}
