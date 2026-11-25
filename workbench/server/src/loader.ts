import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { SubsystemNodeSummary } from './types.js';

/* eslint-disable @typescript-eslint/no-explicit-any */
export interface ObjectCoreModules {
  tcbKernel: any;
  cryptoProofs: any;
  capabilityTokens: any;
  hypergraphCore: any;
  latticeCore: any;
  fsmEngine: any;
  proofVerifier: any;
  neuroSymbolicEngine: any;
  extensionRegistry: any;
  migrationLifter: any;
  migrationParity: any;
  dualCompiler: any;
  memoryLedger: any;
  companyPrimitives: any;
  adapterSpi: any;
  canonicalIr: any;
  agentOcap: any;
  agentMcp: any;
  agentA2a: any;
  edgeStrangler: any;
  dxpSitecore: any;
  dxpUmbraco: any;
  dxpOptimizely: any;
  dxpGenericWeb: any;
  bootstrapKernel: any;
  objectcoreWeb: any;
  missionControl: any;
  companyEngineering: any;
  companyGrowth: any;
  companyDelivery: any;
  migrationRunner: any;
  selfImprovement: any;
  companyContracts: any;
  tcbContracts: any;
  graphContracts: any;
  decisionContracts: any;
  irContracts: any;
  protocolContracts: any;
}
/* eslint-enable @typescript-eslint/no-explicit-any */

export async function loadObjectCoreModules(repoRoot: string): Promise<ObjectCoreModules> {
  const imp = (relPath: string) => import(pathToFileURL(resolve(repoRoot, relPath)).href);

  const [
    tcbKernel,
    cryptoProofs,
    capabilityTokens,
    hypergraphCore,
    latticeCore,
    fsmEngine,
    proofVerifier,
    neuroSymbolicEngine,
    extensionRegistry,
    migrationLifter,
    migrationParity,
    dualCompiler,
    memoryLedger,
    companyPrimitives,
    adapterSpi,
    canonicalIr,
    agentOcap,
    agentMcp,
    agentA2a,
    edgeStrangler,
    dxpSitecore,
    dxpUmbraco,
    dxpOptimizely,
    dxpGenericWeb,
    bootstrapKernel,
    objectcoreWeb,
    missionControl,
    companyEngineering,
    companyGrowth,
    companyDelivery,
    migrationRunner,
    selfImprovement,
    companyContracts,
    tcbContracts,
    graphContracts,
    decisionContracts,
    irContracts,
    protocolContracts,
  ] = await Promise.all([
    imp('packages/@objectcore/tcb-kernel/dist/index.js'),
    imp('packages/@objectcore/crypto-proofs/dist/index.js'),
    imp('packages/@objectcore/capability-tokens/dist/index.js'),
    imp('packages/@objectcore/hypergraph-core/dist/index.js'),
    imp('packages/@objectcore/lattice-core/dist/index.js'),
    imp('packages/@objectcore/fsm-engine/dist/index.js'),
    imp('packages/@objectcore/proof-verifier/dist/index.js'),
    imp('packages/@objectcore/neuro-symbolic-engine/dist/index.js'),
    imp('packages/@objectcore/extension-registry/dist/index.js'),
    imp('packages/@objectcore/migration-lifter/dist/index.js'),
    imp('packages/@objectcore/migration-parity/dist/index.js'),
    imp('packages/@objectcore/dual-compiler/dist/index.js'),
    imp('packages/@objectcore/memory-ledger/dist/index.js'),
    imp('packages/@objectcore/company-primitives/dist/index.js'),
    imp('packages/@objectcore/adapter-spi/dist/index.js'),
    imp('packages/@objectcore/canonical-ir/dist/index.js'),
    imp('protocols/@objectcore/agent-ocap/dist/index.js'),
    imp('protocols/@objectcore/agent-mcp/dist/index.js'),
    imp('protocols/@objectcore/agent-a2a/dist/index.js'),
    imp('protocols/@objectcore/edge-strangler/dist/index.js'),
    imp('adapters/@objectcore/dxp-sitecore/dist/index.js'),
    imp('adapters/@objectcore/dxp-umbraco/dist/index.js'),
    imp('adapters/@objectcore/dxp-optimizely/dist/index.js'),
    imp('adapters/@objectcore/dxp-generic-web/dist/index.js'),
    imp('apps/@objectcore/bootstrap-kernel/dist/index.js'),
    imp('apps/@objectcore/objectcore-web/dist/index.js'),
    imp('apps/@objectcore/mission-control/dist/index.js'),
    imp('apps/@objectcore/company-engineering/dist/index.js'),
    imp('apps/@objectcore/company-growth/dist/index.js'),
    imp('apps/@objectcore/company-delivery/dist/index.js'),
    imp('apps/@objectcore/migration-runner/dist/index.js'),
    imp('apps/@objectcore/self-improvement/dist/index.js'),
    imp('contracts/@objectcore/company-contracts/dist/index.js'),
    imp('contracts/@objectcore/tcb-contracts/dist/index.js'),
    imp('contracts/@objectcore/graph-contracts/dist/index.js'),
    imp('contracts/@objectcore/decision-contracts/dist/index.js'),
    imp('contracts/@objectcore/ir-contracts/dist/index.js'),
    imp('contracts/@objectcore/protocol-contracts/dist/index.js'),
  ]);

  return {
    tcbKernel,
    cryptoProofs,
    capabilityTokens,
    hypergraphCore,
    latticeCore,
    fsmEngine,
    proofVerifier,
    neuroSymbolicEngine,
    extensionRegistry,
    migrationLifter,
    migrationParity,
    dualCompiler,
    memoryLedger,
    companyPrimitives,
    adapterSpi,
    canonicalIr,
    agentOcap,
    agentMcp,
    agentA2a,
    edgeStrangler,
    dxpSitecore,
    dxpUmbraco,
    dxpOptimizely,
    dxpGenericWeb,
    bootstrapKernel,
    objectcoreWeb,
    missionControl,
    companyEngineering,
    companyGrowth,
    companyDelivery,
    migrationRunner,
    selfImprovement,
    companyContracts,
    tcbContracts,
    graphContracts,
    decisionContracts,
    irContracts,
    protocolContracts,
  };
}

interface RawSubsystemDoc {
  id: string;
  code: string;
  name: string;
  layer: number;
  milestone: string;
  owned_target_packages?: string[];
  dependencies?: string[];
  exports?: string[];
  evolution_policy?: {
    tcb_ring?: string;
  };
}

export function loadSubsystemRegistry(repoRoot: string): SubsystemNodeSummary[] {
  const dir = resolve(repoRoot, 'registry/subsystems');
  const files = readdirSync(dir)
    .filter((f) => /^S\d+.*\.json$/.test(f))
    .sort();

  const docs = files.map((file) => {
    const raw = readFileSync(resolve(dir, file), 'utf8');
    return JSON.parse(raw) as RawSubsystemDoc;
  });

  const byId = new Map<string, RawSubsystemDoc>(docs.map((d) => [d.id, d]));
  const phiCache = new Map<string, number>();

  const computePhi = (id: string, visiting = new Set<string>()): number => {
    const cached = phiCache.get(id);
    if (cached !== undefined) return cached;
    if (visiting.has(id)) return 0;
    visiting.add(id);
    const doc = byId.get(id);
    const deps = doc?.dependencies ?? [];
    const phi =
      deps.length === 0 ? 0 : 1 + Math.max(...deps.map((dep) => computePhi(dep, visiting)));
    visiting.delete(id);
    phiCache.set(id, phi);
    return phi;
  };

  return docs.map((doc) => ({
    id: doc.id,
    code: doc.code,
    name: doc.name,
    layer: doc.layer,
    phi: computePhi(doc.id),
    milestone: doc.milestone,
    packages: [...(doc.owned_target_packages ?? [])],
    dependencies: [...(doc.dependencies ?? [])],
    exports: [...(doc.exports ?? [])],
    status: doc.layer === 4 ? 'ACTIVE' : 'VERIFIED',
    tcb_ring: doc.evolution_policy?.tcb_ring ?? `L${doc.layer}-ring`,
  }));
}
