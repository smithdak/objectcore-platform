import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

export interface VerifierFinding {
  code: string;
  severity: 'error' | 'warning';
  location: string;
  message: string;
}

export interface VerifyDagReport {
  check: 'verify_dag';
  passed: boolean;
  error_count: number;
  subsystem_count: number;
  workstream_count: number;
  subsystem_topological_order: string[];
  workstream_topological_order: string[];
  findings: VerifierFinding[];
}

interface SubsystemDoc {
  id: string;
  code: string;
  layer: number;
  requirement_refs: string[];
  owned_target_packages: string[];
  dependencies: string[];
}

interface WorkstreamDoc {
  workstream_id: string;
  wave: number;
  owner_subsystem: string;
  owned_paths: string[];
  depends_on: string[];
  mock_ready_after: string[];
  integration_depends_on: string[];
  contracts_produced: string[];
  contracts_consumed: string[];
  gate_id: string;
}

function tarjanScc(nodes: string[], adj: Map<string, string[]>): string[][] {
  let index = 0;
  const indices = new Map<string, number>();
  const lowlink = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const sccs: string[][] = [];

  function strongConnect(v: string): void {
    indices.set(v, index);
    lowlink.set(v, index);
    index++;
    stack.push(v);
    onStack.add(v);

    for (const w of adj.get(v) ?? []) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!));
      }
    }

    if (lowlink.get(v) === indices.get(v)) {
      const scc: string[] = [];
      while (true) {
        const w = stack.pop()!;
        onStack.delete(w);
        scc.push(w);
        if (w === v) break;
      }
      sccs.push(scc);
    }
  }

  for (const n of [...nodes].sort()) {
    if (!indices.has(n)) strongConnect(n);
  }
  return sccs;
}

function kahnTopoSort(nodes: string[], deps: Map<string, string[]>): string[] {
  const indeg = new Map<string, number>();
  const rev = new Map<string, string[]>();
  for (const n of nodes) {
    indeg.set(n, 0);
    rev.set(n, []);
  }
  for (const n of nodes) {
    for (const d of deps.get(n) ?? []) {
      if (indeg.has(d)) {
        rev.get(d)!.push(n);
        indeg.set(n, (indeg.get(n) ?? 0) + 1);
      }
    }
  }
  const ready = nodes.filter((n) => (indeg.get(n) ?? 0) === 0).sort();
  const order: string[] = [];
  while (ready.length > 0) {
    const u = ready.shift()!;
    order.push(u);
    for (const v of rev.get(u) ?? []) {
      const next = (indeg.get(v) ?? 0) - 1;
      indeg.set(v, next);
      if (next === 0) {
        ready.push(v);
        ready.sort();
      }
    }
  }
  return order;
}

export function verifyDag(targetDir: string): VerifyDagReport {
  const root = resolve(targetDir);
  const findings: VerifierFinding[] = [];

  const subDir = join(root, 'registry', 'subsystems');
  const wsDir = join(root, 'registry', 'workstreams');

  const subsystems = new Map<string, SubsystemDoc>();
  const subFiles = readdirSync(subDir).filter((f) => f.endsWith('.json')).sort();
  for (const file of subFiles) {
    const doc = JSON.parse(readFileSync(join(subDir, file), 'utf8')) as SubsystemDoc;
    if (!file.startsWith(doc.id)) {
      findings.push({
        code: 'DAG_FILENAME_PARITY',
        severity: 'error',
        location: `registry/subsystems/${file}`,
        message: `Filename prefix does not match subsystem id ${doc.id}`
      });
    }
    if (subsystems.has(doc.id)) {
      findings.push({
        code: 'DAG_DUPLICATE_ID',
        severity: 'error',
        location: `registry/subsystems/${file}`,
        message: `Duplicate subsystem id ${doc.id}`
      });
    }
    subsystems.set(doc.id, doc);
  }

  const workstreams = new Map<string, WorkstreamDoc>();
  const wsFiles = readdirSync(wsDir).filter((f) => f.endsWith('.json')).sort();
  for (const file of wsFiles) {
    const doc = JSON.parse(readFileSync(join(wsDir, file), 'utf8')) as WorkstreamDoc;
    if (workstreams.has(doc.workstream_id)) {
      findings.push({
        code: 'DAG_DUPLICATE_ID',
        severity: 'error',
        location: `registry/workstreams/${file}`,
        message: `Duplicate workstream id ${doc.workstream_id}`
      });
    }
    workstreams.set(doc.workstream_id, doc);
  }

  // Subsystem graph checks
  const subDeps = new Map<string, string[]>();
  const pkgOwners = new Map<string, string>();
  const dxpSiblings = new Set(['S15', 'S16', 'S17', 'S18']);

  for (const [id, s] of subsystems.entries()) {
    subDeps.set(id, s.dependencies);
    if (s.layer === 0 && s.dependencies.length > 0) {
      findings.push({
        code: 'L0_NON_EMPTY_DEPS',
        severity: 'error',
        location: id,
        message: `L0 subsystem ${id} must have empty dependencies`
      });
    }
    if (dxpSiblings.has(id) && s.layer !== 3) {
      findings.push({
        code: 'DAG_DXP_LAYER',
        severity: 'error',
        location: id,
        message: `DXP adapter ${id} must reside in layer 3`
      });
    }
    for (const pkg of s.owned_target_packages) {
      const prev = pkgOwners.get(pkg);
      if (prev && prev !== id) {
        findings.push({
          code: 'PACKAGE_OWNERSHIP_OVERLAP',
          severity: 'error',
          location: pkg,
          message: `Package ${pkg} claimed by both ${prev} and ${id}`
        });
      }
      pkgOwners.set(pkg, id);
    }
    for (const depId of s.dependencies) {
      if (depId === id) {
        findings.push({
          code: 'DAG_SELF_LOOP',
          severity: 'error',
          location: id,
          message: `Subsystem ${id} depends on itself`
        });
        continue;
      }
      const dep = subsystems.get(depId);
      if (!dep) {
        findings.push({
          code: 'DAG_UNKNOWN_DEP',
          severity: 'error',
          location: id,
          message: `Subsystem ${id} depends on unknown ${depId}`
        });
        continue;
      }
      if (dep.layer > s.layer) {
        findings.push({
          code: 'DAG_LAYER_INVERSION',
          severity: 'error',
          location: id,
          message: `${id} (L${s.layer}) depends on higher layer ${depId} (L${dep.layer})`
        });
      }
      if (dxpSiblings.has(id) && (dxpSiblings.has(depId) || depId === 'S19')) {
        findings.push({
          code: 'DAG_SIBLING_ADAPTER_IMPORT',
          severity: 'error',
          location: id,
          message: `Forbidden adapter cross-import: ${id} -> ${depId}`
        });
      }
      if (id === 'S19' && dxpSiblings.has(depId)) {
        findings.push({
          code: 'DAG_SIBLING_ADAPTER_IMPORT',
          severity: 'error',
          location: id,
          message: `Forbidden S19 -> DXP adapter import: ${id} -> ${depId}`
        });
      }
      if (s.layer === 4 && dep.layer === 4) {
        findings.push({
          code: 'DAG_L4_SIBLING_IMPORT',
          severity: 'error',
          location: id,
          message: `Forbidden L4 sibling import: ${id} -> ${depId}`
        });
      }
    }
  }

  const subSccs = tarjanScc([...subsystems.keys()], subDeps).filter((c) => c.length > 1);
  for (const scc of subSccs) {
    findings.push({
      code: 'DAG_CYCLE',
      severity: 'error',
      location: scc.join(','),
      message: `Subsystem dependency cycle detected: ${scc.join(' -> ')}`
    });
  }
  const subOrder = kahnTopoSort([...subsystems.keys()], subDeps);

  // Workstream graph checks
  const wsDeps = new Map<string, string[]>();
  const wavePaths = new Map<number, Map<string, string>>();
  const coveredSubsystems = new Set<string>();

  for (const [wid, w] of workstreams.entries()) {
    wsDeps.set(wid, w.depends_on);
    if (!subsystems.has(w.owner_subsystem)) {
      findings.push({
        code: 'WS_UNKNOWN_SUBSYSTEM',
        severity: 'error',
        location: wid,
        message: `Workstream ${wid} references unknown owner_subsystem ${w.owner_subsystem}`
      });
    } else {
      coveredSubsystems.add(w.owner_subsystem);
    }

    const wMap = wavePaths.get(w.wave) ?? new Map<string, string>();
    wavePaths.set(w.wave, wMap);
    for (const p of w.owned_paths) {
      const prev = wMap.get(p);
      if (prev && prev !== wid) {
        findings.push({
          code: 'WAVE_PATH_OVERLAP',
          severity: 'error',
          location: `wave-${w.wave}:${p}`,
          message: `Path ${p} owned by both ${prev} and ${wid} in Wave ${w.wave}`
        });
      }
      wMap.set(p, wid);
    }

    for (const depId of w.depends_on) {
      if (depId === wid) {
        findings.push({
          code: 'DAG_SELF_LOOP',
          severity: 'error',
          location: wid,
          message: `Workstream ${wid} depends on itself`
        });
        continue;
      }
      const dep = workstreams.get(depId);
      if (!dep) {
        findings.push({
          code: 'DAG_UNKNOWN_DEP',
          severity: 'error',
          location: wid,
          message: `Workstream ${wid} depends on unknown ${depId}`
        });
        continue;
      }
      if (dep.wave > w.wave) {
        findings.push({
          code: 'DAG_WAVE_INVERSION',
          severity: 'error',
          location: wid,
          message: `${wid} (wave ${w.wave}) depends on later ${depId} (wave ${dep.wave})`
        });
      }
    }
  }

  for (const sid of subsystems.keys()) {
    if (!coveredSubsystems.has(sid)) {
      findings.push({
        code: 'ORPHAN_SUBSYSTEM',
        severity: 'error',
        location: sid,
        message: `Subsystem ${sid} is not owned by any workstream`
      });
    }
  }

  const wsSccs = tarjanScc([...workstreams.keys()], wsDeps).filter((c) => c.length > 1);
  for (const scc of wsSccs) {
    findings.push({
      code: 'DAG_CYCLE',
      severity: 'error',
      location: scc.join(','),
      message: `Workstream dependency cycle detected: ${scc.join(' -> ')}`
    });
  }
  const wsOrder = kahnTopoSort([...workstreams.keys()], wsDeps);

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  return {
    check: 'verify_dag',
    passed: errorCount === 0,
    error_count: errorCount,
    subsystem_count: subsystems.size,
    workstream_count: workstreams.size,
    subsystem_topological_order: subOrder,
    workstream_topological_order: wsOrder,
    findings
  };
}
