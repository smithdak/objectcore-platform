import type { ADREdge, SpecNode, TaskNode } from '@objectcore/company-contracts';
import { compareUtf16 } from '@objectcore/lattice-core';
import { isL0Package, normalizePackageName } from '@objectcore/tcb-kernel';
import { throwEngError } from './types.js';

export interface DagScheduleResult {
  acyclic: boolean;
  orderedTasks: TaskNode[];
}

function cloneTask(task: TaskNode): TaskNode {
  return {
    task_id: task.task_id,
    node_id: task.node_id,
    owned_packages: [...task.owned_packages],
    depends_on_task_ids: [...task.depends_on_task_ids],
    wave_index: task.wave_index,
  };
}

/**
 * Verifies TaskNode DAG acyclicity via deterministic Kahn topological sort,
 * rejects wave inversions, and enforces mutually disjoint package ownership
 * (INV-ENG-002).
 */
export function verifyAndScheduleWorkstreamDag(
  tasks: readonly TaskNode[],
  l0PackageRegistry?: readonly string[]
): DagScheduleResult {
  if (!Array.isArray(tasks)) {
    throwEngError('E_ENG_DEPENDENCY_CYCLE_DETECTED', 'tasks must be an array');
  }

  const taskById = new Map<string, TaskNode>();
  const packageOwner = new Map<string, string>();

  for (const task of tasks) {
    if (!task || typeof task !== 'object') {
      throwEngError('E_ENG_DEPENDENCY_CYCLE_DETECTED', 'Invalid TaskNode entry');
    }
    if (typeof task.task_id !== 'string' || task.task_id.trim().length === 0) {
      throwEngError('E_ENG_DEPENDENCY_CYCLE_DETECTED', 'TaskNode.task_id must be non-empty');
    }
    if (typeof task.node_id !== 'string' || task.node_id.trim().length === 0) {
      throwEngError(
        'E_ENG_DEPENDENCY_CYCLE_DETECTED',
        `TaskNode "${task.task_id}" node_id must be non-empty`
      );
    }
    if (!Number.isSafeInteger(task.wave_index) || task.wave_index < 0) {
      throwEngError(
        'E_ENG_DEPENDENCY_CYCLE_DETECTED',
        `TaskNode "${task.task_id}" wave_index must be a non-negative integer`
      );
    }
    if (taskById.has(task.task_id)) {
      throwEngError(
        'E_ENG_DEPENDENCY_CYCLE_DETECTED',
        `Duplicate TaskNode task_id "${task.task_id}"`
      );
    }
    taskById.set(task.task_id, task);

    if (!Array.isArray(task.owned_packages)) {
      throwEngError(
        'E_ENG_INVALID_TRANSITION',
        `TaskNode "${task.task_id}" owned_packages must be an array`
      );
    }

    const seenInTask = new Set<string>();
    for (const rawPkg of task.owned_packages) {
      if (typeof rawPkg !== 'string' || rawPkg.trim().length === 0) {
        throwEngError(
          'E_ENG_INVALID_TRANSITION',
          `TaskNode "${task.task_id}" contains empty package identifier`
        );
      }
      const normPkg = normalizePackageName(rawPkg);
      if (isL0Package(normPkg, l0PackageRegistry)) {
        throwEngError(
          'E_ENG_TCB_INTERFERENCE',
          `TaskNode "${task.task_id}" targets immutable L0 package "${rawPkg}"`
        );
      }
      if (seenInTask.has(normPkg)) {
        continue;
      }
      seenInTask.add(normPkg);

      const priorOwner = packageOwner.get(normPkg);
      if (priorOwner !== undefined) {
        throwEngError(
          'E_ENG_INVALID_TRANSITION',
          `Overlapping package ownership for "${rawPkg}" between TaskNode "${priorOwner}" and "${task.task_id}"`
        );
      }
      packageOwner.set(normPkg, task.task_id);
    }
  }

  const inDegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();
  for (const task of tasks) {
    inDegree.set(task.task_id, 0);
    dependents.set(task.task_id, []);
  }

  for (const task of tasks) {
    if (!Array.isArray(task.depends_on_task_ids)) {
      throwEngError(
        'E_ENG_DEPENDENCY_CYCLE_DETECTED',
        `TaskNode "${task.task_id}" depends_on_task_ids must be an array`
      );
    }
    const uniqueDeps = new Set<string>();
    for (const depId of task.depends_on_task_ids) {
      if (typeof depId !== 'string' || depId.trim().length === 0) {
        throwEngError(
          'E_ENG_DEPENDENCY_CYCLE_DETECTED',
          `TaskNode "${task.task_id}" contains empty dependency id`
        );
      }
      if (depId === task.task_id) {
        throwEngError(
          'E_ENG_DEPENDENCY_CYCLE_DETECTED',
          `Self-dependency cycle detected on TaskNode "${task.task_id}"`
        );
      }
      const depTask = taskById.get(depId);
      if (!depTask) {
        throwEngError(
          'E_ENG_DEPENDENCY_CYCLE_DETECTED',
          `TaskNode "${task.task_id}" references unknown dependency "${depId}"`
        );
      }
      if (depTask.wave_index > task.wave_index) {
        throwEngError(
          'E_ENG_DEPENDENCY_CYCLE_DETECTED',
          `Wave inversion detected: "${task.task_id}" (wave ${task.wave_index}) depends on "${depId}" (wave ${depTask.wave_index})`
        );
      }
      if (!uniqueDeps.has(depId)) {
        uniqueDeps.add(depId);
        inDegree.set(task.task_id, (inDegree.get(task.task_id) ?? 0) + 1);
        dependents.get(depId)!.push(task.task_id);
      }
    }
  }

  const compareReady = (aId: string, bId: string): number => {
    const a = taskById.get(aId)!;
    const b = taskById.get(bId)!;
    if (a.wave_index !== b.wave_index) {
      return a.wave_index - b.wave_index;
    }
    return compareUtf16(a.task_id, b.task_id);
  };

  const ready: string[] = [];
  for (const [taskId, deg] of inDegree.entries()) {
    if (deg === 0) {
      ready.push(taskId);
    }
  }
  ready.sort(compareReady);

  const orderedTasks: TaskNode[] = [];
  while (ready.length > 0) {
    const currentId = ready.shift()!;
    orderedTasks.push(cloneTask(taskById.get(currentId)!));

    for (const nextId of dependents.get(currentId) ?? []) {
      const nextDeg = (inDegree.get(nextId) ?? 0) - 1;
      inDegree.set(nextId, nextDeg);
      if (nextDeg === 0) {
        ready.push(nextId);
        ready.sort(compareReady);
      }
    }
  }

  if (orderedTasks.length !== tasks.length) {
    const remaining = tasks
      .filter((t) => (inDegree.get(t.task_id) ?? 0) > 0)
      .map((t) => t.task_id);
    throwEngError(
      'E_ENG_DEPENDENCY_CYCLE_DETECTED',
      `Kahn topological sort detected directed cycle involving task(s): ${remaining.join(', ')}`
    );
  }

  return {
    acyclic: true,
    orderedTasks,
  };
}

/**
 * Validates SpecNode layer/path safety and ADREdge structural acyclicity.
 */
export function verifySpecAndAdrAcyclicity(
  specNode: SpecNode,
  adrEdge: ADREdge,
  l0PackageRegistry?: readonly string[]
): void {
  if (!Number.isSafeInteger(specNode.target_layer) || specNode.target_layer < 1) {
    throwEngError(
      'E_ENG_TCB_INTERFERENCE',
      `SpecNode "${specNode.node_id}" target_layer (${String(specNode.target_layer)}) must be >= 1`
    );
  }
  if (specNode.target_subsystem.trim().toUpperCase() === 'S01') {
    throwEngError(
      'E_ENG_TCB_INTERFERENCE',
      `SpecNode "${specNode.node_id}" targets immutable L0 subsystem S01`
    );
  }
  if (isL0Package(specNode.spec_path, l0PackageRegistry)) {
    throwEngError(
      'E_ENG_TCB_INTERFERENCE',
      `SpecNode "${specNode.node_id}" path "${specNode.spec_path}" targets immutable L0 scope`
    );
  }

  if (adrEdge.superseded_adr_nodes.includes(adrEdge.decision_node_id)) {
    throwEngError(
      'E_ENG_DEPENDENCY_CYCLE_DETECTED',
      `ADREdge "${adrEdge.edge_id}" decision_node_id "${adrEdge.decision_node_id}" cannot supersede itself`
    );
  }
  const affectedSet = new Set(adrEdge.affected_spec_nodes);
  for (const supId of adrEdge.superseded_adr_nodes) {
    if (affectedSet.has(supId)) {
      throwEngError(
        'E_ENG_DEPENDENCY_CYCLE_DETECTED',
        `ADREdge "${adrEdge.edge_id}" creates cycle between affected_spec_nodes and superseded_adr_nodes on "${supId}"`
      );
    }
  }
}

/** Parses major version integer from semver string (e.g. "2.0.0" -> 2). */
export function parseSemverMajor(semver: string): number {
  const match = /^(\d+)\./.exec(semver.trim());
  if (!match) {
    return 0;
  }
  return Number.parseInt(match[1], 10);
}
