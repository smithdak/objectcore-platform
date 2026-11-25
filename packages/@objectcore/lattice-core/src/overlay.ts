import type { CanonicalMap } from '@objectcore/graph-contracts';
import type { CanonicalValueAST } from '@objectcore/tcb-contracts';
import { canonicalizeMap, compareUtf16, toCanonicalAst } from './canonical.js';

export interface DecomposedLeaf {
  readonly field_path: string;
  readonly segments: readonly string[];
  readonly value: CanonicalValueAST;
}

/** Escapes `\` as `\\` and `.` as `\.` in a single segment key. */
export function escapeFieldSegment(segment: string): string {
  return segment.replace(/\\/g, '\\\\').replace(/\./g, '\\.');
}

/** Joins path segments into a canonical dot-escaped field_path string. */
export function formatFieldPath(segments: readonly string[]): string {
  return segments.map(escapeFieldSegment).join('.');
}

export function isPlainCanonicalMap(value: unknown): value is CanonicalMap {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Recursively decomposes a nested CanonicalMap into canonical dot-escaped leaf paths
 * sorted ascending by UTF-16 code unit sequence.
 * Scalars, arrays, and empty maps `{}` are treated as atomic leaf values.
 */
export function decomposeCanonicalMap(map: CanonicalMap): DecomposedLeaf[] {
  const leaves: DecomposedLeaf[] = [];

  const visit = (node: CanonicalMap, prefix: string[]): void => {
    const keys = Object.keys(node)
      .filter((k) => node[k] !== undefined)
      .sort(compareUtf16);

    if (keys.length === 0) {
      if (prefix.length > 0) {
        leaves.push({
          field_path: formatFieldPath(prefix),
          segments: prefix,
          value: {},
        });
      }
      return;
    }

    for (const key of keys) {
      const val = node[key];
      const nextSegments = [...prefix, key];
      if (isPlainCanonicalMap(val)) {
        const subKeys = Object.keys(val).filter((k) => val[k] !== undefined);
        if (subKeys.length > 0) {
          visit(val, nextSegments);
          continue;
        }
      }
      leaves.push({
        field_path: formatFieldPath(nextSegments),
        segments: nextSegments,
        value: toCanonicalAst(val),
      });
    }
  };

  visit(map, []);
  leaves.sort((a, b) => compareUtf16(a.field_path, b.field_path));
  return leaves;
}

/** Returns true iff ancestorSegments is a strict segment-level prefix of descendantSegments (p, p.*). */
export function isStrictSegmentPrefix(
  ancestorSegments: readonly string[],
  descendantSegments: readonly string[]
): boolean {
  if (ancestorSegments.length >= descendantSegments.length) {
    return false;
  }
  for (let i = 0; i < ancestorSegments.length; i++) {
    if (ancestorSegments[i] !== descendantSegments[i]) {
      return false;
    }
  }
  return true;
}

/**
 * Reconstructs a nested CanonicalMap from a prefix-free set of surviving leaf entries,
 * sorting keys at every nesting level by UTF-16 code unit sequence.
 */
export function reconstructCanonicalMap(
  leaves: readonly { segments: readonly string[]; value: CanonicalValueAST }[]
): CanonicalMap {
  const root: Record<string, unknown> = {};
  const sortedLeaves = [...leaves].sort((a, b) =>
    compareUtf16(formatFieldPath(a.segments), formatFieldPath(b.segments))
  );

  for (const leaf of sortedLeaves) {
    if (leaf.segments.length === 0) continue;
    let cursor = root;
    for (let i = 0; i < leaf.segments.length - 1; i++) {
      const seg = leaf.segments[i]!;
      const existing = cursor[seg];
      if (!isPlainCanonicalMap(existing)) {
        cursor[seg] = {};
      }
      cursor = cursor[seg] as Record<string, unknown>;
    }
    const leafKey = leaf.segments[leaf.segments.length - 1]!;
    cursor[leafKey] = leaf.value;
  }

  return canonicalizeMap(root);
}
