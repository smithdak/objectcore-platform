import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

export interface BoundaryViolation {
  code: string;
  packageName: string;
  dependency?: string;
  message: string;
}

export interface BoundaryCheckReport {
  passed: boolean;
  checkedPackages: number;
  violations: BoundaryViolation[];
}

interface SubsystemManifest {
  id: string;
  code: string;
  layer: number;
  owned_target_packages: string[];
  dependencies: string[];
}

interface PackageJson {
  name: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}

interface TurboPkgConfig {
  tags?: string[];
}

/** Topological intra-layer rank map matching Spec 00 §2.1 */
export const SUBSYSTEM_RANK: Record<string, number> = {
  S01: 0,
  S10: 10, S11: 11, S02: 20, S03: 21,
  S04: 30, S05: 31, S14: 32, S12: 33, S13: 34,
  S06: 40, S07: 41, S19: 42, S08: 43, S20: 44, S21: 45, S15: 46, S16: 47, S17: 48, S18: 49,
  S09: 50, S22: 51, S23: 52, S24: 53, S25: 54, S26: 55
};

export function subsystemPotential(id: string, layer: number): number {
  return 100 * layer + (SUBSYSTEM_RANK[id] ?? 0);
}

export const TURBO_BOUNDARY_TAGS = [
  'contracts',
  'tooling',
  'layer-0',
  'layer-1',
  'layer-2',
  'layer-3',
  'dxp-adapter',
  'platform-adapter',
  'layer-4'
] as const;

export type TurboBoundaryTag = (typeof TURBO_BOUNDARY_TAGS)[number];

/**
 * Verifies every workspace package's dependencies and tags against:
 * - Spec 00 L0-L4 topological potential descent
 * - Spec 13 §4.1 turbo boundaries tag matrix
 * - S15-S18 DXP adapter & S19 platform adapter sibling isolation
 * - S20 edge-strangler zero-S02 boundary (INV-CUTOVER-004)
 * - L4 zero sibling cross-imports (Law T5)
 */
export function verifyWorkspaceBoundaries(repoRoot: string): BoundaryCheckReport {
  const root = resolve(repoRoot);
  const violations: BoundaryViolation[] = [];

  const subsystemsDir = join(root, 'registry', 'subsystems');
  const subsystems = new Map<string, SubsystemManifest>();
  const pkgDirToSubsystem = new Map<string, SubsystemManifest>();

  for (const file of readdirSync(subsystemsDir).filter((f) => f.endsWith('.json')).sort()) {
    const manifest = JSON.parse(readFileSync(join(subsystemsDir, file), 'utf8')) as SubsystemManifest;
    subsystems.set(manifest.id, manifest);
    for (const pkgPath of manifest.owned_target_packages) {
      pkgDirToSubsystem.set(pkgPath, manifest);
    }
  }

  const workspaceGroups = ['contracts', 'packages', 'protocols', 'adapters', 'apps', 'tooling'];
  const discovered = new Map<string, { relDir: string; pkg: PackageJson; tags: string[]; subsystem?: SubsystemManifest }>();

  for (const group of workspaceGroups) {
    const scopeDir = join(root, group, '@objectcore');
    if (!existsSync(scopeDir)) continue;
    for (const entry of readdirSync(scopeDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const relDir = `${group}/@objectcore/${entry.name}`;
      const pkgJsonPath = join(scopeDir, entry.name, 'package.json');
      if (!existsSync(pkgJsonPath)) continue;
      const pkg = JSON.parse(readFileSync(pkgJsonPath, 'utf8')) as PackageJson;
      const turboPath = join(scopeDir, entry.name, 'turbo.json');
      let tags: string[] = [];
      if (existsSync(turboPath)) {
        const tc = JSON.parse(readFileSync(turboPath, 'utf8')) as TurboPkgConfig;
        tags = tc.tags ?? [];
      } else {
        violations.push({
          code: 'E_BOUNDARY_MISSING_TURBO_JSON',
          packageName: pkg.name,
          message: `${relDir} is missing turbo.json with boundary tags`
        });
      }
      discovered.set(pkg.name, {
        relDir,
        pkg,
        tags,
        subsystem: pkgDirToSubsystem.get(relDir)
      });
    }
  }

  // Load root turbo.json tag rules
  const rootTurboPath = join(root, 'turbo.json');
  const rootTurbo = existsSync(rootTurboPath)
    ? (JSON.parse(readFileSync(rootTurboPath, 'utf8')) as {
        boundaries?: { tags?: Record<string, { dependencies?: { allow?: string[] }; dependents?: { deny?: string[] } }> };
      })
    : {};
  const tagRules = rootTurbo.boundaries?.tags ?? {};

  for (const [pkgName, info] of discovered.entries()) {
    if (info.tags.length === 0) {
      violations.push({
        code: 'E_BOUNDARY_MISSING_TAG',
        packageName: pkgName,
        message: `${info.relDir} must declare at least one turbo boundary tag`
      });
    }

    const allDeps = {
      ...(info.pkg.dependencies ?? {}),
      ...(info.pkg.devDependencies ?? {})
    };

    for (const depName of Object.keys(allDeps)) {
      const depInfo = discovered.get(depName);
      if (!depInfo) continue; // external npm package

      // 1. Check turbo.json tag allow/deny matrix
      for (const myTag of info.tags) {
        const rule = tagRules[myTag];
        const allowed = rule?.dependencies?.allow ?? [];
        if (allowed.length > 0 && !depInfo.tags.some((dt) => allowed.includes(dt))) {
          violations.push({
            code: 'E_BOUNDARY_TAG_DISALLOWED',
            packageName: pkgName,
            dependency: depName,
            message: `${pkgName} (tag=${myTag}) cannot depend on ${depName} (tags=${depInfo.tags.join(',')})`
          });
        }
        for (const depTag of depInfo.tags) {
          const depRule = tagRules[depTag];
          const denied = depRule?.dependents?.deny ?? [];
          if (denied.includes('*') || denied.includes(myTag)) {
            violations.push({
              code: 'E_BOUNDARY_DEPENDENT_DENIED',
              packageName: pkgName,
              dependency: depName,
              message: `${depName} (tag=${depTag}) denies dependents with tag=${myTag} (${pkgName})`
            });
          }
        }
      }

      // 2. Check subsystem-level rules from Spec 00 & Spec 13
      if (info.subsystem && depInfo.subsystem) {
        const srcSub = info.subsystem;
        const dstSub = depInfo.subsystem;
        if (srcSub.id !== dstSub.id) {
          // Must be declared in subsystem dependencies
          if (!srcSub.dependencies.includes(dstSub.id)) {
            violations.push({
              code: 'E_BOUNDARY_UNDECLARED_SUBSYSTEM_DEP',
              packageName: pkgName,
              dependency: depName,
              message: `${srcSub.id} (${pkgName}) depends on ${dstSub.id} (${depName}), which is not in ${srcSub.id}.dependencies`
            });
          }
          // Potential descent: Phi(dst) < Phi(src)
          const phiSrc = subsystemPotential(srcSub.id, srcSub.layer);
          const phiDst = subsystemPotential(dstSub.id, dstSub.layer);
          if (phiDst >= phiSrc) {
            violations.push({
              code: 'E_ENG_DEPENDENCY_CYCLE_DETECTED',
              packageName: pkgName,
              dependency: depName,
              message: `Topological potential violation: Phi(${dstSub.id})=${phiDst} >= Phi(${srcSub.id})=${phiSrc}`
            });
          }
        } else {
          // Intra-subsystem rules for multi-package subsystems
          if (srcSub.id === 'S19' && pkgName !== depName) {
            violations.push({
              code: 'E_BOUNDARY_S19_SIBLING_IMPORT',
              packageName: pkgName,
              dependency: depName,
              message: `S19 platform micro-adapters must have zero sibling cross-imports (${pkgName} -> ${depName})`
            });
          }
          if (srcSub.id === 'S07' && pkgName !== depName) {
            violations.push({
              code: 'E_BOUNDARY_S07_SIBLING_IMPORT',
              packageName: pkgName,
              dependency: depName,
              message: `S07 protocol adapters must have zero sibling cross-imports (${pkgName} -> ${depName})`
            });
          }
        }

        // S20 zero-S02 boundary (INV-CUTOVER-004)
        if (srcSub.id === 'S20' && dstSub.id === 'S02') {
          violations.push({
            code: 'E_BOUNDARY_S20_S02_LEAK',
            packageName: pkgName,
            dependency: depName,
            message: `INV-CUTOVER-004 violation: ${pkgName} (S20) must never depend on ${depName} (S02)`
          });
        }
      }
    }

    // 3. Runtime source import scan inside src/**/*.ts for undeclared @objectcore/* imports
    const srcDir = join(root, info.relDir, 'src');
    if (existsSync(srcDir)) {
      const importedPkgs = scanObjectCoreImports(srcDir);
      const declared = new Set(Object.keys(allDeps));
      for (const imp of importedPkgs) {
        if (imp !== pkgName && !declared.has(imp)) {
          violations.push({
            code: 'E_BOUNDARY_UNDECLARED_SOURCE_IMPORT',
            packageName: pkgName,
            dependency: imp,
            message: `${info.relDir}/src imports ${imp} without declaring it in package.json`
          });
        }
      }
    }
  }

  return {
    passed: violations.length === 0,
    checkedPackages: discovered.size,
    violations
  };
}

function scanObjectCoreImports(dir: string): Set<string> {
  const found = new Set<string>();
  const importRegex = /(?:from|import)\s+['"](@objectcore\/[a-z0-9-]+)(?:\/[^'"]*)?['"]/g;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      for (const x of scanObjectCoreImports(full)) found.add(x);
    } else if (entry.name.endsWith('.ts') || entry.name.endsWith('.tsx')) {
      const content = readFileSync(full, 'utf8');
      let match: RegExpExecArray | null;
      while ((match = importRegex.exec(content)) !== null) {
        found.add(match[1]);
      }
    }
  }
  return found;
}
