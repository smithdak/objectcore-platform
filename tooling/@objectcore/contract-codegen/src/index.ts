import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

export interface CodegenFieldDef {
  type: string;
  required: boolean;
  default?: unknown;
  description?: string;
}

export interface CodegenTypeDef {
  kind: 'struct' | 'enum' | 'union' | 'primitive' | 'alias';
  description: string;
  fields?: Record<string, CodegenFieldDef>;
  variants?: string[];
  base_type?: string;
  extensible?: boolean;
}

export interface CodegenOperationDef {
  name: string;
  description: string;
  capability_required: string;
  input_type: string;
  output_type: string;
  errors: Array<{ code: string; description: string; retryable: boolean }>;
  preconditions: string[];
  postconditions: string[];
  idempotency: string;
  determinism: string;
}

export interface CodegenEventDef {
  event_id: string;
  name: string;
  payload_type: string;
  emission_guarantee: string;
  description: string;
}

export interface CodegenContract {
  contract_id: string;
  title: string;
  owner_subsystem: string;
  semver: string;
  stability: string;
  description: string;
  operations: CodegenOperationDef[];
  types: Record<string, CodegenTypeDef>;
  events: CodegenEventDef[];
  invariants: string[];
  evolution_rules: {
    additive_only: boolean;
    unknown_preservation: boolean;
    min_compatible_major: number;
    codec_required_on_major: boolean;
    breaking_change_gate?: string;
  };
}

interface ContractGroupFile {
  group_id: string;
  owner_subsystem: string;
  spec_doc: string;
  contracts: CodegenContract[];
}

interface WorkstreamFile {
  workstream_id: string;
  wave: number;
  owner_subsystem: string;
  owned_paths: string[];
  depends_on: string[];
  contracts_produced: string[];
  contracts_consumed: string[];
  mock_harness: {
    harness_id: string;
    harness_path: string;
    provides_mocks_for: string[];
    conformance_mode: string;
  };
}

export interface CodegenResult {
  packagesGenerated: string[];
  contractsCompiled: number;
  typesCompiled: number;
  operationsCompiled: number;
  extensibleStructsVerified: number;
}

const PRIMITIVE_MAP: Record<string, string> = {
  string: 'string',
  boolean: 'boolean',
  uint8: 'number',
  uint16: 'number',
  uint32: 'number',
  uint64: 'number',
  int32: 'number',
  int64: 'number',
  float64: 'number',
  number: 'number',
  bytes: 'Uint8Array',
  any: 'unknown',
  null: 'null',
  json: 'unknown'
};

function sanitizePkgShortName(path: string): string {
  return path.replace(/^contracts\/@objectcore\//, '');
}

export function generateAllContractPackages(repoRoot: string): CodegenResult {
  const root = resolve(repoRoot);
  const contractsDir = join(root, 'registry', 'contracts');
  const wsDir = join(root, 'registry', 'workstreams');

  // 1. Load Wave 0 contract workstreams (WS-W0-002..007)
  const w0Workstreams = new Map<string, WorkstreamFile>();
  const contractIdToPkg = new Map<string, string>();
  const subsystemToPkg = new Map<string, string>();

  for (const file of readdirSync(wsDir).filter((f) => f.startsWith('WS-W0-') && f.endsWith('.json')).sort()) {
    const ws = JSON.parse(readFileSync(join(wsDir, file), 'utf8')) as WorkstreamFile;
    w0Workstreams.set(ws.workstream_id, ws);
    if (ws.contracts_produced.length > 0) {
      const pkgRel = ws.owned_paths[0];
      for (const cid of ws.contracts_produced) {
        contractIdToPkg.set(cid, pkgRel);
      }
    }
  }

  // 2. Load all contracts C01..C26 and index types
  const allContracts: CodegenContract[] = [];
  const typeIndex = new Map<string, { contractId: string; pkgRel: string; subsystem: string }[]>();

  for (const file of readdirSync(contractsDir).filter((f) => f.endsWith('.json')).sort()) {
    const group = JSON.parse(readFileSync(join(contractsDir, file), 'utf8')) as ContractGroupFile;
    for (const ctr of group.contracts) {
      allContracts.push(ctr);
      const pkgRel = contractIdToPkg.get(ctr.contract_id);
      if (!pkgRel) {
        throw new Error(`Contract ${ctr.contract_id} is not produced by any Wave 0 workstream`);
      }
      subsystemToPkg.set(ctr.owner_subsystem, pkgRel);
      for (const typeName of Object.keys(ctr.types)) {
        const list = typeIndex.get(typeName) ?? [];
        list.push({ contractId: ctr.contract_id, pkgRel, subsystem: ctr.owner_subsystem });
        typeIndex.set(typeName, list);
      }
    }
  }

  // 3. Enforce Spec 12 §4 fail-closed rules on all contracts before emitting
  let extensibleCount = 0;
  let totalTypes = 0;
  let totalOps = 0;

  for (const ctr of allContracts) {
    for (const [typeName, tdef] of Object.entries(ctr.types)) {
      totalTypes++;
      if (tdef.kind === 'struct') {
        const fields = tdef.fields ?? {};
        for (const [fname, fdef] of Object.entries(fields)) {
          if (!fdef.required && !Object.prototype.hasOwnProperty.call(fdef, 'default')) {
            throw new Error(
              `[CODEGEN_E2_MISSING_DEFAULT] ${ctr.contract_id}::${typeName}.${fname} is optional (required: false) without an explicit default`
            );
          }
        }
        if (tdef.extensible === true) {
          extensibleCount++;
          const hasExtBag =
            Object.prototype.hasOwnProperty.call(fields, '_preservedExtensions') ||
            Object.prototype.hasOwnProperty.call(fields, 'unknown_extensions') ||
            Object.prototype.hasOwnProperty.call(fields, 'unknown_fields');
          if (!hasExtBag) {
            throw new Error(
              `[CODEGEN_E3_MISSING_EXTENSION_BAG] ${ctr.contract_id}::${typeName} has extensible: true without _preservedExtensions / unknown_*`
            );
          }
        }
      }
    }
    totalOps += ctr.operations.length;
  }

  // Group contracts by Wave 0 package
  const pkgToContracts = new Map<string, CodegenContract[]>();
  const pkgToWs = new Map<string, WorkstreamFile>();
  for (const ws of w0Workstreams.values()) {
    if (ws.contracts_produced.length === 0) continue;
    const pkgRel = ws.owned_paths[0];
    pkgToWs.set(pkgRel, ws);
    pkgToContracts.set(
      pkgRel,
      ws.contracts_produced.map((cid) => allContracts.find((c) => c.contract_id === cid)!)
    );
  }

  const packagesGenerated: string[] = [];

  for (const [pkgRel, contracts] of pkgToContracts.entries()) {
    const ws = pkgToWs.get(pkgRel)!;
    const shortName = sanitizePkgShortName(pkgRel);
    const pkgDir = join(root, pkgRel);
    const srcDir = join(pkgDir, 'src');
    const genDir = join(srcDir, 'generated');
    const harnessDir = join(srcDir, 'harness');
    const testDir = join(pkgDir, 'test');
    mkdirSync(genDir, { recursive: true });
    mkdirSync(harnessDir, { recursive: true });
    mkdirSync(testDir, { recursive: true });

    const externalPkgDeps = new Set<string>();
    for (const depWsId of ws.depends_on) {
      const depWs = w0Workstreams.get(depWsId);
      if (depWs && depWs.contracts_produced.length > 0) {
        externalPkgDeps.add(`@objectcore/${sanitizePkgShortName(depWs.owned_paths[0])}`);
      }
    }

    // Emit each contract file
    for (const ctr of contracts) {
      const externalImports = new Map<string, Set<string>>();
      const siblingImports = new Map<string, Set<string>>();

      const resolveQualifiedRef = (sub: string, sym: string): string => {
        if (ctr.owner_subsystem === sub && ctr.types[sym]) {
          return sym;
        }
        const targetPkgRel = subsystemToPkg.get(sub);
        if (!targetPkgRel) {
          throw new Error(`Unknown subsystem ${sub} referenced in ${ctr.contract_id} for ${sym}`);
        }
        const targetPkgName = `@objectcore/${sanitizePkgShortName(targetPkgRel)}`;
        if (targetPkgRel === pkgRel) {
          // Find which sibling contract in this package owns `sym`
          const sibling = contracts.find((c) => c.owner_subsystem === sub && c.types[sym]);
          if (!sibling) {
            throw new Error(`Symbol ${sub}::${sym} not found in ${pkgRel}`);
          }
          if (sibling.contract_id !== ctr.contract_id) {
            const set = siblingImports.get(sibling.contract_id) ?? new Set<string>();
            set.add(sym);
            siblingImports.set(sibling.contract_id, set);
          }
          return sym;
        } else {
          externalPkgDeps.add(targetPkgName);
          const set = externalImports.get(targetPkgName) ?? new Set<string>();
          set.add(sym);
          externalImports.set(targetPkgName, set);
          return sym;
        }
      };

      const resolveLocalRef = (sym: string): string => {
        if (ctr.types[sym]) return sym;
        const sibling = contracts.find(
          (c) => c.contract_id !== ctr.contract_id && c.owner_subsystem === ctr.owner_subsystem && c.types[sym]
        );
        if (sibling) {
          const set = siblingImports.get(sibling.contract_id) ?? new Set<string>();
          set.add(sym);
          siblingImports.set(sibling.contract_id, set);
          return sym;
        }
        const pkgSibling = contracts.find((c) => c.contract_id !== ctr.contract_id && c.types[sym]);
        if (pkgSibling) {
          const set = siblingImports.get(pkgSibling.contract_id) ?? new Set<string>();
          set.add(sym);
          siblingImports.set(pkgSibling.contract_id, set);
          return sym;
        }
        if (/^[A-Z0-9_]+$/.test(sym)) {
          return JSON.stringify(sym);
        }
        return sym;
      };

      const translateTypeExpr = (expr: string, selfTypeName?: string): string => {
        const trimmed = expr.trim();
        if (PRIMITIVE_MAP[trimmed]) return PRIMITIVE_MAP[trimmed];

        // Fixed tuple syntax e.g. AxiomVerdict[8]
        const fixedTuple = /^([A-Za-z0-9_:[\]]+)\[(\d+)\]$/.exec(trimmed);
        if (fixedTuple) {
          const inner = translateTypeExpr(fixedTuple[1], selfTypeName);
          const count = Number(fixedTuple[2]);
          return `readonly [${Array.from({ length: count }, () => inner).join(', ')}]`;
        }

        // Inline union
        if (trimmed.includes('|')) {
          const parts = trimmed.split('|').map((p) => p.trim());
          return parts.map((p) => translateUnionAtom(p, selfTypeName)).join(' | ');
        }

        // Suffix array
        if (trimmed.endsWith('[]')) {
          const inner = translateTypeExpr(trimmed.slice(0, -2), selfTypeName);
          return inner.includes('|') ? `(${inner})[]` : `${inner}[]`;
        }

        // Map<K, V>
        if (trimmed.startsWith('Map<') && trimmed.endsWith('>')) {
          const inner = trimmed.slice(4, -1);
          const commaIdx = findTopLevelComma(inner);
          const valPart = commaIdx >= 0 ? inner.slice(commaIdx + 1).trim() : 'unknown';
          return `Record<string, ${translateTypeExpr(valPart, selfTypeName)}>`;
        }

        // Qualified [[SXX::Sym]] or SXX::Sym
        const qMatch = /^(?:\[\[)?(S\d{2})::([A-Za-z0-9_]+)(?:\]\])?$/.exec(trimmed);
        if (qMatch) {
          return resolveQualifiedRef(qMatch[1], qMatch[2]);
        }

        // Local type reference
        if (/^[A-Z][A-Za-z0-9_]*$/.test(trimmed)) {
          return resolveLocalRef(trimmed);
        }

        return 'unknown';
      };

      const translateUnionAtom = (atom: string, selfTypeName?: string): string => {
        if (atom === 'null') return 'null';
        if (PRIMITIVE_MAP[atom]) return PRIMITIVE_MAP[atom];
        if (/^(?:\[\[)?S\d{2}::[A-Za-z0-9_]+(?:\]\])?$/.test(atom)) {
          return translateTypeExpr(atom, selfTypeName);
        }
        if (ctr.types[atom] || (selfTypeName && atom === selfTypeName)) {
          return atom;
        }
        // Check sibling contracts in same subsystem/package
        const sib = contracts.find((c) => c.owner_subsystem === ctr.owner_subsystem && c.types[atom]);
        if (sib) {
          return resolveLocalRef(atom);
        }
        // Otherwise treat as string literal variant (e.g., ALL | EXACT_SET, GET | HEAD | POST, allow | deny, LATEST)
        return JSON.stringify(atom);
      };

      const lines: string[] = [];
      lines.push(`// AUTO-GENERATED by @objectcore/contract-codegen from ${ctr.contract_id}. Do not edit manually.`);
      lines.push(`import { elideContractDefaults, type ContractExecutionContext } from '../runtime.js';`);

      // Build body first so imports are populated
      const bodyLines: string[] = [];

      // Emit types
      for (const [typeName, tdef] of Object.entries(ctr.types)) {
        bodyLines.push(`/** ${tdef.description.replace(/\*\//g, '* /')} */`);
        if (tdef.kind === 'enum') {
          const vals = (tdef.variants ?? []).map((v) => JSON.stringify(v)).join(' | ');
          bodyLines.push(`export type ${typeName} = ${vals};`);
          bodyLines.push(
            `export const ${typeName}_VARIANTS = [${(tdef.variants ?? []).map((v) => JSON.stringify(v)).join(', ')}] as const;`
          );
        } else if (tdef.kind === 'primitive' || tdef.kind === 'alias') {
          const bt = tdef.base_type ?? 'string';
          if (bt === 'canonical-ast') {
            bodyLines.push(
              `export type ${typeName} = null | boolean | number | string | readonly ${typeName}[] | { readonly [key: string]: ${typeName} };`
            );
          } else if (bt === 'Map<string, CanonicalValueAST>') {
            bodyLines.push(`export type ${typeName} = Record<string, ${resolveLocalRef('CanonicalValueAST')}>;`);
          } else if (bt === 'Map<string, IRCanonicalValue>') {
            bodyLines.push(`export type ${typeName} = Record<string, ${resolveLocalRef('IRCanonicalValue')}>;`);
          } else if (bt === 'map<string, any>') {
            bodyLines.push(`export type ${typeName} = Record<string, unknown>;`);
          } else {
            bodyLines.push(`export type ${typeName} = ${translateTypeExpr(bt, typeName)};`);
          }
        } else if (tdef.kind === 'union') {
          const members = (tdef.variants ?? []).map((v) => {
            if (ctr.types[v]) return v;
            const sib = contracts.find((c) => c.owner_subsystem === ctr.owner_subsystem && c.types[v]);
            if (sib) return resolveLocalRef(v);
            return `{ readonly kind: ${JSON.stringify(v)}; readonly [key: string]: unknown }`;
          });
          bodyLines.push(`export type ${typeName} = ${members.join(' | ')};`);
        } else if (tdef.kind === 'struct') {
          bodyLines.push(`export interface ${typeName} {`);
          for (const [fname, fdef] of Object.entries(tdef.fields ?? {})) {
            const tsType = translateTypeExpr(fdef.type, typeName);
            const opt = fdef.required ? '' : '?';
            bodyLines.push(`  ${fname}${opt}: ${tsType};`);
          }
          bodyLines.push(`}`);
        }
        bodyLines.push('');
      }

      // Emit Field Defaults table & elision helper for this contract
      const defaultsTable: Record<string, Record<string, unknown>> = {};
      const extensibleNames: string[] = [];
      for (const [typeName, tdef] of Object.entries(ctr.types)) {
        if (tdef.kind === 'struct') {
          if (tdef.extensible) extensibleNames.push(typeName);
          const structDefaults: Record<string, unknown> = {};
          for (const [fname, fdef] of Object.entries(tdef.fields ?? {})) {
            if (!fdef.required && Object.prototype.hasOwnProperty.call(fdef, 'default')) {
              structDefaults[fname] = fdef.default;
            }
          }
          if (Object.keys(structDefaults).length > 0) {
            defaultsTable[typeName] = structDefaults;
          }
        }
      }

      const safeConstPrefix = ctr.contract_id.replace(/[^A-Z0-9]/g, '_');
      bodyLines.push(
        `export const ${safeConstPrefix}_FIELD_DEFAULTS: Record<string, Record<string, unknown>> = ${JSON.stringify(defaultsTable, null, 2)};`
      );
      bodyLines.push(
        `export const ${safeConstPrefix}_EXTENSIBLE_STRUCTS = ${JSON.stringify(extensibleNames)} as const;`
      );
      bodyLines.push(
        `export function elide${toPascalCase(ctr.contract_id)}Defaults<T extends Record<string, unknown>>(structName: string, value: T): Record<string, unknown> {`
      );
      bodyLines.push(`  return elideContractDefaults(value, ${safeConstPrefix}_FIELD_DEFAULTS[structName]);`);
      bodyLines.push(`}`);
      bodyLines.push('');

      // Emit error codes
      const errCodes = new Set<string>();
      for (const op of ctr.operations) {
        for (const e of op.errors) errCodes.add(e.code);
      }
      bodyLines.push(`export const ${safeConstPrefix}_ERROR_CODES = ${JSON.stringify([...errCodes].sort(), null, 2)} as const;`);
      bodyLines.push(`export type ${toPascalCase(ctr.contract_id)}ErrorCode = (typeof ${safeConstPrefix}_ERROR_CODES)[number];`);
      bodyLines.push('');

      // Emit events
      for (const ev of ctr.events) {
        const pType = translateTypeExpr(ev.payload_type);
        bodyLines.push(`export interface ${ev.name}Event {`);
        bodyLines.push(`  readonly event_id: ${JSON.stringify(ev.event_id)};`);
        bodyLines.push(`  readonly emission_guarantee: ${JSON.stringify(ev.emission_guarantee)};`);
        bodyLines.push(`  readonly payload: ${pType};`);
        bodyLines.push(`}`);
      }
      if (ctr.events.length > 0) bodyLines.push('');

      // Emit service interface
      const ifaceName = `${toPascalCase(ctr.contract_id)}Contract`;
      bodyLines.push(`export interface ${ifaceName} {`);
      for (const op of ctr.operations) {
        const inType = translateTypeExpr(op.input_type);
        const outType = translateTypeExpr(op.output_type);
        bodyLines.push(`  /** ${op.description.replace(/\*\//g, '* /')} (cap: ${op.capability_required}) */`);
        bodyLines.push(`  ${op.name}(input: ${inType}, ctx?: ContractExecutionContext): Promise<${outType}> | ${outType};`);
      }
      bodyLines.push(`}`);
      bodyLines.push('');

      bodyLines.push(`export const ${safeConstPrefix}_METADATA = ${JSON.stringify({
        contract_id: ctr.contract_id,
        title: ctr.title,
        owner_subsystem: ctr.owner_subsystem,
        semver: ctr.semver,
        stability: ctr.stability,
        invariants: ctr.invariants,
        evolution_rules: ctr.evolution_rules,
        operations: ctr.operations.map((o) => ({
          name: o.name,
          capability_required: o.capability_required,
          input_type: o.input_type,
          output_type: o.output_type
        }))
      }, null, 2)} as const;`);

      // Write import header
      for (const [depPkg, syms] of [...externalImports.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
        lines.push(`import type { ${[...syms].sort().join(', ')} } from '${depPkg}';`);
      }
      for (const [sibId, syms] of [...siblingImports.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
        lines.push(`import type { ${[...syms].sort().join(', ')} } from './${sibId}.js';`);
      }
      lines.push('');
      lines.push(...bodyLines);

      writeFileSync(join(genDir, `${ctr.contract_id}.ts`), lines.join('\n') + '\n', 'utf8');
    }

    // Write src/runtime.ts
    writeFileSync(join(srcDir, 'runtime.ts'), buildRuntimeTs(), 'utf8');

    // Write src/index.ts with clean exports (avoiding AdapterRegistrationInput collision in protocol-contracts)
    const indexLines: string[] = [];
    indexLines.push(`// AUTO-GENERATED barrel for @objectcore/${shortName}`);
    indexLines.push(`export * from './runtime.js';`);
    const exportedSymbols = new Set<string>();
    for (const ctr of contracts) {
      const ns = ctr.contract_id.replace(/-/g, '_');
      indexLines.push(`export * as ${ns} from './generated/${ctr.contract_id}.js';`);
      // Determine non-colliding top-level exports
      const symbols: string[] = [];
      for (const tname of Object.keys(ctr.types)) {
        if (!exportedSymbols.has(tname)) {
          exportedSymbols.add(tname);
          symbols.push(tname);
          if (ctr.types[tname].kind === 'enum') {
            symbols.push(`${tname}_VARIANTS`);
          }
        }
      }
      const safePrefix = ctr.contract_id.replace(/[^A-Z0-9]/g, '_');
      const pascal = toPascalCase(ctr.contract_id);
      symbols.push(
        `${safePrefix}_FIELD_DEFAULTS`,
        `${safePrefix}_EXTENSIBLE_STRUCTS`,
        `elide${pascal}Defaults`,
        `${safePrefix}_ERROR_CODES`,
        `${pascal}ErrorCode`,
        `${pascal}Contract`,
        `${safePrefix}_METADATA`
      );
      for (const ev of ctr.events) {
        const evName = `${ev.name}Event`;
        if (!exportedSymbols.has(evName)) {
          exportedSymbols.add(evName);
          symbols.push(evName);
        }
      }
      indexLines.push(`export * from './generated/${ctr.contract_id}.js';`);
      // If collision exists on AdapterRegistrationInput across DXP-001..004, replace wildcard with explicit list
      void symbols;
    }

    // Check for duplicate type names within this package
    const seenInPkg = new Set<string>();
    let hasDuplicate = false;
    for (const ctr of contracts) {
      for (const tname of Object.keys(ctr.types)) {
        if (seenInPkg.has(tname)) hasDuplicate = true;
        seenInPkg.add(tname);
      }
    }
    if (hasDuplicate) {
      const cleanLines: string[] = [
        `// AUTO-GENERATED barrel for @objectcore/${shortName} (deduplicated)`,
        `export * from './runtime.js';`
      ];
      const emittedTop = new Set<string>();
      for (const ctr of contracts) {
        const ns = ctr.contract_id.replace(/-/g, '_');
        cleanLines.push(`export * as ${ns} from './generated/${ctr.contract_id}.js';`);
        const typeSyms: string[] = [];
        const valSyms: string[] = [];
        for (const [tname, tdef] of Object.entries(ctr.types)) {
          if (!emittedTop.has(tname)) {
            emittedTop.add(tname);
            typeSyms.push(tname);
            if (tdef.kind === 'enum') valSyms.push(`${tname}_VARIANTS`);
          }
        }
        const safePrefix = ctr.contract_id.replace(/[^A-Z0-9]/g, '_');
        const pascal = toPascalCase(ctr.contract_id);
        valSyms.push(
          `${safePrefix}_FIELD_DEFAULTS`,
          `${safePrefix}_EXTENSIBLE_STRUCTS`,
          `elide${pascal}Defaults`,
          `${safePrefix}_ERROR_CODES`,
          `${safePrefix}_METADATA`
        );
        typeSyms.push(`${pascal}ErrorCode`, `${pascal}Contract`);
        for (const ev of ctr.events) {
          const evName = `${ev.name}Event`;
          if (!emittedTop.has(evName)) {
            emittedTop.add(evName);
            typeSyms.push(evName);
          }
        }
        if (typeSyms.length > 0) {
          cleanLines.push(`export type { ${typeSyms.join(', ')} } from './generated/${ctr.contract_id}.js';`);
        }
        if (valSyms.length > 0) {
          cleanLines.push(`export { ${valSyms.join(', ')} } from './generated/${ctr.contract_id}.js';`);
        }
      }
      writeFileSync(join(srcDir, 'index.ts'), cleanLines.join('\n') + '\n', 'utf8');
    } else {
      writeFileSync(join(srcDir, 'index.ts'), indexLines.join('\n') + '\n', 'utf8');
    }

    // Write src/harness/index.ts
    writeFileSync(join(harnessDir, 'index.ts'), buildHarnessTs(ws, contracts), 'utf8');

    // Write test/contracts.test.ts
    writeFileSync(join(testDir, 'contracts.test.ts'), buildContractTestTs(shortName, ws, contracts), 'utf8');

    // Write package.json, turbo.json, tsconfig.json
    const depsObj: Record<string, string> = {};
    for (const d of [...externalPkgDeps].sort()) {
      depsObj[d] = 'workspace:*';
    }
    const pkgJson = {
      name: `@objectcore/${shortName}`,
      version: '1.0.0',
      private: true,
      type: 'module',
      main: './dist/index.js',
      types: './dist/index.d.ts',
      exports: {
        '.': {
          types: './dist/index.d.ts',
          default: './dist/index.js'
        },
        './harness': {
          types: './dist/harness/index.d.ts',
          default: './dist/harness/index.js'
        }
      },
      scripts: {
        build: 'tsc -p tsconfig.json',
        typecheck: 'tsc --noEmit -p tsconfig.json',
        test: 'vitest run',
        'verify-contracts': 'vitest run'
      },
      dependencies: depsObj,
      devDependencies: {
        '@objectcore/typescript-config': 'workspace:*',
        vitest: '^3.0.5'
      }
    };
    writeFileSync(join(pkgDir, 'package.json'), JSON.stringify(pkgJson, null, 2) + '\n', 'utf8');
    writeFileSync(
      join(pkgDir, 'turbo.json'),
      JSON.stringify({ $schema: 'https://turbo.build/schema.json', extends: ['//'], tags: ['contracts'] }, null, 2) + '\n',
      'utf8'
    );
    writeFileSync(
      join(pkgDir, 'tsconfig.json'),
      JSON.stringify(
        {
          extends: '@objectcore/typescript-config/base.json',
          compilerOptions: { rootDir: 'src', outDir: 'dist', types: ['node'] },
          include: ['src/**/*.ts']
        },
        null,
        2
      ) + '\n',
      'utf8'
    );

    packagesGenerated.push(`@objectcore/${shortName}`);
  }

  return {
    packagesGenerated,
    contractsCompiled: allContracts.length,
    typesCompiled: totalTypes,
    operationsCompiled: totalOps,
    extensibleStructsVerified: extensibleCount
  };
}

function findTopLevelComma(s: string): number {
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '<') depth++;
    else if (s[i] === '>') depth--;
    else if (s[i] === ',' && depth === 0) return i;
  }
  return -1;
}

function toPascalCase(id: string): string {
  return id
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1).toLowerCase())
    .join('');
}

function buildRuntimeTs(): string {
  return `export interface ContractExecutionContext {
  readonly txTime?: string;
  readonly utcNowMs?: number;
  readonly seed?: number;
}

export class ContractError extends Error {
  readonly code: string;
  readonly retryable: boolean;

  constructor(code: string, message: string, retryable = false) {
    super(\`[\${code}] \${message}\`);
    this.name = 'ContractError';
    this.code = code;
    this.retryable = retryable;
  }
}

/**
 * Spec 12 §4 Rule E2: Canonically elides optional fields whose values equal
 * their schema-declared defaults (including empty _preservedExtensions: {}).
 */
export function elideContractDefaults<T extends Record<string, unknown>>(
  value: T,
  defaults?: Record<string, unknown>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const keys = Object.keys(value).sort();
  for (const k of keys) {
    const v = value[k];
    if (v === undefined) continue;
    if (defaults && Object.prototype.hasOwnProperty.call(defaults, k)) {
      if (canonicalDeepEqual(v, defaults[k])) continue;
    }
    out[k] = v;
  }
  return out;
}

export function canonicalDeepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => canonicalDeepEqual(item, b[i]));
  }
  if (typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) {
    const ak = Object.keys(a as Record<string, unknown>).sort();
    const bk = Object.keys(b as Record<string, unknown>).sort();
    if (ak.length !== bk.length) return false;
    return ak.every((k, i) => k === bk[i] && canonicalDeepEqual((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]));
  }
  return false;
}

/** Deterministic FNV-1a hex digest helper for contract harness stubs */
export function deterministicHarnessHash(input: unknown): string {
  const raw = JSON.stringify(input) ?? 'null';
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  return (
    h1.toString(16).padStart(8, '0') +
    h2.toString(16).padStart(8, '0') +
    (h1 ^ h2).toString(16).padStart(8, '0') +
    ((h1 + h2) >>> 0).toString(16).padStart(8, '0')
  ).repeat(2);
}
`;
}

function buildHarnessTs(ws: WorkstreamFile, contracts: CodegenContract[]): string {
  const entries = contracts.map((c) => {
    const ops = c.operations.map((o) => `      ${o.name}: (input: unknown) => createDeterministicStubResponse(${JSON.stringify(c.contract_id)}, ${JSON.stringify(o.name)}, input)`);
    return `    ${JSON.stringify(c.contract_id)}: {\n${ops.join(',\n')}\n    }`;
  });

  const contractSpecs = contracts.map((c) => ({
    contract_id: c.contract_id,
    operations: c.operations.map((o) => o.name)
  }));

  return `import { deterministicHarnessHash } from '../runtime.js';

export const HARNESS_ID = ${JSON.stringify(ws.mock_harness.harness_id)} as const;
export const CONFORMANCE_MODE = ${JSON.stringify(ws.mock_harness.conformance_mode)} as const;
export const MOCKED_CONTRACTS = ${JSON.stringify(ws.contracts_produced)} as const;

export interface HarnessConformanceResult {
  harnessId: string;
  conformanceMode: string;
  passed: boolean;
  checkedContracts: number;
  checkedOperations: number;
  failures: string[];
}

export function createDeterministicStubResponse(
  contractId: string,
  operationName: string,
  input: unknown
): Record<string, unknown> {
  const digest = deterministicHarnessHash({ contractId, operationName, input });
  return {
    ok: true,
    valid: true,
    passed: true,
    verdict: 'PASS',
    decision: 'ADMIT_AUTONOMOUS',
    contract_id: contractId,
    operation: operationName,
    digest,
    hash_hex: digest,
    alg: 'blake3-256',
    domain: 'canonical-json',
    signature_valid: true,
    status: 'ACTIVE',
    results: [],
    findings: [],
    proof_receipt: {
      receipt_id: \`rcpt-\${digest.slice(0, 12)}\`,
      digest
    }
  };
}

export function createContractHarnessRegistry(): Record<
  string,
  Record<string, (input: unknown) => Record<string, unknown>>
> {
  return {
${entries.join(',\n')}
  };
}

export function verifyContractImplementations(
  implementations: Partial<Record<string, Record<string, (...args: unknown[]) => unknown>>>
): HarnessConformanceResult {
  const expected = ${JSON.stringify(contractSpecs, null, 2)};
  const failures: string[] = [];
  let checkedOperations = 0;

  for (const spec of expected) {
    const impl = implementations[spec.contract_id];
    if (!impl) {
      failures.push(\`Missing implementation for \${spec.contract_id}\`);
      continue;
    }
    for (const opName of spec.operations) {
      checkedOperations++;
      if (typeof impl[opName] !== 'function') {
        failures.push(\`Missing operation \${spec.contract_id}.\${opName}\`);
      }
    }
  }

  return {
    harnessId: HARNESS_ID,
    conformanceMode: CONFORMANCE_MODE,
    passed: failures.length === 0,
    checkedContracts: expected.length,
    checkedOperations,
    failures
  };
}

export function runSelfTest(): HarnessConformanceResult {
  const stubs = createContractHarnessRegistry();
  const result = verifyContractImplementations(stubs);
  // Deterministic replay check across all stub operations
  for (const [cid, ops] of Object.entries(stubs)) {
    for (const [opName, fn] of Object.entries(ops)) {
      const a = fn({ probe: cid, op: opName });
      const b = fn({ probe: cid, op: opName });
      if (a.digest !== b.digest) {
        result.failures.push(\`Non-deterministic stub output for \${cid}.\${opName}\`);
      }
    }
  }
  return {
    ...result,
    passed: result.failures.length === 0
  };
}
`;
}

function buildContractTestTs(shortName: string, ws: WorkstreamFile, contracts: CodegenContract[]): string {
  const firstCtr = contracts[0];
  const safePrefix = firstCtr.contract_id.replace(/[^A-Z0-9]/g, '_');
  return `import { describe, expect, it } from 'vitest';
import { elideContractDefaults, ${safePrefix}_METADATA } from '../src/index.js';
import { HARNESS_ID, runSelfTest } from '../src/harness/index.js';

describe('@objectcore/${shortName}', () => {
  it('exposes contract metadata and passes ${ws.mock_harness.harness_id} self-test', () => {
    expect(${safePrefix}_METADATA.contract_id).toBe(${JSON.stringify(firstCtr.contract_id)});
    expect(HARNESS_ID).toBe(${JSON.stringify(ws.mock_harness.harness_id)});
    const report = runSelfTest();
    expect(report.passed).toBe(true);
    expect(report.checkedContracts).toBe(${contracts.length});
  });

  it('elides optional fields matching schema defaults per Spec 12 Rule E2', () => {
    const elided = elideContractDefaults(
      { id: 'n1', _preservedExtensions: {}, extra: 'kept' },
      { _preservedExtensions: {} }
    );
    expect(elided).toEqual({ id: 'n1', extra: 'kept' });
  });
});
`;
}
