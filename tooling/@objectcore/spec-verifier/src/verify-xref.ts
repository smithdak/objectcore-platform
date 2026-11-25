import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import type { VerifierFinding } from './verify-dag.js';

export interface VerifyXrefReport {
  check: 'verify_xref';
  passed: boolean;
  error_count: number;
  contracts_checked: number;
  glossary_terms: number;
  markdown_files_checked: number;
  findings: VerifierFinding[];
}

interface ContractGroupDoc {
  group_id: string;
  owner_subsystem: string;
  contracts: Array<{
    contract_id: string;
    owner_subsystem: string;
    types: Record<string, unknown>;
  }>;
}

interface SubsystemDoc {
  id: string;
  code: string;
  exports: string[];
  extension_points: Array<{ point_id: string }>;
}

interface GlossaryTerm {
  owner_subsystem?: string;
  defined_in: string;
}

interface GlossaryDoc {
  terms: Record<string, GlossaryTerm>;
}

function collectMarkdownFiles(root: string): string[] {
  const results: string[] = [];
  const rootReadme = join(root, 'README.md');
  if (existsSync(rootReadme)) results.push(rootReadme);
  for (const folder of ['spec', 'verification']) {
    const dir = join(root, folder);
    if (!existsSync(dir)) continue;
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.md')).sort()) {
      results.push(join(dir, f));
    }
  }
  return results;
}

function slugifyHeading(text: string): string {
  return text
    .trim()
    .toLowerCase()
    .replace(/[`*_~]/g, '')
    .replace(/[^\w\s-]/g, '')
    .replace(/\s+/g, '-');
}

export function verifyXref(targetDir: string): VerifyXrefReport {
  const root = resolve(targetDir);
  const findings: VerifierFinding[] = [];

  const subsystems = new Map<string, SubsystemDoc>();
  const subDir = join(root, 'registry', 'subsystems');
  for (const file of readdirSync(subDir).filter((f) => f.endsWith('.json')).sort()) {
    const doc = JSON.parse(readFileSync(join(subDir, file), 'utf8')) as SubsystemDoc;
    subsystems.set(doc.id, doc);
  }

  const glossaryPath = join(root, 'registry', 'glossary', 'terms.json');
  const glossary = JSON.parse(readFileSync(glossaryPath, 'utf8')) as GlossaryDoc;
  const glossaryMap = new Map<string, GlossaryTerm>();
  for (const [termId, term] of Object.entries(glossary.terms)) {
    glossaryMap.set(termId, term);
    const target = resolve(root, term.defined_in.split('#')[0]);
    if (!existsSync(target)) {
      findings.push({
        code: 'XREF_BROKEN_LINK',
        severity: 'error',
        location: `glossary:${termId}`,
        message: `Glossary term ${termId} points to missing file ${term.defined_in}`
      });
    }
  }

  // Register primary definitions & reconcile glossary
  const registeredContracts = new Map<string, { owner: string }>();
  const contractDir = join(root, 'registry', 'contracts');
  const contractFiles = readdirSync(contractDir).filter((f) => f.endsWith('.json')).sort();
  for (const file of contractFiles) {
    const doc = JSON.parse(readFileSync(join(contractDir, file), 'utf8')) as ContractGroupDoc;
    for (const ctr of doc.contracts) {
      if (registeredContracts.has(ctr.contract_id)) {
        findings.push({
          code: 'XREF_DUPLICATE_DEF',
          severity: 'error',
          location: file,
          message: `Duplicate contract_id ${ctr.contract_id}`
        });
      }
      registeredContracts.set(ctr.contract_id, { owner: ctr.owner_subsystem });

      const gEntry = glossaryMap.get(ctr.contract_id);
      if (!gEntry) {
        findings.push({
          code: 'XREF_MISSING_GLOSSARY_ENTRY',
          severity: 'error',
          location: ctr.contract_id,
          message: `Contract ${ctr.contract_id} missing from registry/glossary/terms.json`
        });
      } else if (gEntry.owner_subsystem && gEntry.owner_subsystem !== ctr.owner_subsystem) {
        findings.push({
          code: 'XREF_GLOSSARY_MISMATCH',
          severity: 'error',
          location: ctr.contract_id,
          message: `Contract ${ctr.contract_id} owner ${ctr.owner_subsystem} != glossary owner ${gEntry.owner_subsystem}`
        });
      }

      const sub = subsystems.get(ctr.owner_subsystem);
      if (!sub || !sub.exports.includes(ctr.contract_id)) {
        findings.push({
          code: 'XREF_ORPHAN_CONTRACT',
          severity: 'error',
          location: ctr.contract_id,
          message: `Contract ${ctr.contract_id} is not exported by ${ctr.owner_subsystem}`
        });
      }
    }
  }

  for (const [sid, sub] of subsystems.entries()) {
    if (!glossaryMap.has(sid)) {
      findings.push({
        code: 'XREF_MISSING_GLOSSARY_ENTRY',
        severity: 'error',
        location: sid,
        message: `Subsystem ${sid} missing from glossary`
      });
    }
    if (!glossaryMap.has(sub.code)) {
      findings.push({
        code: 'XREF_MISSING_GLOSSARY_ENTRY',
        severity: 'error',
        location: sub.code,
        message: `Subsystem code ${sub.code} missing from glossary`
      });
    }
    for (const ep of sub.extension_points) {
      if (!glossaryMap.has(ep.point_id)) {
        findings.push({
          code: 'XREF_MISSING_GLOSSARY_ENTRY',
          severity: 'error',
          location: ep.point_id,
          message: `Extension point ${ep.point_id} missing from glossary`
        });
      }
    }
  }

  // Markdown link & banned-marker check
  const mdFiles = collectMarkdownFiles(root);
  const allMdText: string[] = [];
  const bannedWords = ['T' + 'BD', 'T' + 'ODO', 'FIX' + 'ME', 'place' + 'holder'];
  const linkRegex = /\[[^\]]*\]\(([^)]+)\)/g;

  for (const mdPath of mdFiles) {
    const rel = relative(root, mdPath).replace(/\\/g, '/');
    const content = readFileSync(mdPath, 'utf8');
    allMdText.push(content);

    // Link check
    let match: RegExpExecArray | null;
    while ((match = linkRegex.exec(content)) !== null) {
      const target = match[1].trim();
      if (target.startsWith('http://') || target.startsWith('https://') || target.startsWith('#')) {
        continue;
      }
      const [filePart] = target.split('#');
      if (!filePart) continue;
      const resolved = resolve(dirname(mdPath), filePart);
      if (!resolved.startsWith(root) || !existsSync(resolved)) {
        findings.push({
          code: 'XREF_BROKEN_LINK',
          severity: 'error',
          location: rel,
          message: `Broken relative link target: ${target}`
        });
      }
    }

    // Banned marker check outside backticks and negative rules in automated-checks-spec.md
    if (rel !== 'verification/automated-checks-spec.md' && rel !== 'verification/judge-review-rubric.md') {
      const stripped = content.replace(/`[^`\n]+`/g, '').replace(/"[^"\n]+"/g, '');
      for (const word of bannedWords) {
        const re = new RegExp(`\\b${word}\\b`, 'i');
        if (re.test(stripped)) {
          findings.push({
            code: 'XREF_BANNED_MARKER',
            severity: 'error',
            location: rel,
            message: `Found banned completion marker ${word} in ${rel}`
          });
        }
      }
    }
  }

  const combinedMd = allMdText.join('\n');
  for (const cid of registeredContracts.keys()) {
    if (!combinedMd.includes(cid)) {
      findings.push({
        code: 'XREF_ORPHAN_CONTRACT',
        severity: 'error',
        location: cid,
        message: `Contract ${cid} is never cited in README.md or spec/*.md`
      });
    }
  }

  void slugifyHeading;

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  return {
    check: 'verify_xref',
    passed: errorCount === 0,
    error_count: errorCount,
    contracts_checked: registeredContracts.size,
    glossary_terms: glossaryMap.size,
    markdown_files_checked: mdFiles.length,
    findings
  };
}
