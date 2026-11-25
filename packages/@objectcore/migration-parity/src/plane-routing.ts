import { compareRouteEntries } from '@objectcore/canonical-ir';
import type {
  GenerateCertificateInput,
  LiftTraceForwardEntry,
  ParityDiscrepancy,
  RoutingParityProof,
} from '@objectcore/decision-contracts';
import type {
  BehavioralTraceEntry,
  IRRouteEntry,
} from '@objectcore/ir-contracts';
import {
  buildParityDiscrepancy,
  compareUtf16,
  computeRoutingProofDigest,
  sortDiscrepancies,
} from './canonical.js';
import { throwParityError, type RoutingEvaluationResult } from './types.js';

interface ParsedUrlInfo {
  host: string | null;
  pathname: string;
  searchParams: URLSearchParams;
  normalizedPathAndQuery: string;
}

function normalizePathname(pathname: string): string {
  if (!pathname || pathname === '/') return '/';
  let p = pathname.startsWith('/') ? pathname : `/${pathname}`;
  if (p.length > 1 && p.endsWith('/')) {
    p = p.slice(0, -1);
  }
  return p;
}

function parseUrlInfo(rawUrl: string): ParsedUrlInfo {
  try {
    const isRelative = rawUrl.startsWith('/');
    const parsed = new URL(rawUrl, 'https://__relative__.local');
    const pathname = normalizePathname(parsed.pathname);
    const host = isRelative || parsed.hostname === '__relative__.local'
      ? null
      : parsed.hostname.toLowerCase();
    const qs = parsed.searchParams.toString();
    return {
      host,
      pathname,
      searchParams: parsed.searchParams,
      normalizedPathAndQuery: qs ? `${pathname}?${qs}` : pathname,
    };
  } catch {
    const pathname = normalizePathname(rawUrl.split('?')[0] ?? '/');
    return {
      host: null,
      pathname,
      searchParams: new URLSearchParams(),
      normalizedPathAndQuery: pathname,
    };
  }
}

function matchHostPattern(pattern: string, host: string | null): boolean {
  const normPattern = pattern.trim().toLowerCase();
  if (normPattern === '*' || normPattern === '') return true;
  if (!host) return true; // Relative probe URL matches route host binding
  if (normPattern === host) return true;
  if (normPattern.startsWith('*.')) {
    const suffix = normPattern.slice(1); // ".example.com"
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return false;
}

function matchPathPattern(pattern: string, pathname: string): boolean {
  const normPattern = normalizePathname(pattern);
  const normPath = normalizePathname(pathname);
  if (normPattern === normPath) return true;
  if (normPattern === '/*' || normPattern === '/**') return true;

  const pSegs = normPattern === '/' ? [] : normPattern.slice(1).split('/');
  const uSegs = normPath === '/' ? [] : normPath.slice(1).split('/');

  for (let i = 0; i < pSegs.length; i++) {
    const seg = pSegs[i]!;
    if (seg === '**') return true;
    if (seg === '*' && i === pSegs.length - 1) {
      return uSegs.length >= pSegs.length - 1;
    }
    if (i >= uSegs.length) return false;
    if (seg === '*' || seg.startsWith(':')) continue;
    if (seg !== uSegs[i]) return false;
  }
  return pSegs.length === uSegs.length;
}

function matchQueryMatchers(
  matchers: Record<string, string>,
  searchParams: URLSearchParams
): boolean {
  for (const [key, expected] of Object.entries(matchers)) {
    const actual = searchParams.get(key);
    if (actual === null) return false;
    if (expected !== '*' && actual !== expected) return false;
  }
  return true;
}

function matchRouteEntry(
  sortedEntries: readonly IRRouteEntry[],
  rawUrl: string,
  fallbackHost?: string
): IRRouteEntry | undefined {
  const parsed = parseUrlInfo(rawUrl);
  const effectiveHost = parsed.host ?? fallbackHost?.toLowerCase() ?? null;
  for (const entry of sortedEntries) {
    if (!matchHostPattern(entry.host_pattern, effectiveHost)) continue;
    if (!matchPathPattern(entry.path_pattern, parsed.pathname)) continue;
    if (!matchQueryMatchers(entry.query_matchers, parsed.searchParams)) continue;
    return entry;
  }
  return undefined;
}

function routeNodeKey(entry: IRRouteEntry): string {
  return `${entry.host_pattern.toLowerCase()}::${normalizePathname(entry.path_pattern)}`;
}

function routeDisplayUrl(entry: IRRouteEntry): string {
  const path = normalizePathname(entry.path_pattern);
  if (entry.canonical_url) return parseUrlInfo(entry.canonical_url).pathname;
  return path;
}

function urlsEquivalent(a: string, b: string): boolean {
  const pa = parseUrlInfo(a);
  const pb = parseUrlInfo(b);
  if (pa.normalizedPathAndQuery !== pb.normalizedPathAndQuery) {
    return false;
  }
  if (pa.host && pb.host && pa.host !== pb.host) {
    return false;
  }
  return true;
}

/**
 * Deterministic Tarjan Strongly Connected Components (SCC) algorithm over redirect edges.
 * Returns all cyclic SCCs (size >= 2 or size === 1 with self-loop).
 */
export function detectRedirectCyclesTarjan(
  adjacency: ReadonlyMap<string, ReadonlySet<string>>
): string[][] {
  const vertices = new Set<string>(adjacency.keys());
  for (const targets of adjacency.values()) {
    for (const t of targets) vertices.add(t);
  }
  const sortedVertices = [...vertices].sort(compareUtf16);

  let index = 0;
  const indices = new Map<string, number>();
  const lowlink = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const cycles: string[][] = [];

  function strongConnect(v: string): void {
    indices.set(v, index);
    lowlink.set(v, index);
    index++;
    stack.push(v);
    onStack.add(v);

    const neighbors = [...(adjacency.get(v) ?? [])].sort(compareUtf16);
    for (const w of neighbors) {
      if (!indices.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!));
      }
    }

    if (lowlink.get(v) === indices.get(v)) {
      const scc: string[] = [];
      let w: string;
      do {
        w = stack.pop()!;
        onStack.delete(w);
        scc.push(w);
      } while (w !== v);

      const isSelfLoop = scc.length === 1 && (adjacency.get(v)?.has(v) ?? false);
      if (scc.length >= 2 || isSelfLoop) {
        cycles.push(scc.sort(compareUtf16));
      }
    }
  }

  for (const v of sortedVertices) {
    if (!indices.has(v)) {
      strongConnect(v);
    }
  }

  return cycles;
}

/**
 * Evaluates Cert_Routing (RoutingParityProof) over IRRouteTable, TrafficCorpusProbeSet,
 * IRBehavioralTraceBundle, and LiftTraceMap.
 * Throws E_PARITY_ROUTING_CYCLE_DETECTED if Tarjan SCC detects any redirect cycle.
 */
export function evaluateRoutingPlane(
  input: GenerateCertificateInput
): RoutingEvaluationResult {
  const { ir_bundle, baseline_bundle, traffic_corpus, trace_map, policy } = input;
  const alg = ir_bundle.bundle_hash.alg;
  const sortedEntries = [...ir_bundle.routes.entries].sort(compareRouteEntries);

  const forwardByIrId = new Map<string, LiftTraceForwardEntry>();
  for (const fe of trace_map.forward_index) {
    forwardByIrId.set(fe.ir_node_id, fe);
  }

  const discrepancies: ParityDiscrepancy[] = [];
  const unexpected404Or5xxRefs = new Set<string>();

  // 1. Tarjan SCC Redirect Cycle Detection (INV-PARITY-004)
  const redirectAdj = new Map<string, Set<string>>();
  const redirectTargetByNode = new Map<string, string>();
  const entryByNodeKey = new Map<string, IRRouteEntry>();
  for (const entry of sortedEntries) {
    entryByNodeKey.set(routeNodeKey(entry), entry);
  }

  for (const entry of sortedEntries) {
    if (entry.disposition === 'Redirect3xx' && entry.redirect_target_url) {
      const srcKey = routeNodeKey(entry);
      const targetEntry = matchRouteEntry(
        sortedEntries,
        entry.redirect_target_url,
        entry.host_pattern === '*' ? undefined : entry.host_pattern
      );
      const dstKey = targetEntry
        ? routeNodeKey(targetEntry)
        : `ext::${parseUrlInfo(entry.redirect_target_url).pathname}`;

      let set = redirectAdj.get(srcKey);
      if (!set) {
        set = new Set<string>();
        redirectAdj.set(srcKey, set);
      }
      set.add(dstKey);
      redirectTargetByNode.set(srcKey, dstKey);
    }
  }

  const cycles = detectRedirectCyclesTarjan(redirectAdj);
  if (cycles.length > 0) {
    throwParityError(
      'E_PARITY_ROUTING_CYCLE_DETECTED',
      `Tarjan SCC detected ${cycles.length} redirect cycle(s): ${cycles.map((c) => c.join(' -> ')).join('; ')}`
    );
  }

  // Check redirect hop bounds against policy.max_redirect_hops
  for (const entry of sortedEntries) {
    if (entry.disposition !== 'Redirect3xx' || !entry.redirect_target_url) continue;
    let hops = 0;
    let cursor: string | undefined = routeNodeKey(entry);
    const visited = new Set<string>();
    while (cursor && redirectTargetByNode.has(cursor)) {
      if (visited.has(cursor)) break;
      visited.add(cursor);
      hops++;
      cursor = redirectTargetByNode.get(cursor);
      if (hops > policy.max_redirect_hops) {
        discrepancies.push(
          buildParityDiscrepancy(
            {
              plane: 'ROUTING',
              severity: 'HIGH',
              route_or_entity_ref: entry.route_id,
              expected_summary: `redirect_hops <= ${policy.max_redirect_hops}`,
              actual_summary: `redirect_hops >= ${hops} (exceeds max_redirect_hops)`,
            },
            alg
          )
        );
        break;
      }
    }
  }

  // 2. IR Route Coverage via LiftTraceMap
  let coveredIrRoutes = 0;
  for (const entry of sortedEntries) {
    const fe = forwardByIrId.get(entry.route_id);
    if (fe && fe.disposition !== 'DROPPED_BY_POLICY' && fe.disposition !== 'SUPERSEDED') {
      coveredIrRoutes++;
    } else {
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'ROUTING',
            severity: 'HIGH',
            route_or_entity_ref: entry.route_id,
            expected_summary: 'IR route entry lifted onto speculative branch',
            actual_summary: `route disposition=${fe?.disposition ?? 'MISSING'}`,
          },
          alg
        )
      );
    }
  }
  const irRouteCoveragePct =
    sortedEntries.length === 0 ? 100 : (coveredIrRoutes / sortedEntries.length) * 100;

  // Index baseline traces by URL for cross-checking
  const baselineByUrl = new Map<string, BehavioralTraceEntry>();
  const baselineByPath = new Map<string, BehavioralTraceEntry>();
  const sortedTraceKeys = Object.keys(baseline_bundle.traces).sort(compareUtf16);
  for (const key of sortedTraceKeys) {
    const trace = baseline_bundle.traces[key]!;
    baselineByUrl.set(trace.request.url, trace);
    baselineByPath.set(parseUrlInfo(trace.request.url).normalizedPathAndQuery, trace);
  }

  // 3. Corpus Coverage & HTTP Status Equivalence
  let statusEquivalencePassed = true;
  let coveredCorpusUrls = 0;
  const checkedUrls = new Set<string>();
  const sortedCorpusUrls = [...traffic_corpus.urls].sort(compareUtf16);

  for (const url of sortedCorpusUrls) {
    checkedUrls.add(url);
    const matchedEntry = matchRouteEntry(sortedEntries, url);
    const baselineTrace =
      baselineByUrl.get(url) ??
      baselineByPath.get(parseUrlInfo(url).normalizedPathAndQuery);
    const expectedStatus =
      traffic_corpus.expected_statuses[url] ?? baselineTrace?.status ?? 200;

    if (!matchedEntry) {
      statusEquivalencePassed = false;
      const d = buildParityDiscrepancy(
        {
          plane: 'ROUTING',
          severity: 'HIGH',
          route_or_entity_ref: url,
          expected_summary: `status=${expectedStatus}`,
          actual_summary: 'status=404 (unmapped corpus URL)',
        },
        alg
      );
      discrepancies.push(d);
      unexpected404Or5xxRefs.add(d.discrepancy_digest.digest_hex);
      continue;
    }

    const fe = forwardByIrId.get(matchedEntry.route_id);
    if (!fe || fe.disposition === 'DROPPED_BY_POLICY' || fe.disposition === 'SUPERSEDED') {
      statusEquivalencePassed = false;
      const d = buildParityDiscrepancy(
        {
          plane: 'ROUTING',
          severity: 'HIGH',
          route_or_entity_ref: url,
          expected_summary: `status=${expectedStatus}`,
          actual_summary: `status=404 (route ${matchedEntry.route_id} not lifted)`,
        },
        alg
      );
      discrepancies.push(d);
      unexpected404Or5xxRefs.add(d.discrepancy_digest.digest_hex);
      continue;
    }

    coveredCorpusUrls++;
    if (matchedEntry.status_code !== expectedStatus) {
      statusEquivalencePassed = false;
      const is5xx = matchedEntry.status_code >= 500;
      const isUnexpected404 = matchedEntry.status_code === 404;
      const d = buildParityDiscrepancy(
        {
          plane: 'ROUTING',
          severity: is5xx ? 'CRITICAL' : 'HIGH',
          route_or_entity_ref: url,
          expected_summary: `status=${expectedStatus}`,
          actual_summary: `status=${matchedEntry.status_code}`,
        },
        alg
      );
      discrepancies.push(d);
      if (is5xx || isUnexpected404) {
        unexpected404Or5xxRefs.add(d.discrepancy_digest.digest_hex);
      }
    }
  }

  const corpusCoveragePct =
    sortedCorpusUrls.length === 0 ? 100 : (coveredCorpusUrls / sortedCorpusUrls.length) * 100;

  // Cross-check baseline traces not already covered by corpus URLs
  for (const key of sortedTraceKeys) {
    const trace = baseline_bundle.traces[key]!;
    if (trace.redirect_chain.length > policy.max_redirect_hops) {
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'ROUTING',
            severity: 'HIGH',
            route_or_entity_ref: trace.request.url,
            expected_summary: `redirect_hops <= ${policy.max_redirect_hops}`,
            actual_summary: `baseline redirect_chain hops=${trace.redirect_chain.length}`,
          },
          alg
        )
      );
    }

    const matchedEntry = matchRouteEntry(sortedEntries, trace.request.url);
    if (!matchedEntry) {
      if (!checkedUrls.has(trace.request.url)) {
        statusEquivalencePassed = false;
        const d = buildParityDiscrepancy(
          {
            plane: 'ROUTING',
            severity: 'HIGH',
            route_or_entity_ref: trace.request.url,
            expected_summary: `status=${trace.status}`,
            actual_summary: 'status=404 (baseline trace route missing in IRRouteTable)',
          },
          alg
        );
        discrepancies.push(d);
        unexpected404Or5xxRefs.add(d.discrepancy_digest.digest_hex);
      }
      continue;
    }

    if (!checkedUrls.has(trace.request.url) && matchedEntry.status_code !== trace.status) {
      statusEquivalencePassed = false;
      const is5xx = matchedEntry.status_code >= 500;
      const isUnexpected404 = matchedEntry.status_code === 404;
      const d = buildParityDiscrepancy(
        {
          plane: 'ROUTING',
          severity: is5xx ? 'CRITICAL' : 'HIGH',
          route_or_entity_ref: trace.request.url,
          expected_summary: `status=${trace.status}`,
          actual_summary: `status=${matchedEntry.status_code}`,
        },
        alg
      );
      discrepancies.push(d);
      if (is5xx || isUnexpected404) {
        unexpected404Or5xxRefs.add(d.discrepancy_digest.digest_hex);
      }
    }
  }

  // 4. Canonical URL & Bidirectional Hreflang Symmetry
  let canonicalHreflangSymmetric = true;

  for (const entry of sortedEntries) {
    if (entry.canonical_url) {
      const target = matchRouteEntry(
        sortedEntries,
        entry.canonical_url,
        entry.host_pattern === '*' ? undefined : entry.host_pattern
      );
      if (target && (target.disposition === 'Redirect3xx' || target.disposition === 'Gone410')) {
        canonicalHreflangSymmetric = false;
        discrepancies.push(
          buildParityDiscrepancy(
            {
              plane: 'ROUTING',
              severity: 'HIGH',
              route_or_entity_ref: entry.route_id,
              expected_summary: 'canonical_url resolves to Serve200 target',
              actual_summary: `canonical_url ${entry.canonical_url} resolves to ${target.disposition}`,
            },
            alg
          )
        );
      }
    }

    // Bidirectional hreflang symmetry across IRRouteTable entries
    const altEntries = Object.entries(entry.hreflang_alternates).sort(([a], [b]) =>
      compareUtf16(a, b)
    );
    if (altEntries.length > 0 && entry.locale) {
      const selfUrl = entry.canonical_url ?? routeDisplayUrl(entry);
      for (const [altLocale, altUrl] of altEntries) {
        const peer = matchRouteEntry(
          sortedEntries,
          altUrl,
          entry.host_pattern === '*' ? undefined : entry.host_pattern
        );
        if (!peer) continue;
        const reciprocal = peer.hreflang_alternates[entry.locale];
        if (!reciprocal || !urlsEquivalent(reciprocal, selfUrl)) {
          canonicalHreflangSymmetric = false;
          discrepancies.push(
            buildParityDiscrepancy(
              {
                plane: 'ROUTING',
                severity: 'HIGH',
                route_or_entity_ref: entry.route_id,
                expected_summary: `bidirectional hreflang ${entry.locale} <-> ${altLocale} pointing to ${selfUrl}`,
                actual_summary: `peer ${peer.route_id} hreflang[${entry.locale}]=${reciprocal ?? 'MISSING'}`,
              },
              alg
            )
          );
        }
      }
    }
  }

  // Cross-check baseline canonical_url & hreflang_links against IRRouteEntry
  for (const key of sortedTraceKeys) {
    const trace = baseline_bundle.traces[key]!;
    const matchedEntry = matchRouteEntry(sortedEntries, trace.request.url);
    if (!matchedEntry) continue;

    if (
      trace.semantic_extract.canonical_url &&
      matchedEntry.canonical_url &&
      !urlsEquivalent(trace.semantic_extract.canonical_url, matchedEntry.canonical_url)
    ) {
      canonicalHreflangSymmetric = false;
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'ROUTING',
            severity: 'WARNING',
            route_or_entity_ref: trace.request.url,
            expected_summary: `canonical_url=${trace.semantic_extract.canonical_url}`,
            actual_summary: `canonical_url=${matchedEntry.canonical_url}`,
          },
          alg
        )
      );
    }

    for (const [loc, baseHref] of Object.entries(trace.semantic_extract.hreflang_links).sort(
      ([a], [b]) => compareUtf16(a, b)
    )) {
      const irHref = matchedEntry.hreflang_alternates[loc];
      if (!irHref || !urlsEquivalent(baseHref, irHref)) {
        canonicalHreflangSymmetric = false;
        discrepancies.push(
          buildParityDiscrepancy(
            {
              plane: 'ROUTING',
              severity: 'WARNING',
              route_or_entity_ref: trace.request.url,
              expected_summary: `hreflang[${loc}]=${baseHref}`,
              actual_summary: `hreflang[${loc}]=${irHref ?? 'MISSING'}`,
            },
            alg
          )
        );
      }
    }
  }

  const sortedDiscrepancies = sortDiscrepancies(discrepancies);
  const totalRoutesChecked = new Set([
    ...sortedEntries.map((e) => e.route_id),
    ...sortedCorpusUrls,
  ]).size;

  const proofBody: Omit<RoutingParityProof, 'proof_digest'> = {
    total_routes_checked: totalRoutesChecked,
    ir_route_coverage_pct: irRouteCoveragePct,
    corpus_coverage_pct: corpusCoveragePct,
    status_equivalence_passed: statusEquivalencePassed,
    canonical_hreflang_symmetric: canonicalHreflangSymmetric,
    redirect_cycles_detected: 0,
    unwaived_404_5xx_count: unexpected404Or5xxRefs.size,
    discrepancies: sortedDiscrepancies,
  };

  return {
    proof: {
      ...proofBody,
      proof_digest: computeRoutingProofDigest(proofBody, alg),
    },
    unexpected404Or5xxRefs,
  };
}
