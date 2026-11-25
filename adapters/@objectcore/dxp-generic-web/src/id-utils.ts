import { computeDomainDigest } from '@objectcore/canonical-ir';
import type {
  IRDigest,
  IRFidelityTier,
  IRNodeId,
  IRUnknownFieldBag,
  RouteSpecificityTuple,
  SourceProvenance,
  TimestampUTC,
} from '@objectcore/ir-contracts';

const textEncoder = new TextEncoder();

export function makeNodeId(domainSlug: string, seed: string): IRNodeId {
  const digest = computeDomainDigest(
    'blake3-256',
    'ir-blob',
    textEncoder.encode(`${domainSlug}:${seed.normalize('NFC')}`),
  );
  return `oc:ir:${domainSlug}:${digest.digest_hex.slice(0, 32)}`;
}

export function makeSha256BlobDigest(content: string): IRDigest {
  return computeDomainDigest('sha2-256', 'ir-blob', textEncoder.encode(content.normalize('NFC')));
}

export function makeBlake3BlobDigest(content: string): IRDigest {
  return computeDomainDigest('blake3-256', 'ir-blob', textEncoder.encode(content.normalize('NFC')));
}

export function makePhash16(seed: string): string {
  const digest = computeDomainDigest('blake3-256', 'ir-blob', textEncoder.encode(`phash:${seed}`));
  return digest.digest_hex.slice(0, 16);
}

export function makeProvenance(params: {
  sourceSystemKind: string;
  sourceLocator: string;
  sourceRevision?: string | null;
  extractedAt: TimestampUTC;
  fidelityTier: IRFidelityTier;
  confidenceScore: number;
  extractionNotes?: string[];
}): SourceProvenance {
  const clampedConfidence = Math.max(0, Math.min(1, Math.round(params.confidenceScore * 1000) / 1000));
  return {
    source_system_kind: params.sourceSystemKind.normalize('NFC'),
    source_locator: params.sourceLocator.normalize('NFC'),
    source_revision: params.sourceRevision ? params.sourceRevision.normalize('NFC') : null,
    source_hash: makeSha256BlobDigest(`${params.sourceSystemKind}:${params.sourceLocator}:${params.sourceRevision ?? '0'}`),
    extracted_at: params.extractedAt,
    fidelity_tier: params.fidelityTier,
    confidence_score: clampedConfidence,
    extraction_notes: (params.extractionNotes ?? []).map((n) => n.normalize('NFC')),
  };
}

export function computeSpecificityTuple(pathPattern: string): RouteSpecificityTuple {
  const clean = pathPattern.split('?')[0]?.split('#')[0] ?? '/';
  const segments = clean.split('/').filter((s) => s.length > 0);
  let exact_literal_segs = 0;
  let param_segs = 0;
  let wildcard_segs = 0;
  for (const seg of segments) {
    if (seg === '*' || seg === '**' || seg.includes('*')) {
      wildcard_segs++;
    } else if (seg.startsWith(':') || (seg.startsWith('{') && seg.endsWith('}'))) {
      param_segs++;
    } else {
      exact_literal_segs++;
    }
  }
  return { exact_literal_segs, param_segs, wildcard_segs };
}

export function normalizeUrlHostAndPath(rawUrl: string, fallbackHost: string): { host: string; path: string; scheme: 'https' | 'http' } {
  try {
    const parsed = new URL(rawUrl);
    return {
      host: parsed.hostname || fallbackHost,
      path: parsed.pathname || '/',
      scheme: parsed.protocol === 'http:' ? 'http' : 'https',
    };
  } catch {
    const trimmed = rawUrl.trim();
    const path = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
    return { host: fallbackHost, path: path.split('?')[0] || '/', scheme: 'https' };
  }
}

export function emptyUnknownBag(): IRUnknownFieldBag {
  return {};
}
