import { AdapterSpiError, createSpiError } from '@objectcore/adapter-spi';
import type { DegradationMode, FaultInjectionKind } from '@objectcore/ir-contracts';
import type { OptimizelyDegradationPolicy } from './types.js';

/** Structured transport fault error emitted by Optimizely read-only transport implementations. */
export class OptimizelyTransportFault extends Error {
  readonly kind: 'rate_limit_429' | 'auth_expiry' | 'partial_chunk' | 'cdc_gap' | 'timeout' | 'unreachable';
  readonly retryAfterMs: number;
  readonly retryable: boolean;

  constructor(
    kind: 'rate_limit_429' | 'auth_expiry' | 'partial_chunk' | 'cdc_gap' | 'timeout' | 'unreachable',
    message: string,
    retryAfterMs = 50,
  ) {
    super(message);
    this.name = 'OptimizelyTransportFault';
    this.kind = kind;
    this.retryAfterMs = retryAfterMs;
    this.retryable = kind === 'rate_limit_429' || kind === 'auth_expiry' || kind === 'timeout';
  }
}

/** Mandatory 5-fault bounded degradation matrix declared by S17 OC-ADAPTER-OPTIMIZELY. */
export const OPTIMIZELY_DEGRADATION_MODES: readonly DegradationMode[] = [
  {
    fault_kind: 'rate_limit_429' satisfies FaultInjectionKind,
    fallback_behavior:
      'Honors 429 Retry-After backoff against Optimizely Graph and Content Delivery APIs; fails with E_SPI_RATE_LIMITED on retry budget exhaustion.',
    preserves_partial_bundle: true,
  },
  {
    fault_kind: 'auth_expiry' satisfies FaultInjectionKind,
    fallback_behavior:
      'Performs single OAuth2 Bearer token refresh via vault auth_secret_ref; fails with E_SPI_AUTH_EXPIRED if refresh fails or repeats.',
    preserves_partial_bundle: true,
  },
  {
    fault_kind: 'partial_chunk' satisfies FaultInjectionKind,
    fallback_behavior:
      'Logs missing ContentReference or unpublished block references into dangling_refs (WARN) while preserving valid partial IRChunk; raises E_SPI_PARTIAL_EXPORT_CORRUPT on checksum mismatch.',
    preserves_partial_bundle: true,
  },
  {
    fault_kind: 'unliftable_fragment' satisfies FaultInjectionKind,
    fallback_behavior:
      'Isolates custom Razor ViewComponents and IVisitorGroupCriterion into OpaqueFragment (optimizely-razor-viewcomponent) and OpaquePredicate with deterministic fallback_result.',
    preserves_partial_bundle: true,
  },
  {
    fault_kind: 'cdc_gap' satisfies FaultInjectionKind,
    fallback_behavior:
      'Falls back from Content Events webhooks to Graph Saved timestamp cursor polling_watermark; emits degraded_unavailable or E_SPI_CDC_UNAVAILABLE when cursor gap is unrecoverable.',
    preserves_partial_bundle: true,
  },
];

/**
 * Executes a read-only Optimizely transport operation with bounded retry and
 * deterministic S11 SPI fault translation (INV-DXP-003).
 */
export async function executeWithBoundedDegradation<T>(
  adapterId: string,
  operation: () => Promise<T> | T,
  options: {
    policy?: OptimizelyDegradationPolicy;
    refreshToken?: () => Promise<boolean> | boolean;
  } = {},
): Promise<T> {
  const maxRateLimitRetries = options.policy?.maxRateLimitRetries ?? 2;
  const allowSingleAuthRefresh = options.policy?.allowSingleAuthRefresh ?? true;

  let rateLimitRetriesUsed = 0;
  let authRefreshed = false;

  while (true) {
    try {
      return await operation();
    } catch (err) {
      if (err instanceof AdapterSpiError) {
        throw err;
      }

      if (err instanceof OptimizelyTransportFault) {
        if (err.kind === 'rate_limit_429') {
          if (rateLimitRetriesUsed < maxRateLimitRetries) {
            rateLimitRetriesUsed += 1;
            if (options.policy?.onRetryDelayMs) {
              await options.policy.onRetryDelayMs(err.retryAfterMs);
            }
            continue;
          }
          throw createSpiError(
            'E_SPI_RATE_LIMITED',
            `Optimizely endpoint rate limit (429) persisted after ${rateLimitRetriesUsed} bounded retries: ${err.message}`,
            adapterId,
          );
        }

        if (err.kind === 'auth_expiry') {
          if (allowSingleAuthRefresh && !authRefreshed && options.refreshToken) {
            authRefreshed = true;
            const refreshed = await options.refreshToken();
            if (refreshed) {
              continue;
            }
          }
          throw createSpiError(
            'E_SPI_AUTH_EXPIRED',
            `Optimizely Bearer token expired and single refresh did not recover: ${err.message}`,
            adapterId,
          );
        }

        if (err.kind === 'partial_chunk') {
          throw createSpiError(
            'E_SPI_PARTIAL_EXPORT_CORRUPT',
            `Optimizely partial export integrity failure: ${err.message}`,
            adapterId,
          );
        }

        if (err.kind === 'cdc_gap') {
          throw createSpiError(
            'E_SPI_CDC_UNAVAILABLE',
            `Optimizely Content Events / Graph Saved cursor gap unrecoverable: ${err.message}`,
            adapterId,
          );
        }

        if (err.kind === 'timeout') {
          throw createSpiError('E_SPI_TIMEOUT', `Optimizely endpoint timed out: ${err.message}`, adapterId);
        }

        throw createSpiError('E_SPI_SOURCE_UNREACHABLE', err.message, adapterId);
      }

      throw err;
    }
  }
}
