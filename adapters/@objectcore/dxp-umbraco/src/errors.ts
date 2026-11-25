import { ContractError } from '@objectcore/ir-contracts';
import type { ConnectionSpec } from '@objectcore/ir-contracts';
import {
  UmbracoExtractionMode_VARIANTS,
  type OcCtrDxp002ErrorCode,
  type UmbracoAdapterConfig,
  type UmbracoExtractionMode,
} from '@objectcore/protocol-contracts';
import { validateConnectionSpec } from '@objectcore/adapter-spi';

const RETRYABLE_DXP_ERRORS = new Set<OcCtrDxp002ErrorCode>([
  'E_SPI_AUTH_EXPIRED',
  'E_SPI_RATE_LIMITED',
  'E_SPI_TIMEOUT',
  'E_SPI_CDC_UNAVAILABLE',
]);

/** Creates a typed ContractError conforming to OC-CTR-DXP-002 / OC-CTR-SPI-001 error codes. */
export function createUmbracoError(
  code: OcCtrDxp002ErrorCode,
  message: string,
  retryable = RETRYABLE_DXP_ERRORS.has(code),
): ContractError {
  return new ContractError(code, message, retryable);
}

const SUPPORTED_SCHEMES_BY_MODE: Record<UmbracoExtractionMode, readonly string[]> = {
  MANAGEMENT_AND_DELIVERY_API: ['https:', 'http:'],
  USYNC_EXPORT_SNAPSHOT: ['https:', 'http:', 'file:', 'usync:', 's3:', 'cas:'],
  READONLY_SQL_REPLICA: ['postgres:', 'postgresql:', 'sqlserver:', 'mssql:', 'sqlite:', 'https:', 'http:'],
};

/** Validates UmbracoAdapterConfig against OC-CTR-DXP-002 & S11 zero-privilege ConnectionSpec bounds. */
export function validateUmbracoConfig(config: UmbracoAdapterConfig): void {
  if (!config || typeof config !== 'object') {
    throw createUmbracoError('E_DXP_CONFIG_INVALID', 'UmbracoAdapterConfig must be a valid object.');
  }
  if (
    typeof config.extraction_mode !== 'string' ||
    !(UmbracoExtractionMode_VARIANTS as readonly string[]).includes(config.extraction_mode)
  ) {
    throw createUmbracoError(
      'E_DXP_CONFIG_INVALID',
      `Unsupported Umbraco extraction_mode "${String(config.extraction_mode)}".`,
    );
  }
  if (typeof config.include_unpublished_drafts !== 'boolean') {
    throw createUmbracoError(
      'E_DXP_CONFIG_INVALID',
      'UmbracoAdapterConfig.include_unpublished_drafts must be a boolean.',
    );
  }
  if (typeof config.preserve_block_grid_areas !== 'boolean') {
    throw createUmbracoError(
      'E_DXP_CONFIG_INVALID',
      'UmbracoAdapterConfig.preserve_block_grid_areas must be a boolean.',
    );
  }

  validateConnectionSpec(config.connection);
  validateEndpointForMode(config.connection, config.extraction_mode);
}

/** Validates base_endpoint protocol compatibility for the configured Umbraco extraction mode. */
export function validateEndpointForMode(
  conn: ConnectionSpec,
  mode: UmbracoExtractionMode,
): void {
  let parsed: URL;
  try {
    parsed = new URL(conn.base_endpoint);
  } catch {
    throw createUmbracoError(
      'E_DXP_ENDPOINT_UNSUPPORTED',
      `Invalid Umbraco base_endpoint URL "${conn.base_endpoint}".`,
    );
  }
  const allowedSchemes = SUPPORTED_SCHEMES_BY_MODE[mode];
  if (!allowedSchemes.includes(parsed.protocol)) {
    throw createUmbracoError(
      'E_DXP_ENDPOINT_UNSUPPORTED',
      `Endpoint protocol "${parsed.protocol}" is unsupported for Umbraco extraction_mode "${mode}".`,
    );
  }
}

/**
 * Executes a read-only transport operation with bounded degradation:
 * - Rate limit (429 / E_SPI_RATE_LIMITED): bounded retries up to maxRetries, then throws E_SPI_RATE_LIMITED.
 * - Auth expiry (401 / E_SPI_AUTH_EXPIRED): attempts single OAuth2/API-key refresh, then throws E_SPI_AUTH_EXPIRED.
 */
export async function executeWithBoundedDegradation<T>(
  operation: () => Promise<T> | T,
  options: {
    maxRateLimitRetries: number;
    refreshAuth?: () => Promise<boolean> | boolean;
  },
): Promise<T> {
  let rateRetries = 0;
  let authRefreshed = false;

  while (true) {
    try {
      return await operation();
    } catch (err) {
      const code = err instanceof ContractError ? err.code : undefined;

      if (code === 'E_SPI_RATE_LIMITED') {
        if (rateRetries < options.maxRateLimitRetries) {
          rateRetries++;
          continue;
        }
        throw createUmbracoError(
          'E_SPI_RATE_LIMITED',
          `Umbraco endpoint rate limit budget exhausted after ${rateRetries} bounded backoff retries.`,
          true,
        );
      }

      if (code === 'E_SPI_AUTH_EXPIRED') {
        if (!authRefreshed && options.refreshAuth) {
          authRefreshed = true;
          const refreshed = await options.refreshAuth();
          if (refreshed) {
            continue;
          }
        }
        throw createUmbracoError(
          'E_SPI_AUTH_EXPIRED',
          'Umbraco read-only auth credential expired and single token refresh failed.',
          true,
        );
      }

      throw err;
    }
  }
}
