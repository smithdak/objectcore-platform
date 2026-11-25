import {
  ContractError,
  type AdapterError,
  type OcCtrSpi001ErrorCode,
  type OcCtrSpi002ErrorCode,
} from '@objectcore/ir-contracts';

export type AdapterSpiErrorCode = OcCtrSpi001ErrorCode | OcCtrSpi002ErrorCode;

const RETRYABLE_SPI_ERRORS = new Set<AdapterSpiErrorCode>([
  'E_SPI_AUTH_EXPIRED',
  'E_SPI_RATE_LIMITED',
  'E_SPI_SOURCE_UNREACHABLE',
  'E_SPI_TIMEOUT',
]);

/** Typed SPI contract error wrapping ContractError with adapter context. */
export class AdapterSpiError extends ContractError {
  override readonly code: AdapterSpiErrorCode;
  readonly adapterId?: string;

  constructor(
    code: AdapterSpiErrorCode,
    message: string,
    retryable = RETRYABLE_SPI_ERRORS.has(code),
    adapterId?: string,
  ) {
    super(code, message, retryable);
    this.name = 'AdapterSpiError';
    this.code = code;
    if (adapterId !== undefined) {
      this.adapterId = adapterId;
    }
  }
}

export function createSpiError(
  code: AdapterSpiErrorCode,
  message: string,
  adapterId?: string,
  retryable?: boolean,
): AdapterSpiError {
  return new AdapterSpiError(code, message, retryable ?? RETRYABLE_SPI_ERRORS.has(code), adapterId);
}

/** Convert an error into a structured OC-CTR-SPI-001 AdapterError telemetry record. */
export function toAdapterError(adapterId: string, err: unknown): AdapterError {
  if (err instanceof AdapterSpiError) {
    return {
      adapter_id: err.adapterId ?? adapterId,
      error_code: err.code,
      retryable: err.retryable,
      message: err.message,
    };
  }
  if (err instanceof ContractError) {
    return {
      adapter_id: adapterId,
      error_code: err.code,
      retryable: err.retryable,
      message: err.message,
    };
  }
  return {
    adapter_id: adapterId,
    error_code: 'E_SPI_CONFORMANCE_FAILED',
    retryable: false,
    message: err instanceof Error ? err.message : String(err),
  };
}
