import { AdapterSpiError, type AdapterSpiErrorCode } from '@objectcore/adapter-spi';
import { ContractError } from '@objectcore/protocol-contracts';
import type { OcCtrDxp004ErrorCode } from '@objectcore/protocol-contracts';

export type GenericWebDxpErrorCode = OcCtrDxp004ErrorCode | AdapterSpiErrorCode;

const RETRYABLE_DXP_ERRORS = new Set<string>([
  'E_SPI_AUTH_EXPIRED',
  'E_SPI_RATE_LIMITED',
  'E_SPI_PARTIAL_EXPORT_CORRUPT',
  'E_SPI_SOURCE_UNREACHABLE',
  'E_SPI_TIMEOUT',
]);

export function createDxpError(
  code: GenericWebDxpErrorCode,
  message: string,
  adapterId?: string,
  retryable?: boolean,
): Error {
  const isRetryable = retryable ?? RETRYABLE_DXP_ERRORS.has(code);
  if (code.startsWith('E_SPI_')) {
    return new AdapterSpiError(
      code as AdapterSpiErrorCode,
      message,
      isRetryable,
      adapterId,
    );
  }
  return new ContractError(code, message, isRetryable);
}
