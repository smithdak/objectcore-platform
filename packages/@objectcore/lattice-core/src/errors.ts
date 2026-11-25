import { ContractError, type DiamondConflictDetail, type OcCtrGraph002ErrorCode } from '@objectcore/graph-contracts';

export type LatticeErrorCode = OcCtrGraph002ErrorCode | 'E_GRAPH_INVALID_TEMPORAL_COORD';

/**
 * Typed error emitted by the 4D BRLC lattice engine with optional DiamondConflictDetail.
 */
export class LatticeError extends ContractError {
  readonly detail?: DiamondConflictDetail;

  constructor(code: LatticeErrorCode, message: string, detail?: DiamondConflictDetail) {
    super(code, message, false);
    this.name = 'LatticeError';
    this.detail = detail;
  }
}

export function throwLatticeError(
  code: LatticeErrorCode,
  message: string,
  detail?: DiamondConflictDetail
): never {
  throw new LatticeError(code, message, detail);
}
