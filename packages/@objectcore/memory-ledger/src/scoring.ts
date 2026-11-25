/** Default causal-decay half-life (7 days in nanoseconds) when no explicit policy overrides it. */
export const DEFAULT_DECAY_HALF_LIFE_NS = 7 * 86_400 * 1_000_000_000;

/** Fixed-point pin bonus B_pin = 10^12 micros added iff pinned === true (Spec 08 §2.1). */
export const PINNED_SCORE_BONUS_MICROS = 1_000_000_000_000;

const MICROS_SCALE = 1_000_000n;
const PIN_BONUS_BIGINT = 1_000_000_000_000n;

/**
 * Zero-float fixed-point causal-decay retention score (Spec 08 §2.1, INV-MEM-004):
 *
 * score_micros(m, t_eval) =
 *   floor( (causal_utility_bps * 10^6 / 2^floor(dt / H)) * (1 - (5000 * (dt mod H)) / (10000 * H)) )
 *   + B_pin(m)
 *
 * where dt = max(0, t_eval - valid_from_ns), H = decay_half_life_ns, and B_pin = 10^12 iff pinned.
 */
export function computeScoreMicros(params: {
  causalUtilityBps: number;
  pinned: boolean;
  validFromNs: number;
  evalTimeNs: number;
  decayHalfLifeNs: number;
}): number {
  const { causalUtilityBps, pinned, validFromNs, evalTimeNs, decayHalfLifeNs } = params;

  if (!Number.isFinite(decayHalfLifeNs) || decayHalfLifeNs <= 0) {
    throw new Error(`decay_half_life_ns must be positive, got ${String(decayHalfLifeNs)}`);
  }
  if (!Number.isFinite(causalUtilityBps) || causalUtilityBps < 0) {
    throw new Error(`causal_utility_bps must be non-negative, got ${String(causalUtilityBps)}`);
  }

  const utilityBps = BigInt(Math.trunc(causalUtilityBps));
  const deltaT =
    evalTimeNs > validFromNs ? BigInt(Math.trunc(evalTimeNs) - Math.trunc(validFromNs)) : 0n;
  const halfLife = BigInt(Math.trunc(decayHalfLifeNs));

  const k = deltaT / halfLife;
  const rem = deltaT % halfLife;

  let decayed = 0n;
  // Since utilityBps <= 65535 and MICROS_SCALE = 10^6, utilityBps * 10^6 < 2^36; for k >= 64 the floor is 0.
  if (k < 64n) {
    const numerator = utilityBps * MICROS_SCALE * (10_000n * halfLife - 5_000n * rem);
    const denominator = (1n << k) * 10_000n * halfLife;
    decayed = numerator / denominator;
  }

  const total = decayed + (pinned ? PIN_BONUS_BIGINT : 0n);
  return Number(total);
}
