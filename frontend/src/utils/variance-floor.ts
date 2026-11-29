/**
 * Client mirror of the backend's N-scaled default variance floor.
 *
 * ``engine.candidate_pipeline.DEFAULT_FLOOR_BY_N`` is the source of truth;
 * this copy only lets the threshold form PREVIEW what an empty ("auto")
 * floor will resolve to before the run. The run's own report
 * (``thresholds.min_variance`` + ``min_variance_source``) is what the
 * results screen shows afterwards, so a drift here can only mislabel the
 * preview, never the result.
 */

/** ``(N, floor)`` points, linearly interpolated, clamped at both ends. */
export const DEFAULT_FLOOR_BY_N: ReadonlyArray<readonly [number, number]> = [
  [5, 0], [10, 500], [20, 1500], [30, 2000], [40, 2000], [50, 2500],
];

/** The floor an unset ``min_variance`` resolves to for ``numDumps`` dumps. */
export function defaultFloorForN(numDumps: number): number {
  const points = DEFAULT_FLOOR_BY_N;
  if (numDumps <= points[0][0]) return points[0][1];
  for (let i = 1; i < points.length; i += 1) {
    const [n1, f1] = points[i];
    if (numDumps <= n1) {
      const [n0, f0] = points[i - 1];
      return f0 + ((f1 - f0) * (numDumps - n0)) / (n1 - n0);
    }
  }
  return points[points.length - 1][1];
}
