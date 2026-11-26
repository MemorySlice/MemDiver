/**
 * Read which analysis algorithms can run with the current inputs.
 * The server supplies a reason when an algorithm is unavailable.
 */

import { request } from "./client";

export interface AlgorithmAvailability {
  available: boolean;
  reason: string | null;
}

export interface AlgorithmAvailabilityParams {
  dumpCount: number;
  hasKeylog: boolean;
  hasCandidateKeys: boolean;
  /** Optional input mode. The server accepts it and bases availability on the other inputs. */
  mode?: string | null;
  /**
   * Algorithm names to evaluate. When provided, the response contains an entry
   * for every name (non-gated names default to available); when omitted, only
   * the gated algorithms are returned.
   */
  algorithms?: readonly string[];
}

/**
 * Fetch the ``{algo: {available, reason}}`` availability map for the given
 * input context. Pass ``algorithms`` with the full list the UI renders so the
 * map has an entry for each checkbox.
 */
export async function getAlgorithmAvailability(
  params: AlgorithmAvailabilityParams,
): Promise<{ availability: Record<string, AlgorithmAvailability> }> {
  const qs = new URLSearchParams({
    dump_count: String(params.dumpCount),
    has_keylog: String(params.hasKeylog),
    has_candidate_keys: String(params.hasCandidateKeys),
  });
  if (params.mode) qs.set("mode", params.mode);
  if (params.algorithms) {
    for (const algo of params.algorithms) qs.append("algorithms", algo);
  }
  return request<{ availability: Record<string, AlgorithmAvailability> }>(
    `/api/algorithms/availability?${qs.toString()}`,
  );
}
