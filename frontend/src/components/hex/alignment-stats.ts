/**
 * Numbers derived from one aligned window's `alignment` block.
 *
 * Extracted from `HexAlignmentChip` when `DumpRail` began reporting the same
 * coverage figures: two copies of the identity below would be two chances to
 * get the denominator wrong, and the whole point of the comment on
 * `discardedFraction` is that the tempting one-liner IS wrong.
 */

import type { AlignedWindowAlignment } from "@/api/aligned-window";

/**
 * Return discarded input bytes as a fraction of all input bytes.
 *
 * The number of input bytes equals compared bytes per source times
 * the source count, plus the discarded bytes.
 */
export function discardedFraction(alignment: AlignedWindowAlignment): number {
  const offered = alignment.bytes_compared * alignment.n_sources + alignment.bytes_discarded;
  return offered > 0 ? alignment.bytes_discarded / offered : 0;
}
