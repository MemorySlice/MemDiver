/**
 * Load the first region page when the selected query changes.
 *
 * Both the legend and detail panel share the request key. A view
 * change changes the coordinates of anchor offsets. The Differs
 * query also depends on which bytes the aligned window has loaded.
 */

import { useEffect } from "react";

import { useConsensusStore } from "@/stores/consensus-store";
import { useHexStore } from "@/stores/hex-store";
import { useMultiHexStore } from "@/stores/multi-hex-store";
import {
  DEFAULT_BROWSE_CATEGORY,
  liveRequestKey,
  useVarianceRegionsStore,
} from "@/stores/variance-regions-store";

/**
 * Ensure the region list describes the query the app is currently in.
 *
 * Selects the default category on a cold store — the NON-INVARIANT UNION, the
 * only category that finds a real key whole — and (re)loads page one whenever
 * the request identity changes underneath it.
 */
export function useVarianceRegionsLoader(): void {
  const category = useVarianceRegionsStore((s) => s.category);
  // The whole filter, term for term. Every one of these is a term of
  // `requestKey`, and a term missing HERE is the quiet half of the bug: the
  // guard below would find the stale key equal to the live one, early-return,
  // and leave the PREVIOUS filter's rows on screen under the new controls —
  // plausible rows at the wrong sizes, which no type checker catches.
  const minLength = useVarianceRegionsStore((s) => s.minLength);
  const maxLength = useVarianceRegionsStore((s) => s.maxLength);
  const sort = useVarianceRegionsStore((s) => s.sort);
  // Subscribed, not merely read: when a load ENDS the effect has to look again.
  // A request that was in flight while the view mode changed is accepted by the
  // store (its key matched at send time) and is expressed in the coordinate the
  // viewer has already left, so the re-check on `loading -> false` is what
  // replaces it.
  const loading = useVarianceRegionsStore((s) => s.loading);
  const selectCategory = useVarianceRegionsStore((s) => s.selectCategory);
  const loadMore = useVarianceRegionsStore((s) => s.loadMore);

  // The three live terms of `requestKey` that this store does not own. Read as
  // subscriptions, not through `getState()`, precisely so the effect re-runs
  // when one of them changes.
  const viewMode = useHexStore((s) => s.viewMode);
  const anchorPath = useHexStore((s) => s.dumpPath);
  const consensusId = useConsensusStore((s) => s.consensusId);
  const lastRequest = useMultiHexStore((s) => s.lastRequest);
  /**
   * The `"differs"` term of the key, and the only one that is not a user
   * gesture.
   *
   * That category is derived FROM the loaded window rather than enumerated by
   * the server, so a window that grows is a different query — and without this
   * subscription the effect never re-ran to notice. Clicking "Differs" while
   * the window was still arriving left the list empty permanently.
   *
   * Cheap for every other category: `windowVersion` moves on chunk arrival and
   * eviction, never on a scroll over cached bytes (see its doc), and a
   * server-backed key does not contain it, so the extra effect run is one
   * string comparison that early-returns.
   */
  const windowVersion = useMultiHexStore((s) => s.windowVersion);

  useEffect(() => {
    if (category === null) {
      selectCategory(DEFAULT_BROWSE_CATEGORY);
      return;
    }
    const state = useVarianceRegionsStore.getState();
    // A request is already in flight for SOMETHING; `loadMore` would refuse
    // anyway, and the effect will run again when its answer lands.
    if (state.loading) return;
    // Page one for this exact query is already in the store.
    if (state.requestKey === liveRequestKey(category, minLength, maxLength, sort)) return;
    void loadMore();
  }, [
    category,
    minLength,
    maxLength,
    sort,
    loading,
    selectCategory,
    loadMore,
    viewMode,
    anchorPath,
    consensusId,
    lastRequest,
    windowVersion,
  ]);
}
