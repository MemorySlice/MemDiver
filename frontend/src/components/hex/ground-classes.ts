/**
 * Cell classes whose CSS rules set the background fill. Selection and
 * search marks can use outlines so the fill remains visible.
 */
export const GROUND_CLASSES: ReadonlySet<string> = new Set([
  // Highlight bands (`highlightClass()` in ./highlight-utils).
  "highlight-exact-match",
  "highlight-entropy",
  "highlight-change-point",
  "highlight-pattern",
  "highlight-structure",
  "highlight-search",
  "highlight-differential",
  "highlight-constraint",
  "highlight-strings",
  // Generic-kind bands (`regionHighlightClass()`, 8 hashed palette slots).
  "highlight-kind-0",
  "highlight-kind-1",
  "highlight-kind-2",
  "highlight-kind-3",
  "highlight-kind-4",
  "highlight-kind-5",
  "highlight-kind-6",
  "highlight-kind-7",
  // Structure field colour cycling.
  "field-color-0",
  "field-color-1",
  "field-color-2",
  "field-color-3",
  "field-color-4",
  "field-color-5",
  "field-color-6",
  "field-color-7",
  // Neighborhood overlay field semantics.
  "nb-static",
  "nb-key",
  "nb-dynamic",
  // MSL page-state tints (the byte IS there; the backend zero-filled it).
  "page-failed",
  "page-unmapped",
  "page-not-resident",
  // Consensus classes — only INVARIANT carries a tint; the other three are
  // text colour alone.
  "consensus-invariant",
  // The distinct-value ramp.
  "variant-1",
  "variant-2",
  "variant-3",
  "variant-4",
  "variant-5",
  // Absence: two hatches and a flat load-failure tint.
  "byte-gap",
  "byte-absent",
  "byte-error",
  // Heap role layer (`HEAP_ROLE_CLASS` in @/utils/heap-roles). The chunk-start
  // tick (`heap-chunk-start`) is a box-shadow and is deliberately NOT here.
  "heap-header",
  "heap-user",
  "heap-freelink",
  "heap-free",
  "heap-meta",
  "heap-top",
  "heap-slack",
  // Consensus-only: the overlay's Heap render mode paints it where the
  // aligned dumps disagree on the role (`HEAP_MIXED_CLASS`).
  "heap-mixed",
]);

/** The mark a selected cell carries; also the class `hex.css` keys on. */
export const SELECTED_CLASS = "selected";

/** The mark a search hit carries. It is itself a ground — see `markRings`. */
export const SEARCH_CLASS = "highlight-search";

/** Appended when a selection needs its outline because the ground is taken. */
export const SELECTION_RING = "selection-ring";

/** Appended when a search hit needs its outline for the same reason. */
export const SEARCH_RING = "search-ring";

/**
 * Add outline classes to preserve marks on tinted cells.
 *
 * Add a selection outline whenever a background class is present.
 * Add a search outline when the search class is present with another
 * background class. If both outlines apply, selection takes precedence.
 */
export function markRings(classes: string[]): void {
  let grounds = 0;
  let selected = false;
  let searchHit = false;

  for (const cls of classes) {
    if (GROUND_CLASSES.has(cls)) grounds++;
    if (cls === SELECTED_CLASS) selected = true;
    else if (cls === SEARCH_CLASS) searchHit = true;
  }

  if (grounds === 0) return;
  if (searchHit && grounds > 1) classes.push(SEARCH_RING);
  if (selected) classes.push(SELECTION_RING);
}
