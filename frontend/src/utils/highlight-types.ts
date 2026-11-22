/**
 * The hex highlight registry: every RANGE highlight the hex viewer can paint
 * (`hex-store.highlightedRegions`) is described here, once.
 *
 * Three tables, each a `Record` over a closed tuple so tsc forces an entry for
 * every member (the VARIANCE_META / ABSENCE_META pattern):
 *
 * - HIGHLIGHT_META: the closed `type` of a region (its band colour when it has
 *   no `kind`).
 * - HIGHLIGHT_KIND_META: the open `kind` slugs the workbench itself produces
 *   (fixed palette slot + legend label). Any other kind still paints (hashed
 *   slot) and gets its own generic legend entry; it is never folded into its
 *   fallback `type`.
 * - HIGHLIGHT_KIND_FAMILIES: kind prefixes such as `vol3:<plugin>`.
 *
 * Adding a highlight kind = one HIGHLIGHT_KIND_META entry (+ its en label) and
 * a producer that calls `useHexStore.getState().replaceHighlightsOfKind(kind, regions)`.
 * The legend (HexLegend via `buildHighlightLegend`) and the palette
 * (`kindSlot`) read these tables; nothing else needs a hand-written case.
 *
 * Legend order is the tuple order: closed types first, then known kinds, then
 * kind families, then unregistered kinds.
 */

export const HIGHLIGHT_TYPES = [
  "exact-match", "entropy", "change-point", "pattern",
  "structure", "neighborhood", "search", "differential", "constraint", "strings",
] as const;

export type HighlightType = (typeof HIGHLIGHT_TYPES)[number];

/** Legend metadata of one closed highlight type. */
export interface HighlightTypeMeta {
  /** i18n key in the `hex` namespace. */
  labelKey: string;
  /** The legend swatch colour (the same colour the band paints). */
  swatchColor: string;
}

const typeMeta = (type: HighlightType, swatchColor = `var(--md-hl-${type})`): HighlightTypeMeta => ({
  labelKey: `legend.highlight.${type}`,
  swatchColor,
});

export const HIGHLIGHT_META: Record<HighlightType, HighlightTypeMeta> = {
  "exact-match": typeMeta("exact-match"),
  "entropy": typeMeta("entropy"),
  "change-point": typeMeta("change-point"),
  "pattern": typeMeta("pattern"),
  "structure": typeMeta("structure"),
  // Neighborhood regions paint the `nb-*` tints (static / key / dynamic), not a
  // `--md-hl-*` band; the swatch shows the dynamic tint, the most common one.
  "neighborhood": typeMeta("neighborhood", "var(--md-accent-yellow)"),
  "search": typeMeta("search"),
  "differential": typeMeta("differential"),
  "constraint": typeMeta("constraint"),
  "strings": typeMeta("strings"),
};

/** The open `kind` slugs with a fixed palette slot and a legend label. */
export const HIGHLIGHT_KINDS = [
  "key_hit", "yara_hit", "annotation", "plugin_row", "structure_proposal",
  "heap_chunk", "isf_draft", "table_rule",
] as const;

export type KnownHighlightKind = (typeof HIGHLIGHT_KINDS)[number];

/** Legend + palette metadata of one known highlight kind. */
export interface HighlightKindMeta {
  /**
   * Fixed generic palette slot (`--md-hl-kind-<slot>`), so kinds that appear
   * together (a key hit inside a vol3 row, a heap chunk under an annotation)
   * never share a colour.
   */
  slot: number;
  /** i18n key in the `hex` namespace. */
  labelKey: string;
  /** `data-testid` of the legend entry (stable; specs select on it). */
  legendTestId: string;
}

const kindMeta = (kind: KnownHighlightKind, slot: number, legendTestId = `hex-legend-kind-${kind}`) => ({
  slot,
  labelKey: `legend.kind.${kind}`,
  legendTestId,
});

export const HIGHLIGHT_KIND_META: Record<KnownHighlightKind, HighlightKindMeta> = {
  annotation: kindMeta("annotation", 0),
  key_hit: kindMeta("key_hit", 1, "hex-legend-key-hit"),
  plugin_row: kindMeta("plugin_row", 2),
  structure_proposal: kindMeta("structure_proposal", 3),
  heap_chunk: kindMeta("heap_chunk", 4),
  yara_hit: kindMeta("yara_hit", 5, "hex-legend-yara-hit"),
  isf_draft: kindMeta("isf_draft", 6),
  table_rule: kindMeta("table_rule", 7),
};

/** A family of kinds sharing a prefix (`vol3:<plugin>`): one legend entry per member. */
export interface HighlightKindFamily {
  prefix: string;
  /** The known kind whose palette slot every member paints. */
  slotKind: KnownHighlightKind;
  /** i18n key; receives `{ member }` (the kind minus the prefix). */
  labelKey: string;
  /** Members with a label of their own (member -> i18n key). */
  memberLabelKeys: Readonly<Record<string, string>>;
  legendTestId: string;
}

export const HIGHLIGHT_KIND_FAMILIES: readonly HighlightKindFamily[] = [
  {
    prefix: "vol3:",
    slotKind: "plugin_row",
    labelKey: "legend.vol3Rows",
    memberLabelKeys: { query: "legend.vol3Query" },
    legendTestId: "hex-legend-vol3",
  },
];

/** i18n key + test id of a kind that is in no table (it still gets its own entry). */
export const UNREGISTERED_KIND_LABEL_KEY = "legend.kind.other";
export const UNREGISTERED_KIND_TEST_ID = "hex-legend-kind-other";

export const isKnownHighlightKind = (kind: string): kind is KnownHighlightKind =>
  (HIGHLIGHT_KINDS as readonly string[]).includes(kind);

export const kindFamilyOf = (kind: string): HighlightKindFamily | undefined =>
  HIGHLIGHT_KIND_FAMILIES.find((f) => kind.startsWith(f.prefix));

/**
 * Producer-owned highlight layers. Each producer paints and clears ONLY its own
 * layer (`replaceHighlightsOfKind` / `clearHighlightsOfKind`), so running one
 * tool never wipes another tool's highlights. A layer is ownership, not colour:
 * the analysis layer, for one, carries regions of many `type`s.
 */
export const HIGHLIGHT_LAYERS = {
  /** Analysis hits (AnalysisPanel run, session restore). */
  analysis: "analysis",
  strings: "strings",
  /** Hex find box hits. */
  search: "search",
  /** Structure overlay fields + the format navigator's node (they replace each other). */
  structure: "structure",
  neighborhood: "neighborhood",
  /** Pattern architect: static/volatile mask and the auto-export region. */
  architect: "architect",
  keyHits: "key_hit",
  yaraHits: "yara_hit",
} as const;

/** A layer id: a fixed layer or a per-plugin `vol3:<plugin>` layer. */
export type HighlightLayerId =
  | (typeof HIGHLIGHT_LAYERS)[keyof typeof HIGHLIGHT_LAYERS]
  | `vol3:${string}`;

export function secretTypeToHighlight(secretType: string): HighlightType {
  if (secretType.includes("exact_match")) return "exact-match";
  if (secretType.includes("entropy")) return "entropy";
  if (secretType.includes("change_point")) return "change-point";
  if (secretType.includes("pattern")) return "pattern";
  if (secretType.includes("structure")) return "structure";
  if (secretType.includes("regex") || secretType.includes("search")) return "search";
  if (secretType.includes("differential")) return "differential";
  if (secretType.includes("constraint")) return "constraint";
  if (secretType.includes("string")) return "strings";
  return "exact-match";
}
