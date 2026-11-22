import type { HighlightRegion } from "@/stores/hex-store";
import {
  HIGHLIGHT_KIND_FAMILIES, HIGHLIGHT_KIND_META, HIGHLIGHT_KINDS, HIGHLIGHT_META, HIGHLIGHT_TYPES,
  UNREGISTERED_KIND_LABEL_KEY, UNREGISTERED_KIND_TEST_ID, isKnownHighlightKind, kindFamilyOf,
} from "@/utils/highlight-types";
import { kindSlot } from "./highlight-utils";

/** One row of the range-highlight legend, read entirely from the highlight registry. */
export interface HighlightLegendEntry {
  /** Stable React key: the region's `kind`, else its `type`. */
  id: string;
  /** i18n key in the `hex` namespace. */
  labelKey: string;
  labelParams?: Record<string, string>;
  /** Swatch class (`highlight-<type>` / `highlight-kind-<slot>`) and its colour. */
  swatchClass: string;
  swatchColor: string;
  testId: string;
  count: number;
}

type EntryShape = Omit<HighlightLegendEntry, "count"> & { rank: number };

const TYPE_BASE = 0;
const KIND_BASE = 1_000;
const FAMILY_BASE = 2_000;
const UNREGISTERED_RANK = 3_000;

function kindSwatch(kind: string): Pick<EntryShape, "swatchClass" | "swatchColor"> {
  const slot = kindSlot(kind);
  return { swatchClass: `highlight-kind-${slot}`, swatchColor: `var(--md-hl-kind-${slot})` };
}

function kindEntry(kind: string): EntryShape {
  if (isKnownHighlightKind(kind)) {
    const meta = HIGHLIGHT_KIND_META[kind];
    return { id: kind, labelKey: meta.labelKey, testId: meta.legendTestId,
      rank: KIND_BASE + HIGHLIGHT_KINDS.indexOf(kind), ...kindSwatch(kind) };
  }
  const family = kindFamilyOf(kind);
  if (family) {
    const member = kind.slice(family.prefix.length);
    const ownKey = family.memberLabelKeys[member];
    return { id: kind, labelKey: ownKey ?? family.labelKey, testId: family.legendTestId,
      ...(ownKey ? {} : { labelParams: { member } }),
      rank: FAMILY_BASE + HIGHLIGHT_KIND_FAMILIES.indexOf(family), ...kindSwatch(kind) };
  }
  // Not in the registry: shown as itself, never folded into its fallback `type`.
  return { id: kind, labelKey: UNREGISTERED_KIND_LABEL_KEY, labelParams: { kind },
    testId: UNREGISTERED_KIND_TEST_ID, rank: UNREGISTERED_RANK, ...kindSwatch(kind) };
}

/** The legend entry a region counts under: its `kind` when set, else its closed `type`. */
function legendEntryOf(region: HighlightRegion): EntryShape {
  if (region.kind) return kindEntry(region.kind);
  const meta = HIGHLIGHT_META[region.type] as (typeof HIGHLIGHT_META)[keyof typeof HIGHLIGHT_META] | undefined;
  // A type outside the registry (stale persisted data): its own entry, like an unregistered kind.
  if (!meta) return kindEntry(String(region.type));
  return { id: region.type, labelKey: meta.labelKey, testId: `hex-legend-type-${region.type}`,
    swatchClass: `highlight-${region.type}`, swatchColor: meta.swatchColor,
    rank: TYPE_BASE + HIGHLIGHT_TYPES.indexOf(region.type) };
}

/** Legend rows for `regions`: one per distinct type/kind, counted, in registry order. */
export function buildHighlightLegend(regions: readonly HighlightRegion[]): HighlightLegendEntry[] {
  const entries = new Map<string, HighlightLegendEntry>();
  const ranks = new Map<string, number>();
  for (const region of regions) {
    const key = region.kind ?? region.type;
    const seen = entries.get(key);
    if (seen) { seen.count += 1; continue; }
    const { rank, ...shape } = legendEntryOf(region);
    entries.set(key, { ...shape, count: 1 });
    ranks.set(key, rank);
  }
  const rankOf = (e: HighlightLegendEntry) => ranks.get(e.id) ?? UNREGISTERED_RANK;
  return [...entries.values()].sort((a, b) => rankOf(a) - rankOf(b) || a.id.localeCompare(b.id));
}
