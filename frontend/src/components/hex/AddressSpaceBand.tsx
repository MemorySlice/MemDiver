import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { REGION_BAND_COLORS } from "@/components/import/region-categories";
import { previewImport } from "@/api/client";
import type { RegionCategory, RegionInfo } from "@/api/types";
import { useImageViewFacts, viewFactsOf } from "@/hooks/useImageViewFacts";
import { useDumpStore } from "@/stores/dump-store";
import { useHexStore } from "@/stores/hex-store";
import { formatBytes } from "@/utils/format-bytes";
import { regionsForView } from "./highlight-utils";

type Kind = RegionCategory | "data" | "uncaptured" | "unmapped" | "vmalloc" | "direct_map" | "vmemmap" | "vdso_vvar";

function mappingKind(mapping: RegionInfo, viewKind: "kernel" | "process" | "physical" | "image" | undefined): Kind {
  const name = mapping.name?.toLowerCase();
  if (viewKind === "kernel") {
    if (name === "[vmalloc]") return "vmalloc";
    if (name === "[direct map]") return "direct_map";
    if (name === "[vmemmap]") return "vmemmap";
  }
  if (viewKind === "process" && (name === "[vdso]" || name === "[vvar]")) return "vdso_vvar";
  if (viewKind === "process" && mapping.category === "mapped_file" && mapping.is_writable) return "image_data";
  return mapping.category;
}
type Range = { start: number; end: number; kind: Kind; name?: string };
const PALETTE: Record<Kind, string> = {
  ...REGION_BAND_COLORS,
  data: "var(--md-band-direct)",
  vmalloc: "var(--md-band-anonymous)",
  direct_map: "var(--md-band-direct)",
  vmemmap: "var(--md-band-metadata)",
  vdso_vvar: "var(--md-band-metadata)",
  uncaptured: "var(--md-band-absent)",
  unmapped: "var(--md-band-gap)",
};

const LEGEND_ORDER: readonly Kind[] = [
  "image_code", "mapped_file", "image_data", "vmalloc", "direct_map", "vmemmap",
  "heap", "shared", "runtime", "stack", "vdso_vvar", "data",
  "unclassified", "uncaptured", "unmapped",
];
const GAP_HATCH = "repeating-linear-gradient(90deg, transparent 0 2px, var(--md-bg-primary) 2px 4px)";
const MARK_COLORS = {
  search: "var(--md-search-hit)",
  bookmarks: "var(--md-accent-blue)",
  vol3: "var(--md-accent-cyan)",
};

function LegendMark({ color }: { color: string }) {
  return <span aria-hidden="true" className="h-2.5 w-0.5 shrink-0" style={{ backgroundColor: color }} />;
}

function binOffsets(offsets: readonly number[], indexForOffset: (offset: number) => number | null) {
  const bins = new Uint32Array(160);
  for (const offset of offsets) {
    const pct = indexForOffset(offset);
    if (pct !== null) bins[Math.min(bins.length - 1, Math.floor(pct * bins.length))]++;
  }
  return bins;
}

/** The navigator always emits offsets in the byte view currently on screen. */
export function AddressSpaceBand({ dumpPath, size, first, end }: {
  dumpPath: string; size: number; first: number; end: number;
}) {
  const { t } = useTranslation("hex");
  const { t: regionText } = useTranslation("import");
  const view = useHexStore((s) => s.viewMode);
  const views = useHexStore((s) => s.availableViews);
  const activePath = useHexStore((s) => s.dumpPath);
  const vaBase = useHexStore((s) => s.vaSpanStart);
  const intervals = useHexStore((s) => s.pageStateIntervals);
  const cursor = useHexStore((s) => s.cursorOffset);
  const hits = useHexStore((s) => s.searchOffsets);
  const bookmarks = useHexStore((s) => s.bookmarks);
  const highlights = useHexStore((s) => s.highlightedRegions);
  const jump = useHexStore((s) => s.scrollToOffset);
  const image = useImageViewFacts(dumpPath.toLowerCase().endsWith(".mdview") ? dumpPath : "");
  const facts = viewFactsOf(image);
  const msl = dumpPath.toLowerCase().endsWith(".msl");
  const mslPath = msl && view !== "raw" && activePath === dumpPath ? dumpPath : "";
  const key = useDumpStore((s) => s.dumps.find((dump) => dump.path === mslPath)?.keyMaterial);
  const [mslMetadata, setMslMetadata] = useState<{ path: string; key: typeof key; regions: RegionInfo[] }>();
  useEffect(() => {
    if (!mslPath) return;
    let active = true;
    void previewImport(mslPath, undefined, undefined, key).then((preview) => {
      if (active) setMslMetadata({ path: mslPath, key, regions: preview.regions });
    }).catch(() => {});
    return () => { active = false; };
  }, [mslPath, key]);
  const regionMetadata = image.status === "ready" ? image.preview.regions
    : mslMetadata?.path === mslPath && mslMetadata.key === key ? mslMetadata.regions : undefined;
  const packedIntervals = useMemo(() => intervals
    .flatMap(({ vasOffset, va, end }) => vasOffset === undefined ? [] : [{ start: vasOffset, va, end: vasOffset + (end - va) }])
    .sort((a, b) => a.start - b.start), [intervals]);
  const [mapped, setMapped] = useState(true);
  const [zoom, setZoom] = useState(1);
  const [showSearch, setShowSearch] = useState(true);
  const [showBookmarks, setShowBookmarks] = useState(true);
  const [showVol3, setShowVol3] = useState(true);
  const [pointedStart, setPointedStart] = useState<number | null>(null);

  const ranges = useMemo<Range[]>(() => {
    if (activePath !== dumpPath || view === "raw" || !intervals.length) {
      return [{ start: 0, end: size, kind: "data" }] satisfies Range[];
    }
    const mappings = [...(regionMetadata ?? [])].sort((a, b) => a.base_addr - b.base_addr);
    let mappingIndex = 0;
    const result: Range[] = [];
    const append = (range: Range) => {
      const previous = result.at(-1);
      if (previous?.end === range.start && previous.kind === range.kind && previous.name === range.name) {
        previous.end = range.end;
      } else {
        result.push(range);
      }
    };
    let last = 0;
    for (const interval of intervals) {
      if (view === "vas" && (interval.state !== "CAPTURED" || interval.vasOffset === undefined)) continue;
      const vaStart = interval.va - vaBase;
      const start = view === "va" ? Math.max(last, vaStart) : vaStart;
      const end = view === "va" ? Math.min(size, interval.end - vaBase) : interval.end - vaBase;
      if (start >= end) continue;
      if (view === "va" && start > last) append({ start: last, end: start, kind: "unmapped" });
      let at = start;
      while (at < end) {
        let mapping = mappings[mappingIndex];
        while (mapping && mapping.base_addr + mapping.size - vaBase <= at) {
          mapping = mappings[++mappingIndex];
        }
        const mappedHere = mapping && mapping.base_addr - vaBase <= at;
        const boundary = mappedHere
          ? mapping.base_addr + mapping.size - vaBase
          : (mapping ? mapping.base_addr - vaBase : end);
        const next = Math.min(end, boundary);
        const kind = interval.state === "UNMAPPED" ? "unmapped"
          : interval.state === "FAILED" || interval.state === "NOT_RESIDENT" ? "uncaptured"
          : mappedHere ? mappingKind(mapping, facts?.kind) : "data";
        const delta = view === "vas" ? interval.vasOffset! - vaStart : 0;
        append({ start: at + delta, end: next + delta, kind, name: mappedHere ? mapping.name ?? undefined : undefined });
        at = next;
      }
      last = end;
    }
    if (view === "va") {
      if (last < size) append({ start: last, end: size, kind: "unmapped" });
      return result;
    }
    if (!result.length) return [{ start: 0, end: size, kind: "data" }];
    result.sort((a, b) => a.start - b.start);
    const flat: Range[] = [];
    for (const item of result) {
      const offset = flat.at(-1)?.end ?? 0;
      if (item.start > offset) flat.push({ start: offset, end: Math.min(size, item.start), kind: "data" });
      if (item.end > offset && item.start < size) flat.push({ ...item, start: Math.max(item.start, offset), end: Math.min(size, item.end) });
      if ((flat.at(-1)?.end ?? 0) >= size) break;
    }
    const covered = flat.at(-1)?.end ?? 0;
    if (covered < size) flat.push({ start: covered, end: size, kind: "data" });
    return flat;
  }, [activePath, dumpPath, intervals, regionMetadata, size, vaBase, view, facts?.kind]);

  const { positioned, total, mappedBytes, gaps, canCollapse } = useMemo(() => {
    const present = ranges.filter((r) => r.kind !== "unmapped");
    const mappedBytes = present.reduce((sum, r) => sum + r.end - r.start, 0);
    const gaps = ranges.length - present.length;
    const canCollapse = gaps > 0 && mappedBytes > 0;
    const gapWidth = Math.max(1, (mappedBytes * 0.04) / Math.max(1, gaps));
    let total = 0;
    const positioned = ranges.map((range) => {
      const start = total;
      total += mapped && canCollapse && range.kind === "unmapped" ? gapWidth : range.end - range.start;
      return { range, start, end: total };
    });
    return { positioned, total, mappedBytes, gaps, canCollapse };
  }, [mapped, ranges]);

  const positionOf = useMemo(() => (offset: number) => {
    if (offset < 0 || offset >= size || total <= 0) return null;
    let lo = 0;
    let hi = positioned.length;
    while (lo < hi) {
      const middle = (lo + hi) >>> 1;
      if (positioned[middle].range.end <= offset) lo = middle + 1;
      else hi = middle;
    }
    const entry = positioned[lo];
    if (!entry) return null;
    return (entry.start + (offset - entry.range.start) * (entry.end - entry.start) / (entry.range.end - entry.range.start)) / total;
  }, [positioned, size, total]);

  const search = useMemo(() => binOffsets(hits, positionOf), [hits, positionOf]);
  const pinned = useMemo(() => binOffsets(bookmarks.filter((b) => !b.view || b.view === view).map((b) => b.offset), positionOf),
    [bookmarks, view, positionOf]);
  const vol3 = useMemo(() => binOffsets(regionsForView(highlights, view, views, dumpPath)
    .filter((h) => h.kind?.startsWith("vol3:")).map((h) => h.offset), positionOf),
  [dumpPath, highlights, positionOf, view, views]);

  const kindLabel = (kind: Kind) => {
    switch (kind) {
      case "data": return t("addressBand.data");
      case "unmapped": return t(mapped && canCollapse ? "addressBand.collapsed" : "addressBand.unmapped");
      case "uncaptured": return t(facts?.kind === "process" ? "addressBand.uncapturedProcess" : "addressBand.uncaptured");
      case "image_code": return t("addressBand.code");
      case "image_data": return t(msl ? "addressBand.moduleData" : "addressBand.writable");
      case "mapped_file": return t(msl ? "addressBand.mappedFiles" : "addressBand.readOnly");
      case "vmalloc": return t("addressBand.vmalloc");
      case "direct_map": return t("addressBand.directMap");
      case "vmemmap": return t("addressBand.vmemmap");
      case "vdso_vvar": return t("addressBand.vdsoVvar");
      case "shared": return facts?.kind === "process" ? t("addressBand.anonymous") : regionText("category.shared.label");
      default: return regionText(`category.${kind}.label`);
    }
  };
  const title = facts?.kind === "kernel" ? t("addressBand.kernel")
    : facts?.kind === "process" ? t("addressBand.process", { pid: facts.pid }) : t("addressBand.title");
  if (size <= 0 || total <= 0) return null;

  const navigate = (offset: number) => {
    const target = Math.min(size - 1, Math.max(0, Math.floor(offset)));
    jump(target);
  };
  const cursorAt = positionOf(cursor ?? first);
  const viewportStart = positionOf(first);
  const viewportEnd = positionOf(Math.min(size - 1, end));
  const frameStart = Math.min(1 - 1 / zoom, Math.max(0, (cursorAt ?? 0) - 0.5 / zoom));
  const x = (position: number) => (position - frameStart) * zoom * 100;
  const address = (offset: number) => {
    if (view === "va") return `0x${(BigInt(vaBase) + BigInt(offset)).toString(16)}`;
    if (view === "vas") {
      let lo = 0;
      let hi = packedIntervals.length;
      while (lo < hi) {
        const middle = (lo + hi) >>> 1;
        if (packedIntervals[middle].end <= offset) lo = middle + 1;
        else hi = middle;
      }
      const interval = packedIntervals[lo];
      if (interval && interval.start <= offset) {
        return `0x${(BigInt(interval.va) + BigInt(offset - interval.start)).toString(16)}`;
      }
    }
    return `0x${offset.toString(16)}`;
  };
  const renderMarks = (bins: Uint32Array, ink: string, top: number) => Array.from(bins, (count, index) => (
    count > 0 && <span aria-hidden="true" key={index} className="absolute pointer-events-none"
      style={{ left: `${x(index / bins.length)}%`, top, width: top === 0 ? `${zoom * 100 / bins.length}%` : 2,
        height: top === 0 ? Math.min(10, count + 2) : 6, backgroundColor: ink, opacity: Math.min(1, 0.4 + count * 0.1) }} />
  ));

  const cursorRange = ranges.find((range) => range.start <= (cursor ?? first) && range.end > (cursor ?? first));
  const compact = view === "raw" || msl;
  const presentKinds = new Set(ranges.map(({ kind }) => kind));
  const hasBookmarks = pinned.some((count) => count > 0);
  const hasVol3 = vol3.some((count) => count > 0);
  const showMarkControls = view !== "raw" || hits.length > 0 || hasBookmarks || hasVol3;
  const pointedRange = positioned.find(({ range }) => range.start === pointedStart);
  const pointedHits = pointedRange ? hits.filter((offset) =>
    pointedRange.range.start <= offset && offset < pointedRange.range.end).length : 0;

  return (
    <section aria-label={title} data-testid="address-space-band"
      className="relative shrink-0 border-b border-[var(--md-border)] px-3 py-1.5 space-y-1 text-xs md-bg-secondary">
      <header className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h3 className="font-semibold">{title}</h3>
        {cursorRange && <span className="font-mono md-text-secondary">{t("addressBand.cursor", {
          address: address(cursor ?? first), region: cursorRange.name ?? kindLabel(cursorRange.kind),
        })}</span>}
        {view === "va" && <span className="md-text-muted">
          {t("addressBand.mappedBytes", { bytes: formatBytes(mappedBytes) })}
          {gaps > 0 && ` · ${t("addressBand.gaps", { count: gaps, bytes: formatBytes(size - mappedBytes) })}`}
        </span>}
        {canCollapse && <div className="ml-auto inline-flex rounded border border-[var(--md-border)]" role="group" aria-label={t("addressBand.scale")}>
          <button type="button" aria-pressed={mapped} className="px-2 py-0.5 aria-pressed:bg-[var(--md-bg-hover)]" onClick={() => setMapped(true)}>{t("addressBand.mapped")}</button>
          <button type="button" aria-pressed={!mapped} className="px-2 py-0.5 aria-pressed:bg-[var(--md-bg-hover)]" onClick={() => setMapped(false)}>{t("addressBand.linear")}</button>
        </div>}
        <div className={`inline-flex rounded border border-[var(--md-border)] ${canCollapse ? "" : "ml-auto"}`} role="group" aria-label={t("addressBand.zoom")}>
          <button type="button" className="px-2 py-0.5 disabled:opacity-50" aria-label={t("addressBand.zoomOut")} disabled={zoom <= 1} onClick={() => setZoom(zoom / 2)}>−</button>
          <button type="button" className="px-2 py-0.5 disabled:opacity-50" aria-label={t("addressBand.zoomIn")} disabled={zoom >= 16} onClick={() => setZoom(zoom * 2)}>+</button>
          <button type="button" className="px-2 py-0.5" onClick={() => setZoom(1)}>{t("addressBand.fit")}</button>
        </div>
      </header>
      <button type="button" aria-label={t("addressBand.jump")} className={`relative block w-full overflow-hidden md-bg-primary ${compact ? "h-7" : "h-9"}`}
        onPointerLeave={() => setPointedStart(null)}
        onClick={(event) => {
          if (event.detail === 0) {
            navigate(cursor ?? first);
            return;
          }
          const box = event.currentTarget.getBoundingClientRect();
          const index = (frameStart + (event.clientX - box.left) / box.width / zoom) * total;
          const match = positioned.find((part) => index < part.end) ?? positioned.at(-1);
          if (match) navigate(match.range.start + (index - match.start) * (match.range.end - match.range.start) / (match.end - match.start));
        }}
        onKeyDown={(event) => {
          if (event.key === "Home" || event.key === "End" || event.key === "ArrowLeft" || event.key === "ArrowRight") {
            event.preventDefault();
            event.stopPropagation();
            navigate(event.key === "Home" ? 0 : event.key === "End" ? size - 1
              : (cursor ?? first) + (event.key === "ArrowLeft" ? -1 : 1) * Math.max(16, Math.floor(size / 160)));
          }
        }}>
        {positioned.map(({ range, start, end }) => (
          <span key={range.start} className={`absolute border-r border-[var(--md-bg-secondary)] ${compact ? "top-2 h-3.5" : "top-[10px] h-[18px]"}`}
            data-testid="address-band-range" aria-hidden="true"
            onPointerEnter={() => setPointedStart(range.start)}
            style={{ left: `${x(start / total)}%`, width: `${(end - start) / total * 100 * zoom}%`, backgroundColor: PALETTE[range.kind],
              backgroundImage: range.kind === "unmapped" ? GAP_HATCH : undefined }} />
        ))}
        {showSearch && renderMarks(search, MARK_COLORS.search, 0)}
        {showBookmarks && renderMarks(pinned, MARK_COLORS.bookmarks, compact ? 22 : 29)}
        {showVol3 && renderMarks(vol3, MARK_COLORS.vol3, compact ? 22 : 29)}
        {viewportStart !== null && viewportEnd !== null && <span aria-hidden="true"
          className="absolute pointer-events-none inset-y-0 border-x border-[var(--md-text-primary)] bg-[color-mix(in_srgb,var(--md-text-primary)_18%,transparent)]"
          style={{ left: `${x(viewportStart)}%`, width: `max(2px, ${(viewportEnd - viewportStart) * 100 * zoom}%)` }} />}
        {cursorAt !== null && <span aria-hidden="true" className="absolute pointer-events-none inset-y-0 w-0.5 bg-[var(--md-text-primary)]"
          style={{ left: `${x(cursorAt)}%`, transform: "translateX(-50%)" }} />}
      </button>
      {pointedRange && <div role="tooltip"
        className="pointer-events-none absolute z-10 bottom-1 w-max max-w-[calc(100%-1.5rem)] rounded-md bg-[var(--md-bg-inverse)] px-2 py-1 text-[var(--md-text-inverse)] shadow-lg"
        style={{ left: `clamp(0.75rem, ${x(pointedRange.start)}%, max(0.75rem, calc(100% - 14rem)))` }}>
        <p className="flex items-center gap-1.5 font-semibold">
          <span aria-hidden="true" className="size-2.5 shrink-0 rounded-sm" style={{ background: PALETTE[pointedRange.range.kind] }} />
          {pointedRange.range.name ?? kindLabel(pointedRange.range.kind)}
          {pointedRange.range.name && ` · ${kindLabel(pointedRange.range.kind)}`}
        </p>
        <p className="break-all font-mono">{address(pointedRange.range.start)}–{address(pointedRange.range.end - 1)}</p>
        <p>
          {formatBytes(pointedRange.range.end - pointedRange.range.start)}
          {pointedHits > 0 && ` · ${t("addressBand.search", { count: pointedHits })}`}
        </p>
        <p>{t("addressBand.clickToJump")}</p>
      </div>}
      <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 md-text-secondary">
        {LEGEND_ORDER.filter((kind) => presentKinds.has(kind)).map((kind) => <span key={kind}
          className="inline-flex items-center gap-[5px] whitespace-nowrap">
          <span aria-hidden="true" className="h-2.5 w-3 shrink-0 ring-1 ring-inset ring-[var(--md-border)]"
            style={{ backgroundColor: PALETTE[kind], backgroundImage: kind === "unmapped" ? GAP_HATCH : undefined }} />
          {kindLabel(kind)}
        </span>)}
        {showMarkControls && <span aria-hidden="true" className="h-3.5 w-px bg-[var(--md-border)]" />}
        {hits.length > 0 && <label className="inline-flex items-center gap-[5px] whitespace-nowrap">
          <input type="checkbox" checked={showSearch} onChange={(event) => setShowSearch(event.target.checked)} />
          <LegendMark color={MARK_COLORS.search} />
          {t("addressBand.search", { count: hits.length })}
        </label>}
        {(view !== "raw" || hasBookmarks) && <label className="inline-flex items-center gap-[5px] whitespace-nowrap">
          <input type="checkbox" checked={showBookmarks} onChange={(event) => setShowBookmarks(event.target.checked)} />
          <LegendMark color={MARK_COLORS.bookmarks} />
          {t("addressBand.bookmarks")}
        </label>}
        {(view !== "raw" || hasVol3) && <label className="inline-flex items-center gap-[5px] whitespace-nowrap">
          <input type="checkbox" checked={showVol3} onChange={(event) => setShowVol3(event.target.checked)} />
          <LegendMark color={MARK_COLORS.vol3} />
          {t("addressBand.vol3Rows")}
        </label>}
      </div>
    </section>
  );
}
