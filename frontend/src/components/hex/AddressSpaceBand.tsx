import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import type { RegionCategory } from "@/api/types";
import { useImageViewFacts, viewFactsOf } from "@/hooks/useImageViewFacts";
import { useHexStore } from "@/stores/hex-store";
import { formatBytes } from "@/utils/format-bytes";
import { regionsForView } from "./highlight-utils";

type Kind = RegionCategory | "data" | "uncaptured" | "unmapped";
type Range = { start: number; end: number; kind: Kind; name?: string };
const PALETTE: Record<Kind, string> = {
  heap: "var(--md-accent-orange)",
  stack: "var(--md-accent-purple)",
  image_code: "var(--md-accent-blue)",
  image_data: "var(--md-accent-green)",
  mapped_file: "var(--md-accent-cyan)",
  shared: "var(--md-hl-kind-5)",
  unclassified: "var(--md-hl-kind-7)",
  runtime: "var(--md-accent-red)",
  data: "var(--md-accent-blue)",
  uncaptured: "var(--md-hl-kind-7)",
  unmapped: "var(--md-border)",
};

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
  const preview = image.status === "ready" ? image.preview : null;
  const [mapped, setMapped] = useState(true);
  const [zoom, setZoom] = useState(1);
  const [showSearch, setShowSearch] = useState(true);
  const [showBookmarks, setShowBookmarks] = useState(true);
  const [showVol3, setShowVol3] = useState(true);

  const ranges = useMemo<Range[]>(() => {
    if (activePath !== dumpPath || view === "raw" || !intervals.length) {
      return [{ start: 0, end: size, kind: "data" }] satisfies Range[];
    }
    const mappings = [...(preview?.regions ?? [])].sort((a, b) => a.base_addr - b.base_addr);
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
          : interval.state === "FAILED" ? "uncaptured"
          : mappedHere ? mapping.category : "data";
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
  }, [activePath, dumpPath, intervals, preview, size, vaBase, view]);

  const { positioned, total, mappedBytes, canCollapse } = useMemo(() => {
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
    return { positioned, total, mappedBytes, canCollapse };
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

  const kindLabel = (kind: Kind) => kind === "data" || kind === "unmapped" || kind === "uncaptured"
    ? t(kind === "unmapped" && mapped && canCollapse ? "addressBand.collapsed" : `addressBand.${kind}`)
    : regionText(`category.${kind}.label`);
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
  const address = (offset: number) => `0x${((view === "va" ? vaBase : 0) + offset).toString(16)}`;
  const renderMarks = (bins: Uint32Array, ink: string, top: number) => Array.from(bins, (count, index) => (
    count > 0 && <span aria-hidden="true" key={index} className="absolute pointer-events-none"
      style={{ left: `${x(index / bins.length)}%`, top, width: `${zoom * 100 / bins.length}%`,
        height: 4, backgroundColor: ink, opacity: Math.min(1, 0.4 + count * 0.1) }} />
  ));

  return (
    <section aria-label={title} data-testid="address-space-band"
      className="shrink-0 border-b border-[var(--md-border)] px-3 py-2 space-y-1.5 text-xs md-bg-secondary">
      <header className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h3 className="font-semibold">{title}</h3>
        {canCollapse && <span className="md-text-muted">{t("addressBand.mappedBytes", { bytes: formatBytes(mappedBytes) })}</span>}
        {canCollapse && <div className="ml-auto inline-flex rounded border border-[var(--md-border)]" role="group" aria-label={t("addressBand.scale")}>
          <button type="button" aria-pressed={mapped} className="px-2 py-0.5 aria-pressed:md-bg-hover" onClick={() => setMapped(true)}>{t("addressBand.mapped")}</button>
          <button type="button" aria-pressed={!mapped} className="px-2 py-0.5 aria-pressed:md-bg-hover" onClick={() => setMapped(false)}>{t("addressBand.linear")}</button>
        </div>}
        <div className={`inline-flex rounded border border-[var(--md-border)] ${canCollapse ? "" : "ml-auto"}`} role="group" aria-label={t("addressBand.zoom")}>
          <button type="button" className="px-2 py-0.5 disabled:opacity-50" aria-label={t("addressBand.zoomOut")} disabled={zoom <= 1} onClick={() => setZoom(zoom / 2)}>−</button>
          <button type="button" className="px-2 py-0.5 disabled:opacity-50" aria-label={t("addressBand.zoomIn")} disabled={zoom >= 16} onClick={() => setZoom(zoom * 2)}>+</button>
          <button type="button" className="px-2 py-0.5" onClick={() => setZoom(1)}>{t("addressBand.fit")}</button>
        </div>
      </header>
      <button type="button" aria-label={t("addressBand.jump")} className="relative block overflow-hidden w-full h-8 rounded border border-[var(--md-border)] md-bg-primary"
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
          <span key={range.start} className="absolute top-[8px] bottom-[8px] opacity-80"
            title={`${range.name ?? kindLabel(range.kind)} · ${address(range.start)}–${address(range.end - 1)} · ${formatBytes(range.end - range.start)}`}
            style={{ left: `${x(start / total)}%`, width: `${(end - start) / total * 100 * zoom}%`, backgroundColor: PALETTE[range.kind] }} />
        ))}
        {showSearch && renderMarks(search, "var(--md-search-hit)", 2)}
        {showBookmarks && renderMarks(pinned, "var(--md-accent-blue)", 25)}
        {showVol3 && renderMarks(vol3, "var(--md-accent-cyan)", 25)}
        {viewportStart !== null && viewportEnd !== null && <span aria-hidden="true"
          className="absolute pointer-events-none top-[6px] bottom-[6px] border border-[var(--md-text-primary)] rounded-sm"
          style={{ left: `${x(viewportStart)}%`, width: `max(2px, ${(viewportEnd - viewportStart) * 100 * zoom}%)` }} />}
        {cursorAt !== null && <span aria-hidden="true" className="absolute pointer-events-none top-0"
          style={{ left: `${x(cursorAt)}%`, transform: "translateX(-50%)" }}>
          <img src="/analysis-icons/band-cursor-light.svg" alt="" className="w-3 h-2.5 dark:hidden" />
          <img src="/analysis-icons/band-cursor-dark.svg" alt="" className="w-3 h-2.5 hidden dark:block" />
        </span>}
      </button>
      <div className="flex flex-wrap gap-x-3 gap-y-1 md-text-secondary">
        {[...new Set(ranges.map((r) => r.kind))].map((kind) => <span key={kind} className="inline-flex items-center gap-1">
          <span aria-hidden="true" className="w-2.5 h-2.5 rounded-sm opacity-80" style={{ backgroundColor: PALETTE[kind] }} />{kindLabel(kind)}
        </span>)}
        {hits.length > 0 && <button type="button" aria-pressed={showSearch} className="underline aria-pressed:no-underline"
          onClick={() => setShowSearch(!showSearch)}>{t("addressBand.search", { count: hits.length })}</button>}
        {bookmarks.length > 0 && <button type="button" aria-pressed={showBookmarks} className="underline aria-pressed:no-underline"
          onClick={() => setShowBookmarks(!showBookmarks)}>{t("addressBand.bookmarks")}</button>}
        {vol3.some((n) => n > 0) && <button type="button" aria-pressed={showVol3} className="underline aria-pressed:no-underline"
          onClick={() => setShowVol3(!showVol3)}>{t("addressBand.vol3Rows")}</button>}
      </div>
    </section>
  );
}
