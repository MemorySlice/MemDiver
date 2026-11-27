import { useVarianceRegionsStore } from "@/stores/variance-regions-store";
import { useCallback, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";
import { useVirtualizer } from "@tanstack/react-virtual";

import {
  useAlignedSelection,
  useAlignedWindowLoader,
  useConsensusUsable,
  useMslPaneCoordinate,
  useOverlayComposition,
} from "@/hooks/useAlignedPanes";
import { useHexKeyboard } from "@/hooks/useHexKeyboard";
import { useHexScrollTarget } from "@/hooks/useHexScrollTarget";
import { useAlignedGutterAddressing } from "@/hooks/useGutterAddressing";
import { resolveAbsence, type AbsenceKind } from "@/utils/absence-classes";
import { useConsensusRun, useConsensusStore } from "@/stores/consensus-store";
import { useHexStore } from "@/stores/hex-store";
import { useMultiHexStore } from "@/stores/multi-hex-store";
import {
  effectiveOverlayRenderMode,
  useOverlayRenderStore,
} from "@/stores/overlay-render-store";
import { VARIANCE_META, varianceCategoryForCode } from "@/utils/variance-classes";
import { ConsensusDifferences, type Difference } from "./ConsensusDifferences";
import { HEAP_ROLE_NONE } from "@/utils/heap-roles";
import { chunkErrorSignature } from "./chunk-error-signal";
import { ConsensusErrorBanner } from "./ConsensusErrorBanner";
import { overlayAbsenceAt, pluralityAt } from "./consensus-byte";
import { DumpRail } from "./DumpRail";
import { OverlayAlignSwitch } from "./OverlayAlignSwitch";
import { OverlayModeLegend } from "./OverlayModeLegend";
import { OverlayRenderModeSwitch } from "./OverlayRenderModeSwitch";
import { HexAlignmentChip } from "./HexAlignmentChip";
import { HexRow } from "./HexRow";
import { HexStatusBar } from "./HexStatusBar";
import { HexToolbar } from "./HexToolbar";
import { NoConsensusPrompt } from "./NoConsensusPrompt";
import { WindowErrorBanner } from "./WindowErrorBanner";
import { buildRegionIndex, regionsForView } from "./highlight-utils";
import { BYTES_PER_ROW, clampWindowStart, windowCount } from "./window-utils";

/**
 * Render a single stream from the aligned window.
 *
 * Show a solo dump's bytes or the weighted plurality. The selected
 * render mode controls class, variant, glyph, or heap styling.
 * Aligned page states identify missing or uncaptured bytes.
 */
export function HexOverlayPane({ differencesTarget }: { differencesTarget?: HTMLElement | null } = {}) {
  const { t } = useTranslation("hex");
  const scrollRef = useRef<HTMLDivElement>(null);
  const [lanesShown, setLanesShown] = useState(false);

  const { anchor, selected, selectedPaths } = useAlignedSelection();

  // An .msl anchor cannot be aligned in the "raw" view at all; this takes the
  // overlay off it before the first request goes out.
  useMslPaneCoordinate(anchor);

  const viewMode = useHexStore((s) => s.viewMode);
  const gutter = useAlignedGutterAddressing();
  const storeFileSize = useHexStore((s) => s.fileSize);
  const windowStartRow = useHexStore((s) => s.windowStartRow);
  const cursorOffset = useHexStore((s) => s.cursorOffset);
  const selection = useHexStore((s) => s.selection);
  const highlightedRegions = useHexStore((s) => s.highlightedRegions);
  const availableViews = useHexStore((s) => s.availableViews);
  const setCursor = useHexStore((s) => s.setCursor);
  const jump = useHexStore((s) => s.scrollToOffset);
  const startSelection = useHexStore((s) => s.startSelection);
  const extendSelection = useHexStore((s) => s.extendSelection);
  const setFocusColumn = useHexStore((s) => s.setFocusColumn);

  // A consensus built over ANOTHER set of dumps is not a weaker answer to this
  // question, it is an answer to a different one — so it is treated exactly as
  // "no consensus" rather than projected onto bytes it never saw.
  const consensusUsable = useConsensusUsable(selectedPaths);
  // Only to tell the two fences apart: "nothing built yet" and "built over
  // other dumps" are different facts and need different sentences.
  const consensusId = useConsensusStore((s) => s.consensusId);
  // ONE in-flight flag, shared with `HexAlignmentChip` and `OverlayAlignSwitch`,
  // which render alongside this pane — see `useConsensusRun`.
  const { running, run } = useConsensusRun();

  const chunkVersionByPath = useMultiHexStore((s) => s.chunkVersionByPath);
  const alignment = useMultiHexStore((s) => s.alignment);
  // A scalar, NOT the `chunkErrors` map — see `chunk-error-signal`. Without it
  // a failed window leaves `getAbsenceAt` frozen at the identity it had while
  // the request was in flight, and the cells go on printing `··` for bytes the
  // store now calls `"error"`.
  const chunkErrorKey = useMultiHexStore((s) => chunkErrorSignature(s.chunkErrors));

  const chosenRenderMode = useOverlayRenderStore((s) => s.renderMode);
  const heapStatus = useMultiHexStore((s) => s.heapStatus);
  // `heap` can only paint while the window's heap roles are usable; otherwise
  // the pane paints the default reading. Derived, so the choice is kept.
  const renderMode = effectiveOverlayRenderMode(chosenRenderMode, heapStatus);

  // WHOSE bytes this pane paints. `soloPath` swaps the whole stream for one
  // dump's own bytes; the weights and the exclusions change what the overlay
  // layer reduces to. All three therefore belong in the byte getters' deps,
  // not merely in the rail's own render. Resolved by `useOverlayComposition`,
  // the SAME source `HexStatusBar` reads — so the caption and the grid cannot
  // disagree about which dumps are on screen or how they are weighted.
  const { soloPath, includedPaths, weightFor } = useOverlayComposition(selected);

  useHexKeyboard(scrollRef);
  const lanes = lanesShown && !soloPath ? includedPaths.slice(0, 4) : [];
  const rowHeight = (1 + lanes.length) * 20;

  const effectiveFileSize = storeFileSize > 0 ? storeFileSize : (anchor?.size ?? 0);
  const totalRows = Math.ceil(effectiveFileSize / BYTES_PER_ROW);
  const safeStart = clampWindowStart(windowStartRow, totalRows);
  const count = windowCount(safeStart, totalRows);
  const absRow = useCallback((i: number) => safeStart + i, [safeStart]);

  const virtualizer = useVirtualizer({
    count,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 10,
  });

  const virtualItems = virtualizer.getVirtualItems();
  const firstVisibleIndex = virtualItems[0]?.index ?? -1;
  const lastVisibleIndex = virtualItems[virtualItems.length - 1]?.index ?? -1;

  useHexScrollTarget(virtualizer, safeStart, totalRows);

  useAlignedWindowLoader({
    anchor,
    paths: selectedPaths,
    firstRow: firstVisibleIndex < 0 ? -1 : absRow(firstVisibleIndex),
    lastRow: lastVisibleIndex < 0 ? -1 : absRow(lastVisibleIndex),
  });

  const selectionStart = selection ? Math.min(selection.anchor, selection.active) : null;
  const selectionEnd = selection ? Math.max(selection.anchor, selection.active) : null;

  const regionIndex = useMemo(
    () =>
      buildRegionIndex(
        regionsForView(highlightedRegions, viewMode, availableViews, anchor?.path),
      ),
    [highlightedRegions, viewMode, availableViews, anchor?.path],
  );

  // The anchor's version alone rotates these getters: this pane paints exactly
  // one byte stream, so a neighbour's chunk arriving cannot change a byte here
  // (it can change the DIFFERS ring, which the same rotation covers because the
  // whole selection's chunks land in one response).
  const anchorVersion = anchor ? (chunkVersionByPath.get(anchor.path) ?? 0) : 0;
  const anchorPath = anchor?.path ?? null;

  /**
   * Read the solo dump's byte or the weighted plurality at the given offset.
   *
   * Check the presence mask before reading a solo byte. An absent
   * byte has no value to display.
   */
  const getByteAt = useCallback(
    (offset: number) => {
      void anchorVersion;
      if (soloPath) {
        const store = useMultiHexStore.getState();
        if (!store.isPresentAt(soloPath, offset)) return undefined;
        return store.getByteAt(soloPath, offset);
      }
      if (!anchorPath) return undefined;
      return pluralityAt(offset, includedPaths, weightFor).byte;
    },
    [anchorPath, anchorVersion, includedPaths, soloPath, weightFor],
  );

  const getClassificationAt = useCallback(
    (offset: number) => {
      void anchorVersion;
      return useMultiHexStore.getState().getClassAt(offset);
    },
    [anchorVersion],
  );

  const candidatesOnly = useVarianceRegionsStore((state) => state.category === "key_candidate");
  const showVarianceHighlight = useCallback((offset: number) =>
    !candidatesOnly || varianceCategoryForCode(getClassificationAt(offset) ?? -1) === "key_candidate",
  [candidatesOnly, getClassificationAt]);
  const getHighlightedClassAt = useCallback((offset: number) =>
    showVarianceHighlight(offset) ? getClassificationAt(offset) : undefined,
  [getClassificationAt, showVarianceHighlight]);

  const getDiffersAt = useCallback(
    (offset: number) => {
      void anchorVersion;
      return useMultiHexStore.getState().differsAt(offset);
    },
    [anchorVersion],
  );

  // How many DISTINCT values the aligned dumps hold here. Rotated by the same
  // anchor version as the other getters: the whole selection's chunks land in
  // one response, so a neighbour's bytes arriving cannot change this without
  // changing that.
  const getVariantsAt = useCallback(
    (offset: number) => {
      void anchorVersion;
      return useMultiHexStore.getState().variantsAt(offset);
    },
    [anchorVersion],
  );

  const getHighlightedDiffersAt = useCallback((offset: number) =>
    showVarianceHighlight(offset) && getDiffersAt(offset),
  [getDiffersAt, showVarianceHighlight]);
  const getHighlightedVariantsAt = useCallback((offset: number) =>
    showVarianceHighlight(offset) ? getVariantsAt(offset) : undefined,
  [getVariantsAt, showVarianceHighlight]);

  // The consensus heap role, packed the way `HexRow`'s heap layer reads it.
  // No chunk-start bit: the aligned window carries roles, not chunk starts.
  const getHeapCellAt = useCallback(
    (offset: number) => {
      void anchorVersion;
      return useMultiHexStore.getState().heapRoleAt(offset) ?? HEAP_ROLE_NONE;
    },
    [anchorVersion],
  );

  /**
   * WHY the stream has no byte here: the store's byte absence and the page
   * state, ranked by the shared `resolveAbsence` (the same ranking the
   * side-by-side panes use).
   *
   * The page state comes from the ALIGNED WINDOW's own `page_states` for the
   * dump on screen (the solo dump, else the anchor), in window index space —
   * not from `hex-store.getPageStateAt`. That store clears its page states on
   * every re-anchor (`setDumpPath`) and nothing in the N-pane layouts refetched
   * them, so the tints vanished after the first re-anchor. The window's runs
   * arrive with every chunk, for whichever dump is the anchor now, and the
   * backend sends them only in the "va" coordinate, so no client-side
   * coordinate gate (and no VA arithmetic) is needed.
   */
  const getAbsenceAt = useCallback(
    (offset: number): AbsenceKind | undefined => {
      void anchorVersion;
      // The FAILURE half of the same question. `anchorVersion` moves only when
      // a response lands, so on its own it can never rotate this getter for a
      // window whose request failed — and rotating THIS getter is enough to
      // repaint the row, because `HexRow`'s memo compares every prop.
      void chunkErrorKey;
      if (!anchorPath) return "loading";
      // Solo asks the one dump on screen; the overlay asks the whole included
      // set, because a byte three dumps hold and the anchor does not is real
      // data that the plurality paints — so it must not also report an absence.
      const store = useMultiHexStore.getState();
      const absence = soloPath
        ? store.absenceAt(soloPath, offset)
        : overlayAbsenceAt(offset, includedPaths);
      return resolveAbsence(absence, store.pageStateAt(soloPath ?? anchorPath, offset));
    },
    [anchorPath, anchorVersion, chunkErrorKey, includedPaths, soloPath],
  );

  const firstOffset = Math.max(0, absRow(virtualizer.range?.startIndex ?? firstVisibleIndex)) * BYTES_PER_ROW;
  const endOffset = Math.min(effectiveFileSize, (absRow(virtualizer.range?.endIndex ?? lastVisibleIndex) + 1) * BYTES_PER_ROW);
  const differences = useMemo(() => {
    void chunkErrorKey;
    const runs: Difference[] = [];
    const store = useMultiHexStore.getState();
    if (soloPath || includedPaths.length < 2) return runs;
    for (let offset = firstOffset; offset < endOffset; offset++) {
      const differs = getDiffersAt(offset);
      const missing = !differs && includedPaths.some((path) => store.absenceAt(path, offset) === "not-in-dump")
        && includedPaths.some((path) => store.isPresentAt(path, offset));
      if (!differs && !missing) continue;
      const classified = varianceCategoryForCode(getClassificationAt(offset) ?? -1);
      const category = missing ? "not_in_dump" : classified === "invariant" ? "differs" : classified ?? "differs";
      const previous = runs.at(-1);
      if (previous && previous.category === category && previous.offset + previous.length === offset) previous.length++;
      else runs.push({ offset, length: 1, category });
    }
    return runs;
  }, [firstOffset, endOffset, getDiffersAt, getClassificationAt, includedPaths, soloPath, chunkErrorKey]);

  const getConsensusGlyph = useCallback((offset: number) => {
    if (!getDiffersAt(offset)) return undefined;
    const vote = pluralityAt(offset, includedPaths, weightFor);
    return vote.present > 1 && vote.agreeing * 2 <= vote.present ? "≠" : undefined;
  }, [getDiffersAt, includedPaths, weightFor]);

  const handleMouseDown = useCallback(
    (e: React.MouseEvent) => {
      const target = (e.target as HTMLElement).closest("[data-offset]");
      if (!target) return;
      const offset = parseInt(target.getAttribute("data-offset")!, 10);
      const col = target.getAttribute("data-col") as "hex" | "ascii" | null;
      if (col) setFocusColumn(col);
      if (e.shiftKey && cursorOffset !== null) {
        extendSelection(offset);
      } else {
        setCursor(offset);
        startSelection(offset);
      }
    },
    [cursorOffset, extendSelection, setCursor, setFocusColumn, startSelection],
  );

  const handleMouseMove = useCallback(
    (e: React.MouseEvent) => {
      if (!(e.buttons & 1)) return;
      const target = (e.target as HTMLElement).closest("[data-offset]");
      if (!target) return;
      extendSelection(parseInt(target.getAttribute("data-offset")!, 10));
    },
    [extendSelection],
  );

  if (!anchor || selected.length < 2) {
    return (
      <div className="h-full flex items-center justify-center md-text-muted text-sm">
        {t("overlayPane.noAnchor")}
      </div>
    );
  }

  // No usable consensus is an EMPTY STATE with the action in it, not a toast
  // and not a blank grid — see `NoConsensusPrompt`, which both multi-dump
  // viewers share so the fence reads the same either side of the layout switch.
  if (!consensusUsable) {
    return (
      <NoConsensusPrompt
        paths={selectedPaths}
        variant={consensusId ? "stale" : "missing"}
      />
    );
  }

  // A consensus built in raw file offsets cannot answer a virtual-address
  // question. The bytes are still real, so this is a banner over a live pane
  // rather than a replacement for it - but it names the fix.
  const rawOffsetConsensus = alignment?.method === "file_offset";

  /**
   * Use the reported alignment source count to enable comparison modes.
   *
   * Fall back to the selection count before a report is available.
   */
  const alignedDumpCount = alignment?.n_sources ?? selected.length;

  return (
    <div
      data-testid="hex-overlay-pane"
      className="h-full flex flex-col overflow-hidden"
    >
      <HexToolbar />
      {/*
        Its own bar rather than a child of `HexAlignmentChip`: the chip already
        IS a bordered toolbar row, and nesting would double its rule and its
        padding. Sits directly under `HexToolbar` so the two segmented groups —
        the coordinate the bytes are addressed in, then the reading they are
        painted with — read top to bottom in the order the question is asked.
      */}
      <div className="flex flex-wrap items-center gap-2 px-3 py-1 text-xs border-b border-[var(--md-border)] md-bg-secondary">
        {/*
          `Align` sits FIRST, because it is the question the other switch's
          answer depends on: what the render mode paints is only meaningful
          once you know what put the bytes in correspondence. Same segmented
          idiom as the three groups already in this area, deliberately.
        */}
        <OverlayAlignSwitch paths={selectedPaths} />
        {/*
          Dimmed in SOLO for the same reason it is dimmed below two dumps: all
          three modes describe a relationship BETWEEN dumps, and solo is showing
          exactly one. The existing condition is extended rather than a second
          one added, so there is still one rule for "this control has nothing to
          say right now".
        */}
        <OverlayRenderModeSwitch enabled={alignedDumpCount >= 2 && soloPath === null} />
        {!soloPath && <button type="button" aria-pressed={lanesShown}
          className="ml-auto rounded border border-[var(--md-border)] px-2 py-0.5 aria-pressed:bg-[var(--md-accent)] aria-pressed:text-[var(--md-bg-primary)]"
          onClick={() => {
            setLanesShown(!lanesShown);
            virtualizer.measure();
          }}>{t(lanesShown ? "consensusDetail.withLanes" : "consensusDetail.consensusOnly")}</button>}
      </div>
      <HexAlignmentChip
        paths={selectedPaths}
        hasMsl={selected.some((d) => d.format === "msl")}
      />

      <WindowErrorBanner
        testIdPrefix="hex-overlay"
        rebuildPaths={selectedPaths}
        firstRow={firstVisibleIndex < 0 ? -1 : absRow(firstVisibleIndex)}
        lastRow={lastVisibleIndex < 0 ? -1 : absRow(lastVisibleIndex)}
      />

      {/*
        A failed REBUILD, as opposed to a failed window fetch above. The grid
        keeps painting in the PREVIOUS build's alignment, which is why this has
        to be said next to the bytes rather than only in the sidebar.
      */}
      <ConsensusErrorBanner testIdPrefix="hex-overlay" paths={selectedPaths} />

      {rawOffsetConsensus && (
        <div
          data-testid="hex-overlay-raw-offset"
          role="status"
          className="px-3 py-1.5 text-xs md-bg-warning-subtle space-y-1"
        >
          <p className="font-medium">{t("overlayPane.rawOffsetTitle")}</p>
          <p>{t("overlayPane.rawOffsetBody")}</p>
          <button
            type="button"
            data-testid="hex-overlay-enable-aslr"
            disabled={running}
            className="px-2 py-0.5 rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-50"
            // `useConsensusRun` brings the shared `aslrNormalize` intent along
            // with the coordinate this banner is asking for, so the dump list's
            // checkbox and the align switch agree with what just ran.
            onClick={() => run(selectedPaths, true)}
          >
            {running ? t("overlayPane.running") : t("overlayPane.enableAslrAndRerun")}
          </button>
        </div>
      )}

      <div
        data-testid="hex-overlay-legend"
        className="flex items-center gap-3 px-3 py-1 text-xs border-b border-[var(--md-border)] md-bg-secondary"
      >
        <span className="md-text-muted">
          {t("overlayPane.anchorLabel", { name: anchor.name })}
        </span>
        {/*
          The legend describes the mode that is ON SCREEN, not all three at
          once — see `OverlayModeLegend`.
        */}
        <OverlayModeLegend mode={renderMode} />
      </div>

      {/*
        The rail costs the grid horizontal space, so it sits in a ROW with the
        scroller rather than above it — a full-width band would cost the grid
        vertical space it needs far more — and it collapses to a strip on
        demand.
      */}
      <div className="flex-1 flex overflow-hidden">
        <DumpRail dumps={selected} />

        <div
          ref={scrollRef}
          data-testid="hex-overlay-scroll"
          role="region"
          aria-label={t("overlayPane.label")}
          tabIndex={0}
          className={differencesTarget ? "hex-consensus-grid min-w-0 flex-1 overflow-auto" : "min-w-0 flex-1 overflow-auto"}
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
        >
          <div
            style={{
              height: virtualizer.getTotalSize(),
              position: "relative",
              width: differencesTarget ? "100%" : "fit-content",
              minWidth: "100%",
            }}
          >
            {/*
              No RE-ANCHOR SEAM rules here, and deliberately so: every row is a
              fixed 20px and the virtualizer's `estimateSize` says so. A seam is
              a change of slope in the anchor→peer mapping, which the client can
              only find by differencing `segments[].dumps[].va` — the arithmetic
              invariant W1 forbids — and segment boundaries alone are page
              boundaries far more often than they are seams. Labelling one
              "re-anchor" would manufacture exactly the mapping artefact the
              design's caution warns about. The backend field that would make it
              honest is spec'd on `AlignedWindowSegment` in
              `@/api/aligned-window`.
            */}
            {virtualItems.map((vItem) => {
              const rowStart = absRow(vItem.index) * BYTES_PER_ROW;
              const categories = new Set<string>();
              for (let index = 0; index < BYTES_PER_ROW; index++) {
                const offset = rowStart + index;
                if (!getDiffersAt(offset)) continue;
                const category = varianceCategoryForCode(getClassificationAt(offset) ?? -1);
                categories.add(t(VARIANCE_META[category && category !== "invariant" ? category : "differs"].labelKey));
              }
              return (
                <div
                  key={vItem.index}
                  data-index={vItem.index}
                  className="absolute w-full"
                  style={{ top: vItem.start, height: rowHeight }}
                >
                  <HexRow
                    rowOffset={rowStart}
                    getByteAt={getByteAt}
                    getDisplayGlyph={lanes.length > 0 ? getConsensusGlyph : undefined}
                    cursorOffset={cursorOffset}
                    selectionStart={selectionStart}
                    selectionEnd={selectionEnd}
                    regionIndex={regionIndex}
                    overlayEnabled
                    getClassificationAt={getHighlightedClassAt}
                    getDiffersAt={getHighlightedDiffersAt}
                    getVariantsAt={getHighlightedVariantsAt}
                    renderMode={renderMode}
                    getHeapCellAt={renderMode === "heap" ? getHeapCellAt : undefined}
                    soloUnderline={soloPath !== null}
                    view={viewMode}
                    getAbsenceAt={getAbsenceAt}
                    offsetBase={gutter.offsetBase}
                    addressDigits={gutter.addressDigits}
                    trailing={categories.size > 0 ? <span aria-label={t("consensusDetail.rowDifference")}
                      title={[...categories].join(" · ")}
                      className="ml-2 min-w-0 truncate border-l border-[var(--md-border)] pl-2 font-sans text-xs md-text-secondary">
                      {[...categories].join(" · ")}
                    </span> : undefined}
                  />
                  {lanes.map((path, laneIndex) => {
                    const store = useMultiHexStore.getState();
                    const name = selected.find((dump) => dump.path === path)?.name ?? path;
                    const laneColor = ["blue", "orange", "purple", "green"][laneIndex];
                    const color = `var(--md-accent-${laneColor})`;
                    return <div key={path} className="hex-row font-mono md-bg-secondary" aria-label={t("consensusDetail.lane", { name })}>
                      <span className="hex-offset font-semibold" style={{ color }} title={name}>{String.fromCharCode(65 + laneIndex)}</span>
                      <span className="hex-bytes">
                        {Array.from({ length: BYTES_PER_ROW }, (_, index) => {
                          const offset = rowStart + index;
                          const absence = store.absenceAt(path, offset);
                          const byte = absence === null ? store.getByteAt(path, offset) : undefined;
                          const matching = byte !== undefined && byte === getByteAt(offset) && getConsensusGlyph(offset) === undefined;
                          return <span key={index} data-offset={offset} data-col="hex"
                            className={`hex-byte ${matching || byte === undefined ? "md-text-muted" : ""}`}
                            style={{ marginLeft: index === 8 ? 6 : undefined, color: !matching && byte !== undefined && showVarianceHighlight(offset) ? color : undefined }}
                            title={absence ?? (byte === undefined ? undefined : byte.toString(16).padStart(2, "0"))}>
                            {byte === undefined ? "··" : matching ? "·" : byte.toString(16).padStart(2, "0")}
                          </span>;
                        })}
                      </span>
                    </div>;
                  })}
                </div>
              );
            })}
          </div>
        </div>
        {differencesTarget ? createPortal(
          <ConsensusDifferences docked differences={differences} first={firstOffset} end={endOffset}
            selected={cursorOffset} onJump={jump} anchorPath={anchor.path} dumps={selected.filter((dump) => includedPaths.includes(dump.path))} />, differencesTarget,
        ) : <ConsensusDifferences differences={differences} first={firstOffset} end={endOffset}
          selected={cursorOffset} onJump={jump} anchorPath={anchor.path} dumps={selected.filter((dump) => includedPaths.includes(dump.path))} />}
      </div>

      <HexStatusBar />
    </div>
  );
}
