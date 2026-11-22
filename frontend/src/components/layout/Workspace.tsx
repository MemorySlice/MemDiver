import { useEffect, useMemo, useRef, useState, useCallback } from "react";
import { useShallow } from "zustand/react/shallow";
import { useTranslation } from "react-i18next";
import { Panel, Group, Separator, type PanelImperativeHandle } from "react-resizable-panels";
import { ThemeToggle } from "@/components/ThemeToggle";
import { SettingsMenu } from "@/components/settings/SettingsMenu";
import { useAppStore } from "@/stores/app-store";
import { useAnalysisStore } from "@/stores/analysis-store";
import { useResultsStore } from "@/stores/results-store";
import { ModeBanner } from "@/components/analysis/ModeBanner";
import { useWorkspaceMemoryContext, type WorkspaceMemoryContext } from "./workspace-context";
import {
  BOTTOM_TAB_DEFS,
  SIDE_TAB_DEFS,
  startsGroup,
  tabTestId,
  tabVisibilityOf,
  visibleTabs,
  type BottomTab,
  type SideTab,
} from "./workspace-tabs";
import { MODE_ACCENT } from "@/components/analysis/mode-accent";
import {
  getNotebookStatus,
  listDatasetRuns,
} from "@/api/client";
import type { DatasetRun } from "@/api/types";
import { DumpSelectionStrip } from "@/components/dumps/DumpSelectionStrip";
import { MainViewSwitcher } from "@/components/hex/MainViewSwitcher";
import { StructureOverlayPanel } from "@/components/structures/StructureOverlayPanel";
import { useKeyboardShortcuts } from "@/hooks/useKeyboardShortcuts";
import { HexFocusBridge } from "@/components/hex/HexFocusBridge";
import { HexViewer } from "@/components/hex/HexViewer";
import { MultiHexViewer } from "@/components/hex/MultiHexViewer";
import { HexOverlayPane } from "@/components/hex/HexOverlayPane";
import { OverlayByteInspector } from "@/components/hex/OverlayByteInspector";
import { VarianceClassBrowser } from "@/components/hex/VarianceClassBrowser";
import {
  OVERLAY_DETAIL_TABS,
  useOverlayDetailStore,
} from "@/stores/overlay-detail-store";
import { HexOverlay } from "@/components/hex/HexOverlay";
import { pairOverlayKind } from "./pair-overlay-routing";
import { HexComparison } from "@/components/hex/HexComparison";
import { useHexStore } from "@/stores/hex-store";
import { NeighborhoodOverlayPanel } from "@/components/hex/NeighborhoodOverlayPanel";
import { useDumpStore } from "@/stores/dump-store";
import { useActiveDump } from "@/hooks/useActiveDump";
import { useInfiniteScrollSentinel } from "@/hooks/useInfiniteScrollSentinel";
import { NotificationStack } from "@/components/NotificationStack";
import { usePipelineStore } from "@/stores/pipeline-store";
import { useNewSessionGuard } from "@/hooks/useNewSessionGuard";
import { useSessionLoader } from "@/hooks/useSessionLoader";
import { useBeforeUnloadGuard } from "@/hooks/useBeforeUnloadGuard";
import { NewSessionDialog } from "@/components/session/NewSessionDialog";
import { persistSession } from "@/utils/session-persistence";
import { AgentWorkspace } from "@/components/agent/AgentWorkspace";
import { useKeyFinderStore } from "@/stores/keyfinder-store";
import { useHeapModeLayer } from "@/hooks/useHeapModeLayer";
import { baseName } from "@/utils/path";

function ResizeHandle({ orientation = "vertical" }: { orientation?: "horizontal" | "vertical" }) {
  const isHorizontal = orientation === "horizontal";
  return (
    <Separator className={`${isHorizontal ? "h-1" : "w-1"} flex items-center justify-center hover:bg-[var(--md-accent-blue)] transition-colors bg-[var(--md-border)] group`}>
      <div className={`flex ${isHorizontal ? "flex-row" : "flex-col"} gap-0.5 opacity-40 group-hover:opacity-100 transition-opacity`}>
        <div className="w-0.5 h-0.5 rounded-full bg-current" />
        <div className="w-0.5 h-0.5 rounded-full bg-current" />
        <div className="w-0.5 h-0.5 rounded-full bg-current" />
      </div>
    </Separator>
  );
}

function Toolbar({ onNewSession, image, onImageSettings, showHeap }: {
  onNewSession: () => void;
  image: string;
  onImageSettings: () => void;
  showHeap: boolean;
}) {
  const { t } = useTranslation("layout");
  const mode = useAppStore((state) => state.mode);
  const [notebookAvailable, setNotebookAvailable] = useState(false);
  useEffect(() => {
    getNotebookStatus().then((d) => setNotebookAvailable(d.available)).catch(() => {});
  }, []);
  return (
    <div data-tour-id="workspace-toolbar" className="flex min-h-10 flex-wrap items-center justify-between gap-2 border-b px-4 py-1 md-bg-secondary"
      style={{ borderBottomColor: MODE_ACCENT[mode === "heap" && !showHeap ? "exploration" : mode] }}>
      <div className="flex items-center gap-2">
        <img src="/memdiver-logo.svg" alt="" className="h-6 w-6" />
        <span className="font-bold md-text-accent text-sm">MemDiver</span>
        <ModeBanner showHeap={showHeap} />
      </div>
      <div className="flex items-center gap-2">
        {image && <button type="button" onClick={onImageSettings}
          title={image} className="flex min-w-0 max-w-72 gap-2 rounded border border-[var(--md-border)] px-2 py-1 text-xs">
          <WorkspaceIcon name="image" />
          <span className="truncate font-mono">{image.split(/[/\\]/).at(-1)}</span>
          <span className="shrink-0">{t("imageSettings")}</span>
        </button>}
        {/*
          The trailing slash on "/notebook/" is load-bearing. Starlette compiles
          a Mount as `path + "/{path:path}"`, so Mount("/notebook") never matches
          the bare "/notebook" -- the "/" StaticFiles catch-all matches instead,
          looks for a file named "notebook" in dist, and 404s. The server also
          redirects /notebook -> /notebook/ for hand-typed URLs.
        */}
        {notebookAvailable && (
          <a
            href="/notebook/"
            target="_blank"
            rel="noopener"
            className="text-xs px-2 py-1 rounded hover:bg-[var(--md-bg-hover)] transition-colors md-text-secondary"
            title={t("openNotebookTitle")}
          >
            {t("openNotebook")}
          </a>
        )}
        <button
          onClick={onNewSession}
          title={t("newSessionTitle")}
          data-testid="new-session"
          className="text-xs px-2 py-1 rounded hover:bg-[var(--md-bg-hover)] transition-colors md-text-secondary"
        >
          {t("newSession")}
        </button>
        <SettingsMenu />
        <ThemeToggle />
      </div>
    </div>
  );
}

export type { BottomTab } from "./workspace-tabs";

function WorkspaceIcon({ name }: { name: string }) {
  return <svg width="17" height="17" className="shrink-0" aria-hidden="true">
    <use href={`/workspace-icons.svg#md-nav-${name}`} />
  </svg>;
}

function Sidebar({ context, onAgent, openVol3, vol3Target, imageSettingsRequest, vol3Request, requestedPlugin, onProcessPlugin }: {
  context: WorkspaceMemoryContext;
  onAgent: () => void;
  openVol3: () => void;
  vol3Target: HTMLElement | null;
  imageSettingsRequest: number;
  vol3Request: number;
  requestedPlugin: string;
  onProcessPlugin: (plugin: string) => void;
}) {
  const { t } = useTranslation("layout");
  const mode = useAppStore((s) => s.mode);
  const { activePath, fullImage } = context;
  const [sideTab, setSideTab] = useState<SideTab>(fullImage ? "image" : mode === "heap" ? "heap" : "bookmarks");
  const sideDefs = visibleTabs(SIDE_TAB_DEFS, tabVisibilityOf(context, mode));
  const sideTabs: SideTab[] = sideDefs.map((def) => def.id);
  const selected = sideTabs.includes(sideTab) ? sideTab : fullImage ? "image" : "bookmarks";
  const [openedVol3Path, setOpenedVol3Path] = useState("");
  if (selected === "vol3" && openedVol3Path !== activePath) setOpenedVol3Path(activePath);
  const [lastRequest, setLastRequest] = useState(imageSettingsRequest);
  if (lastRequest !== imageSettingsRequest) {
    setLastRequest(imageSettingsRequest);
    if (fullImage) setSideTab("image");
  }
  const [lastVol3Request, setLastVol3Request] = useState(vol3Request);
  if (lastVol3Request !== vol3Request) {
    setLastVol3Request(vol3Request);
    if (sideTabs.includes("vol3")) setSideTab("vol3");
  }
  const [previousMode, setPreviousMode] = useState(mode);
  if (previousMode !== mode) {
    setPreviousMode(mode);
    if (mode === "heap" && !fullImage) setSideTab("heap");
  }
  const [previousContext, setPreviousContext] = useState(fullImage);
  if (previousContext !== fullImage) {
    setPreviousContext(fullImage);
    setSideTab(fullImage ? "image" : "bookmarks");
  }
  const activeDump = useActiveDump();
  const dumpPath = activeDump?.path ?? "";
  // "afterFirstShow" panes (vol3) stay mounted once the guard above has
  // recorded that they were opened for the active dump.
  const isMounted = (def: (typeof sideDefs)[number]) =>
    def.mount === "afterFirstShow" ? openedVol3Path === activePath : def.mount === "whileVisible" || selected === def.id;
  const vol3 = { resultsTarget: vol3Target, openRuns: openVol3, requestedPlugin, requestId: vol3Request };

  return (
    <div data-tour-id="workspace-sidebar" className="grid h-full min-w-0 grid-cols-[auto_minmax(0,1fr)] overflow-hidden md-bg-secondary">
      <nav aria-label={t("workspaceTools")} className="flex min-w-16 flex-col overflow-y-auto border-r border-[var(--md-border)] px-1 py-2">
        {sideDefs.map((def) => (
          <button
            key={def.id}
            onClick={def.opensAgent ? onAgent : () => setSideTab(def.id)}
            title={t(def.labelKey)}
            aria-pressed={selected === def.id}
            data-testid={tabTestId(def)}
            className={`my-0.5 flex min-h-10 flex-col items-center justify-center gap-0.5 rounded-md px-1.5 py-1 text-[11px] leading-tight transition-colors ${
              selected === def.id ? "bg-[var(--md-bg-selected)] md-text-accent" : "md-text-secondary hover:bg-[var(--md-bg-hover)]"
            }`}
          >
            {def.icon && <WorkspaceIcon name={def.icon} />}
            {t(def.labelKey)}
          </button>
        ))}
      </nav>
      <div className="min-w-0 overflow-auto" data-testid="workspace-side-pane">
        {sideDefs.filter(isMounted).map(({ id, Pane, paneKey }) => Pane && (
          <Pane key={paneKey ?? id} tabId={id} active={selected === id} context={context} dumpPath={dumpPath}
            vol3={vol3} onProcessPlugin={onProcessPlugin} />
        ))}
      </div>
    </div>
  );
}

/** Mirrors heap mode onto the heap layer of the active dump (see the hook). */
function HeapModeBridge() {
  const activeDump = useActiveDump();
  useHeapModeLayer(activeDump?.path ?? null);
  return null;
}

function formatDumpSize(bytes: number): string {
  if (bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** exp).toFixed(exp === 0 ? 0 : 1)} ${units[exp]}`;
}

const RUNS_PAGE = 50;

function DatasetOverview({ path }: { path: string }) {
  const { t } = useTranslation("layout");
  const { inputMode, pathInfo, setInputMode } = useAppStore(
    useShallow((s) => ({
      inputMode: s.inputMode,
      pathInfo: s.pathInfo,
      setInputMode: s.setInputMode,
    })),
  );
  const addDump = useDumpStore((s) => s.addDump);
  const setActiveDump = useDumpStore((s) => s.setActiveDump);
  const [runs, setRuns] = useState<DatasetRun[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState(false);
  // ``null`` until the first render so the initial path is treated as a change.
  const [prevPath, setPrevPath] = useState<string | null>(null);

  // Reset the listing as soon as the directory changes (adjusted during
  // render rather than in the fetch effect below).
  if (prevPath !== path) {
    setPrevPath(path);
    setLoading(true);
    setError(false);
    setRuns([]);
    setOffset(0);
    setTotal(0);
  }

  // Enumerate the runs (and their dump files) under the selected directory so
  // the user can drill into an individual dump instead of only seeing a count.
  // Load only the first page here; subsequent pages are fetched on demand via
  // ``loadMore`` (button click or the IntersectionObserver sentinel below).
  useEffect(() => {
    let cancelled = false;
    listDatasetRuns(path, RUNS_PAGE, 0)
      .then((res) => {
        if (cancelled) return;
        setRuns(res.runs ?? []);
        setTotal(res.total ?? 0);
        setOffset(res.runs?.length ?? 0);
      })
      .catch(() => { if (!cancelled) setError(true); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [path]);

  const hasMore = total > 0 && runs.length < total;

  // Fetch and append the next page of runs. Guarded so overlapping triggers
  // (button click + sentinel scrolling into view) can't double-load, and stops
  // once every run has been accumulated.
  const loadMore = useCallback(() => {
    if (loadingMore || !hasMore) return;
    setLoadingMore(true);
    listDatasetRuns(path, RUNS_PAGE, offset)
      .then((res) => {
        setRuns((prev) => [...prev, ...(res.runs ?? [])]);
        setTotal(res.total ?? 0);
        setOffset((prev) => prev + (res.runs?.length ?? 0));
      })
      .catch(() => setError(true))
      .finally(() => setLoadingMore(false));
  }, [path, offset, loadingMore, hasMore]);

  // Auto-load the next page when the sentinel scrolls into view. The "Load
  // more" button remains as an accessible, keyboard-triggerable fallback.
  const sentinelRef = useInfiniteScrollSentinel(hasMore, loadingMore, loadMore);

  // Open a dataset dump: register it, make it active, and switch to file mode
  // so the hex viewer mounts on it (same path as the import flow).
  const openDump = (dumpPath: string, size: number) => {
    const name = baseName(dumpPath);
    const format = name.toLowerCase().endsWith(".msl") ? "msl" : "raw";
    const id = addDump({ path: dumpPath, name, size, format });
    setActiveDump(id);
    setInputMode("file");
  };

  return (
    <div className="h-full p-4 overflow-auto" data-testid="dataset-overview">
      <div className="max-w-3xl mx-auto">
        <p className="text-lg mb-1 md-text-accent">
          {t("loaded", { label: inputMode === "dataset" ? t("dataset") : t("libraryDirectory") })}
        </p>
        <p className="text-sm md-text-secondary mb-3 break-all">{path}</p>
        {pathInfo && (
          <div className="text-xs md-text-muted space-y-1 mb-4">
            <p>{t("dumpFilesFound", { n: pathInfo.dump_count })}</p>
            {pathInfo.has_keylog && <p>{t("keylogDetected")}</p>}
          </div>
        )}

        <h3 className="text-sm font-semibold md-text-secondary">{t("datasetRunsHeading")}</h3>
        <p className="text-xs md-text-muted mb-2">{t("datasetRunsHint")}</p>
        {loading && <p className="text-xs md-text-muted">{t("loadingRuns")}</p>}
        {error && <p className="text-xs" style={{ color: "var(--md-accent-red)" }}>{t("runsLoadFailed")}</p>}
        {!loading && !error && runs.length === 0 && (
          <p className="text-xs md-text-muted">{t("noRunsFound")}</p>
        )}
        <div className="space-y-3">
          {runs.map((run) => (
            <div key={run.path} className="md-panel p-2" data-testid="dataset-run">
              <p className="text-xs font-mono md-text-secondary truncate mb-1" title={run.path}>
                {baseName(run.path)}
              </p>
              <ul className="space-y-0.5">
                {run.dumps.map((d) => (
                  <li key={d.path}>
                    <button
                      onClick={() => openDump(d.path, d.size)}
                      title={t("openDumpTitle")}
                      data-testid="dataset-dump"
                      className="w-full text-left text-xs font-mono px-2 py-1 rounded hover:bg-[var(--md-bg-hover)] flex items-center gap-2"
                    >
                      <span className="truncate flex-1">{baseName(d.path)}</span>
                      {d.phase && <span className="md-text-muted shrink-0">{d.phase}</span>}
                      <span className="md-text-muted shrink-0">{d.kind}</span>
                      <span className="md-text-muted shrink-0 w-16 text-right">{formatDumpSize(d.size)}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
        {hasMore && (
          <>
            <div ref={sentinelRef} aria-hidden="true" />
            <button
              onClick={loadMore}
              disabled={loadingMore}
              data-testid="dataset-runs-load-more"
              className="w-full text-xs md-text-secondary px-2 py-1 mt-2 rounded md-panel hover:bg-[var(--md-bg-hover)] disabled:opacity-50"
            >
              {t("loadMoreRuns", { loaded: runs.length, total })}
            </button>
          </>
        )}

        <p className="text-sm md-text-secondary mt-4">
          {t("datasetAnalysisHint")}
        </p>
      </div>
    </div>
  );
}

/**
 * The persistent multi-dump bar above the main viewer.
 *
 * This is the fix for "I add a second dump and it disappears into a variance
 * number at the bottom of the screen": which dumps take part, which one is the
 * session's ORIGIN and which one is focused are now stated in the main area, at
 * the top, next to the control that lays them out.
 *
 * It renders the SAME `DumpSelectionStrip` the Import tab mounts, so the two
 * entry points cannot drift apart.
 */
function MainAreaDumpBar({ fullImage }: { fullImage: boolean }) {
  const inputMode = useAppStore((s) => s.inputMode);
  if (inputMode !== "file" || fullImage) return null;
  return (
    <div
      data-testid="main-area-dump-bar"
      className="flex items-center gap-2 px-3 py-1.5 border-b border-[var(--md-border)] md-bg-secondary min-w-0"
    >
      <MainViewSwitcher />
      <DumpSelectionStrip />
    </div>
  );
}

/**
 * The aligned overlay restricted to a comparison pair: selects exactly the two
 * dumps (anchor = the first) and mounts the store-driven `HexOverlayPane`, so
 * the gutter stays the server-provided VA rather than a container offset.
 */
export function PairAlignedOverlay({ ids }: { ids: [string, string] }) {
  const setSelectedDumps = useDumpStore((s) => s.setSelectedDumps);
  const setActiveDump = useDumpStore((s) => s.setActiveDump);
  const setMainView = useDumpStore((s) => s.setMainView);
  const [first, second] = ids;
  // The pane is store-driven and takes no props, so it must not mount until the
  // pair selection is in the store (else it paints once with the old one).
  const pairApplied = useDumpStore(
    (s) =>
      s.mainView === "overlay" &&
      s.selectedDumpIds.length === 2 &&
      s.selectedDumpIds[0] === first &&
      s.selectedDumpIds[1] === second,
  );
  useEffect(() => {
    const before = useDumpStore.getState();
    const previous = {
      selected: before.selectedDumpIds,
      active: before.activeDumpId,
      mainView: before.mainView,
    };
    setSelectedDumps([first, second]);
    setActiveDump(first);
    // `useMslPaneCoordinate` only takes an .msl anchor off the "raw" view while
    // `mainView` is an N-dump layout; the aligned window REFUSES raw for .msl.
    setMainView("overlay");
    return () => {
      // Leaving the pair overlay must not strand the user on a shrunk N-dump
      // selection (mainView is persisted). Selection first: I-invariants
      // degrade mainView below two selected dumps.
      setSelectedDumps(previous.selected);
      if (previous.active) setActiveDump(previous.active);
      setMainView(previous.mainView);
    };
  }, [first, second, setSelectedDumps, setActiveDump, setMainView]);
  if (!pairApplied) return null;
  return <HexOverlayPane />;
}

function MainContent({ fullImage }: { fullImage: boolean }) {
  const { t } = useTranslation("layout");
  const inputMode = useAppStore((s) => s.inputMode);
  const inputPath = useAppStore((s) => s.inputPath);
  const { viewMode, comparisonDumpIds, dumps } = useDumpStore(
    useShallow((s) => ({
      viewMode: s.viewMode,
      comparisonDumpIds: s.comparisonDumpIds,
      dumps: s.dumps,
    })),
  );
  // `mainView` is the N-dump layout over the whole selection; `viewMode` above
  // is the legacy PAIRWISE switch driven by `comparisonDumpIds`. Two fields,
  // two components, deliberately not merged — see the dump-store comment.
  const mainView = useDumpStore((s) => s.mainView);
  const activeDump = useActiveDump();
  const path = inputPath;

  if (!path) {
    return (
      <div className="h-full p-4 overflow-auto flex items-center justify-center md-text-muted">
        <div className="text-center">
          <p className="text-lg mb-2">{t("workspaceReady")}</p>
          <p className="text-sm">{t("noPathSelected")}</p>
          <p className="text-xs mt-4 md-text-muted">
            {t("shortcutsHint")}
          </p>
        </div>
      </div>
    );
  }

  if (inputMode === "file") {
    if (!fullImage && (viewMode === "overlay" || viewMode === "comparison") && comparisonDumpIds) {
      const pathA = dumps.find((d) => d.id === comparisonDumpIds[0])?.path;
      const pathB = dumps.find((d) => d.id === comparisonDumpIds[1])?.path;
      if (pathA && pathB) {
        const dumpA = dumps.find((d) => d.id === comparisonDumpIds[0])!;
        const dumpB = dumps.find((d) => d.id === comparisonDumpIds[1])!;
        if (viewMode === "overlay" && pairOverlayKind(dumpA, dumpB) === "aligned") {
          return <PairAlignedOverlay ids={comparisonDumpIds} />;
        }
        return viewMode === "overlay"
          ? <HexOverlay pathA={pathA} pathB={pathB} />
          : <HexComparison pathA={pathA} pathB={pathB} />;
      }
      // A comparison target no longer resolves (e.g. a dump was removed).
      // Show an explicit message instead of silently falling through to
      // the single-dump hex view, which would be misleading.
      return (
        <div className="h-full p-4 overflow-auto flex items-center justify-center md-text-muted">
          <div className="text-center">
            <p className="text-lg mb-2">{t("comparisonUnavailable")}</p>
            <p className="text-sm">{t("comparisonUnavailableDetail", { viewMode })}</p>
          </div>
        </div>
      );
    }

    // The N-dump layouts are store-driven: they anchor on `activeDumpId` and
    // lay out the whole selection, so they take no path props. `reconcileSelection`
    // (I4) degrades `mainView` to "single" below two selected dumps, so neither
    // branch can be reached without something to lay out.
    if (!fullImage && mainView === "sideBySide") return <MultiHexViewer />;
    if (!fullImage && mainView === "overlay") return <HexOverlayPane />;

    const dumpPath = activeDump?.path ?? path;
    const fileSize = activeDump?.fileSize ?? 0;
    const format = activeDump?.format ?? "raw";
    return <HexViewer dumpPath={dumpPath} fileSize={fileSize} format={format} allowComparison={!fullImage} />;
  }

  return <DatasetOverview path={path} />;
}

function DetailPanel({ fullImage }: { fullImage: boolean }) {
  const { t } = useTranslation("layout");
  const neighborhoodOverlay = useHexStore((s) => s.activeNeighborhoodOverlay);
  const overlay = useHexStore((s) => s.activeStructureOverlay);
  const result = useAnalysisStore((s) => s.result);
  const mainView = useDumpStore((s) => s.mainView);
  const inputMode = useAppStore((s) => s.inputMode);

  // In the aligned overlay the detail panel answers the question the overlay
  // itself cannot: WHICH dumps disagree at the cursor. It outranks the
  // structure/neighborhood panels because the user is looking at a byte stream
  // whose whole point is the cross-dump comparison.
  if (!fullImage && mainView === "overlay" && inputMode === "file") {
    return <OverlayDetailPanel />;
  }

  if (!fullImage && neighborhoodOverlay) {
    return <NeighborhoodOverlayPanel />;
  }

  if (overlay) {
    return <StructureOverlayPanel variant="detail" />;
  }

  if (!result) {
    return (
      <div className="h-full p-3 overflow-auto md-bg-secondary">
        <h3 className="text-xs font-semibold uppercase tracking-wider mb-2 md-text-muted">{t("details")}</h3>
        <p className="text-sm md-text-secondary">
          {t("detailsHint")}
        </p>
      </div>
    );
  }
  const totalHits = result.libraries.reduce((s, l) => s + l.hits.length, 0);
  return (
    <div className="h-full p-3 overflow-auto md-bg-secondary text-xs space-y-2">
      <h3 className="text-xs font-semibold uppercase tracking-wider md-text-muted">{t("resultsSummary")}</h3>
      <p>{t("hitsAcrossLibraries", { hits: totalHits, libraries: result.libraries.length })}</p>
      {result.libraries.map((lib) => (
        <div key={lib.library} className="md-panel p-2">
          <span className="font-medium">{lib.library}</span>
          <span className="ml-2 md-text-muted">{t("libraryHits", { n: lib.hits.length })}</span>
        </div>
      ))}
    </div>
  );
}

/**
 * The overlay's right-hand panel: two questions, one at a time.
 *
 *   Byte    — "what does every dump hold AT THE CURSOR?"   (cursor-driven)
 *   Regions — "where is EVERY key candidate in this dump?" (class-driven)
 *
 * They are not variants of one view and they must not be stacked: the inspector
 * follows the cursor and the browser MOVES it, so a panel showing both would
 * scroll itself every time the user clicked a row. The tab lives in
 * `overlay-detail-store` rather than in local state because the control that
 * opens Regions is a category chip in the LEFT pane's legend.
 */
function OverlayDetailPanel() {
  const { t } = useTranslation("hex");
  const tab = useOverlayDetailStore((s) => s.tab);
  const setTab = useOverlayDetailStore((s) => s.setTab);

  return (
    <div className="h-full flex flex-col overflow-hidden md-bg-secondary">
      {/*
        The same `role="tablist"` idiom as `MainViewSwitcher` and
        `OverlayRenderModeSwitch`, deliberately rather than freshly invented:
        this workspace already has segmented groups, and a third one that
        behaved differently would teach a screen-reader user that this is a
        different kind of control.
      */}
      <div
        role="tablist"
        aria-label={t("regions.tabsLabel")}
        data-testid="overlay-detail-tabs"
        className="flex items-center shrink-0 text-xs border-b border-[var(--md-border)]"
      >
        {OVERLAY_DETAIL_TABS.map((name) => (
          <button
            key={name}
            role="tab"
            type="button"
            data-testid={`overlay-detail-tab-${name}`}
            aria-selected={tab === name}
            onClick={() => setTab(name)}
            className={
              "px-3 py-1 " +
              (tab === name
                ? "md-bg-accent md-text-on-accent"
                : "hover:bg-[var(--md-bg-hover)]")
            }
          >
            {t(name === "byte" ? "regions.tabByte" : "regions.tabRegions")}
          </button>
        ))}
      </div>
      <div className="flex-1 overflow-hidden">
        {tab === "byte" ? <OverlayByteInspector /> : <VarianceClassBrowser />}
      </div>
    </div>
  );
}

function BottomTabs({ context, vol3TargetRef, vol3RunRequest }: {
  context: WorkspaceMemoryContext;
  vol3TargetRef: (node: HTMLDivElement | null) => void;
  vol3RunRequest: number;
}) {
  const { t } = useTranslation("layout");
  const mode = useAppStore((s) => s.mode);
  const [tab, setTab] = useState<BottomTab>(mode === "heap" ? "heap" : "analysis");
  const totalHits = useResultsStore((s) => s.getTotalHitCount());
  const isRunning = useAnalysisStore((s) => s.isRunning);
  const pipelineStatus = usePipelineStore((s) => s.status);
  const pipelineRunning =
    pipelineStatus === "running" || pipelineStatus === "pending";
  const [prevHits, setPrevHits] = useState(totalHits);
  const activeDump = useActiveDump();
  const dumpPath = activeDump?.path ?? "";
  const availableDefs = visibleTabs(BOTTOM_TAB_DEFS, tabVisibilityOf(context, mode));
  const availableTabs: readonly BottomTab[] = availableDefs.map((def) => def.id);
  const [previousVol3Request, setPreviousVol3Request] = useState(vol3RunRequest);
  if (vol3RunRequest !== previousVol3Request) {
    setPreviousVol3Request(vol3RunRequest);
    if (availableTabs.includes("vol3-runs")) setTab("vol3-runs");
  }
  const activeTab = availableTabs.includes(tab) ? tab : "analysis";

  // The tab switches below react to store changes, so they adjust state
  // during render (each guarded by the value it last saw) instead of in
  // effects. Order matters: when several fire together the last one wins.
  // ``null`` until the first render so the initial flags count as a change.
  const runFlags = `${isRunning}|${pipelineRunning}`;
  const [prevRunFlags, setPrevRunFlags] = useState<string | null>(null);
  const [prevMode, setPrevMode] = useState(mode);

  // Auto-switch to analysis tab when analysis starts — except when a
  // pipeline task is running; the user is watching the Pipeline tab
  // and we must not steal focus from it.
  if (prevRunFlags !== runFlags) {
    setPrevRunFlags(runFlags);
    if (isRunning && !pipelineRunning) setTab("analysis");
  }

  // Reset tab when mode hides the current tab; entering heap mode opens
  // the heap panel.
  if (prevMode !== mode) {
    setPrevMode(mode);
    if (mode === "heap") setTab("heap");
    else if (!availableTabs.includes(tab)) setTab("analysis");
  }

  // "Verify with oracle" on a key-finder hit opens the Verify Key tab.
  const verifyRequestSeq = useKeyFinderStore((s) => s.verifyRequestSeq);
  const [prevVerifySeq, setPrevVerifySeq] = useState(verifyRequestSeq);
  if (prevVerifySeq !== verifyRequestSeq) {
    setPrevVerifySeq(verifyRequestSeq);
    if (availableTabs.includes("verify-key")) setTab("verify-key");
  }

  // Switch to results on new hits — but don't hijack the bottom tab on
  // first-hit notifications while a pipeline run owns the stage.
  if (prevHits !== totalHits) {
    setPrevHits(totalHits);
    if (!pipelineRunning && totalHits > 0) setTab("results");
  }

  // "afterFirstShow" panes (entropy, vas) keep their fetched state: once
  // shown they stay mounted, hidden, even while their tab is not offered.
  const [shownOnce, setShownOnce] = useState<readonly BottomTab[]>([]);
  const activeDef = availableDefs.find((def) => def.id === activeTab);
  if (activeDef?.mount === "afterFirstShow" && !shownOnce.includes(activeTab)) {
    setShownOnce([...shownOnce, activeTab]);
  }
  const isMounted = (def: (typeof BOTTOM_TAB_DEFS)[number]) =>
    def.id === activeTab
    || (def.mount === "whileVisible" && availableTabs.includes(def.id))
    || (def.mount === "afterFirstShow" && shownOnce.includes(def.id));

  return (
    <div data-tour-id="workspace-bottom" className="h-full flex flex-col md-bg-secondary">
      <div className="flex min-w-0 items-center gap-1 overflow-x-auto px-3 py-1.5 border-b border-[var(--md-border)]">
        {availableDefs.map((def, index) => (
          <div key={def.id} className="flex shrink-0 items-center gap-1">
          {startsGroup(availableDefs, index) && (
            <span className="px-1 text-[10px] font-semibold uppercase tracking-wide md-text-muted">
              {t(`tabGroups.${def.group}`)}
            </span>
          )}
          <button
            onClick={() => setTab(def.id)}
            data-testid={tabTestId(def)}
            className={`text-xs px-2 py-0.5 capitalize transition-colors flex items-center ${
              activeTab === def.id
                ? "font-semibold border-b-2 border-[var(--md-accent-blue)] bg-[var(--md-bg-hover)] rounded-t"
                : "md-text-secondary hover:bg-[var(--md-bg-hover)] rounded"
            }`}
          >
            {t(def.labelKey)}
            {def.Badge && <def.Badge />}
          </button>
          </div>
        ))}
      </div>
      {/* Focusable + labelled so keyboard users can scroll panels whose
          content has no focusable child (e.g. the entropy chart). */}
      <div
        className="flex-1 overflow-auto"
        tabIndex={0}
        role="region"
        aria-label={t("bottomPanelContentAria")}
        data-testid="workspace-bottom-pane"
      >
        {BOTTOM_TAB_DEFS.filter(isMounted).map(({ id, Pane, paneKey }) => Pane && (
          <Pane key={paneKey ?? id} active={id === activeTab} dumpPath={dumpPath} selectTab={setTab}
            vol3TargetRef={vol3TargetRef} />
        ))}
      </div>
    </div>
  );
}

/**
 * Names of the saved sessions, refreshed each time `active` turns true.
 *
 * Feeds the new-session dialog's "already exists and will be overwritten"
 * warning: the backend saves under the name as file stem and silently replaces
 * a same-named file. `SessionInfo.name` is that stem. Nothing is fetched until
 * the dialog opens, and a failed listing just leaves the warning off rather
 * than blocking the save.
 */
function useExistingSessionNames(active: boolean): readonly string[] {
  const { sessions, refresh } = useSessionLoader();
  useEffect(() => {
    if (active) refresh().catch(() => {});
  }, [active, refresh]);
  return useMemo(() => sessions.map((s) => s.name), [sessions]);
}

export function Workspace() {
  // Called once, here, on purpose: Ctrl+N is registered in this component while
  // the toolbar button lives two components away, so this is the nearest place
  // that can put BOTH on the same guarded entry point.
  const guard = useNewSessionGuard();
  useBeforeUnloadGuard();
  const existingSessionNames = useExistingSessionNames(guard.open);
  const sidebarRef = useRef<PanelImperativeHandle>(null);
  const context = useWorkspaceMemoryContext();
  const [agentOpen, setAgentOpen] = useState(false);
  const [imageSettingsRequest, setImageSettingsRequest] = useState(0);
  const [vol3Request, setVol3Request] = useState(0);
  const [requestedPlugin, setRequestedPlugin] = useState("");
  const [vol3RunRequest, setVol3RunRequest] = useState(0);
  const [vol3Target, setVol3Target] = useState<HTMLDivElement | null>(null);
  const showImageSettings = () => {
    setAgentOpen(false);
    sidebarRef.current?.expand();
    setImageSettingsRequest((value) => value + 1);
  };
  const showVol3 = useCallback((plugin = "") => {
    if (!context.msl && (!context.fullImage || context.kind !== "kernel" || !context.hasProfile)) return;
    setAgentOpen(false);
    sidebarRef.current?.expand();
    setRequestedPlugin(plugin);
    setVol3Request((value) => value + 1);
  }, [context.fullImage, context.hasProfile, context.kind, context.msl]);
  const openVol3Run = useCallback(() => setVol3RunRequest((value) => value + 1), []);

  const toggleSidebar = useCallback(() => {
    const panel = sidebarRef.current;
    if (!panel) return;
    if (panel.isCollapsed()) {
      panel.expand();
    } else {
      panel.collapse();
    }
  }, []);

  const handleCtrlS = useCallback(() => {
    // Goes through persistSession so the workspace is marked clean on success;
    // otherwise the guard would keep claiming there is unsaved work right after
    // the user saved.
    persistSession("autosave")
      .catch(() => {/* silently ignore autosave errors */});
  }, []);

  const shortcuts = useMemo(() => ({
    "ctrl+n": guard.requestNewSession,
    "ctrl+s": handleCtrlS,
    "ctrl+g": () => {
      const input = document.querySelector<HTMLInputElement>('input[placeholder="0x offset"]');
      input?.focus();
    },
    "ctrl+b": () => { if (!agentOpen) toggleSidebar(); },
    "ctrl+k": () => { if (!agentOpen) showVol3(); },
  }), [guard.requestNewSession, handleCtrlS, toggleSidebar, showVol3, agentOpen]);

  useKeyboardShortcuts(shortcuts);

  return (
    <div className="md-session-redesign h-screen flex flex-col" style={{ background: "var(--md-bg-primary)" }}>
      {!agentOpen && <Toolbar onNewSession={guard.requestNewSession} image={context.fullImage ? context.imagePath : ""}
        onImageSettings={showImageSettings} showHeap={!context.fullImage} />}
      {agentOpen && <div className="flex min-h-0 flex-1 flex-col"><AgentWorkspace onBack={() => setAgentOpen(false)} /></div>}
      <div hidden={agentOpen} className={agentOpen ? "" : "flex min-h-0 flex-1"}>
      <Group orientation="vertical" id="memdiver-v-layout" className="flex-1">
        <Panel id="top" defaultSize="72%" minSize="25%">
          <Group orientation="horizontal" id="memdiver-h-layout">
            <Panel
              id="sidebar"
              defaultSize="25%"
              minSize="10%"
              maxSize="40%"
              collapsible={true}
              collapsedSize="0%"
              panelRef={sidebarRef}
            >
              <Sidebar context={context} onAgent={() => setAgentOpen(true)}
                openVol3={openVol3Run} vol3Target={vol3Target} imageSettingsRequest={imageSettingsRequest} vol3Request={vol3Request} requestedPlugin={requestedPlugin} onProcessPlugin={showVol3} />
            </Panel>
            <ResizeHandle />
            <Panel id="main" defaultSize="45%" minSize="20%">
              <HexFocusBridge />
              {!context.fullImage && <HeapModeBridge />}
              <div data-tour-id="workspace-main" className="h-full flex flex-col min-h-0">
                <MainAreaDumpBar fullImage={context.fullImage} />
                <div className="flex-1 min-h-0">
                  <MainContent fullImage={context.fullImage} />
                </div>
              </div>
            </Panel>
            <ResizeHandle />
            <Panel
              id="detail"
              defaultSize="30%"
              minSize="8%"
              maxSize="45%"
              collapsible={true}
              collapsedSize="0%"
            >
              <div data-tour-id="workspace-detail" className="h-full">
                <DetailPanel fullImage={context.fullImage} />
              </div>
            </Panel>
          </Group>
        </Panel>
        <ResizeHandle orientation="horizontal" />
        <Panel id="bottom" defaultSize="28%" minSize="12%" maxSize="60%">
          <BottomTabs context={context} vol3TargetRef={setVol3Target} vol3RunRequest={vol3RunRequest} />
        </Panel>
      </Group>
      </div>
      <NotificationStack />
      {guard.open && <NewSessionDialog guard={guard} existingNames={existingSessionNames} />}
    </div>
  );
}
