import { Modal } from "@/components/common/Modal";
import { OpenFindingReference } from "@/components/finding-reference/FindingReferenceControls";
import type { RegisteredVol3Target } from "@/api/vol3";
import { ProcessCrossCheck } from "@/components/image/ProcessCrossCheck";
import { ImageHuntExtraction } from "@/components/pipeline/ImageHuntExtraction";
import PipelinePanel from "@/components/pipeline/PipelinePanel";
import { CohortHuntHistory } from "@/components/pipeline/results/CohortHuntHistory";
import { useEffect, useMemo, useRef, useState, useCallback } from "react";
import { useShallow } from "zustand/react/shallow";
import { useTranslation } from "react-i18next";
import { Panel, Group, Separator, type PanelImperativeHandle } from "react-resizable-panels";
import { ThemeToggle } from "@/components/ThemeToggle";
import { SettingsMenu } from "@/components/settings/SettingsMenu";
import { useImageStore, type ImageSubView } from "@/stores/image-store";
import { ImageBreadcrumb } from "@/components/image/ImageBreadcrumb";
import { KernelBannerFocus } from "@/components/image/KernelBannerFocus";
import { ImageOnlyMain } from "@/components/image/ImageOnlyMain";
import { ProcessInImageSection } from "@/components/image/ProcessInImageSection";
import { ProcessInventoryContext, useProcessInventoryController } from "@/components/image/useProcessInventory";
import { ProcessInventoryProgress } from "@/components/image/ProcessInventoryProgress";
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
import { HuntImageAddressSwitch } from "@/components/hex/HuntImageAddressSwitch";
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
import { ImageSelectionInspector } from "@/components/hex/ImageSelectionInspector";
import { useActiveDump } from "@/hooks/useActiveDump";
import { useInfiniteScrollSentinel } from "@/hooks/useInfiniteScrollSentinel";
import { NotificationStack } from "@/components/NotificationStack";
import { usePipelineStore } from "@/stores/pipeline-store";
import { useNewSessionGuard } from "@/hooks/useNewSessionGuard";
import { useSessionLoader } from "@/hooks/useSessionLoader";
import { useBeforeUnloadGuard } from "@/hooks/useBeforeUnloadGuard";
import { NewSessionDialog } from "@/components/session/NewSessionDialog";
import { persistSession } from "@/utils/session-persistence";
import { AgentWorkspace, type AssistantFinding } from "@/components/agent/AgentWorkspace";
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

function Toolbar({ onFindingOpen, onNewSession, image, onImageSettings, showHeap, agentOpen, onAgent }: {
  onFindingOpen: () => void;
  onNewSession: () => void;
  image: string;
  onImageSettings: () => void;
  showHeap: boolean;
  agentOpen: boolean;
  onAgent: () => void;
}) {
  const { t } = useTranslation("layout");
  const mode = useAppStore((state) => state.mode);
  const [notebook, setNotebook] = useState<Awaited<ReturnType<typeof getNotebookStatus>>>();
  const [notebookDialog, setNotebookDialog] = useState(false);
  const refreshNotebook = () => {
    void getNotebookStatus().then(setNotebook).catch(() => {
      setNotebook({ available: false, error: "Could not check notebook availability." });
    });
  };
  useEffect(refreshNotebook, []);
  return (
    <div data-tour-id="workspace-toolbar" className="flex min-h-[52px] flex-wrap items-center justify-between gap-2 border-b border-t-[3px] border-b-[var(--md-border)] px-4 py-1 md-bg-secondary"
      style={{ borderTopColor: MODE_ACCENT[mode === "heap" && !showHeap ? "exploration" : mode] }}>
      <div className="flex items-center gap-2">
        <img src="/memdiver-logo.svg" alt="" className="h-6 w-6" />
        <span className="font-bold md-text-accent text-sm">MemDiver</span>
        <ModeBanner showHeap={showHeap} />
        <button type="button" aria-expanded={agentOpen} data-testid="tab-agent" aria-controls="workspace-assistant" onClick={onAgent}
          className="flex min-h-8 items-center gap-1.5 rounded-md border border-[var(--md-border)] px-2 text-xs hover:bg-[var(--md-bg-hover)] aria-expanded:bg-[var(--md-bg-hover)]">
          <WorkspaceIcon name="agent" />
          {t("tabs.agent")}
        </button>
        <OpenFindingReference onOpen={onFindingOpen} />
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
        {notebook?.available ? (
          <a
            href="/notebook/"
            target="_blank"
            rel="noopener"
            className="text-xs px-2 py-1 rounded hover:bg-[var(--md-bg-hover)] transition-colors md-text-secondary"
            title={t("openNotebookTitle")}
          >
            {t("openNotebook")}
          </a>
        ) : (
          <button type="button" className="text-xs px-2 py-1 md-text-secondary" onClick={() => setNotebookDialog(true)}>
            {t("openNotebook")}
          </button>
        )}
        {notebookDialog && (
          <Modal title="Marimo research notebook" onClose={() => setNotebookDialog(false)}>
            <p>The Marimo research workspace is in early development.</p>
            {notebook?.available ? (
              <a href="/notebook/" target="_blank" rel="noopener">{t("openNotebook")}</a>
            ) : notebook?.reason === "missing_dependency" ? (
              <>
                <p>Install Marimo in the Python environment that starts MemDiver, then restart MemDiver.</p>
                <pre><code>python -m pip install "memdiver[marimo]"</code></pre>
              </>
            ) : (
              <>
                <p>{notebook?.error ?? "Checking notebook availability…"}</p>
                <button type="button" onClick={refreshNotebook}>Retry</button>
              </>
            )}
          </Modal>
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
  return <svg width="20" height="20" className="shrink-0" aria-hidden="true">
    <use href={`/workspace-icons.svg#md-nav-${name}`} />
  </svg>;
}

function Sidebar({ context, openHunt, huntOpen, onCloseHunt, openVol3, vol3Target, imageSettingsRequest, vol3Request, requestedPlugin, requestedSource, onProcessPlugin, onCrossCheck }: {
  context: WorkspaceMemoryContext;
  openHunt: () => void;
  huntOpen: boolean;
  onCloseHunt: () => void;
  openVol3: () => void;
  vol3Target: HTMLElement | null;
  imageSettingsRequest: number;
  vol3Request: number;
  requestedPlugin: string;
  requestedSource?: RegisteredVol3Target;
  onProcessPlugin: (plugin: string) => void;
  onCrossCheck: (viewPath: string) => void;
}) {
  const { t } = useTranslation("layout");
  const mode = useAppStore((s) => s.mode);
  const { activePath, imageSession } = context;
  const mainView = useDumpStore((s) => s.mainView);
  const consensus = !imageSession && mainView === "overlay";
  const [sideTab, setSideTab] = useState<SideTab>(imageSession ? "image" : consensus ? "dumps" : mode === "heap" ? "heap" : "bookmarks");
  const [previousConsensus, setPreviousConsensus] = useState(consensus);
  if (previousConsensus !== consensus) {
    setPreviousConsensus(consensus);
    if (consensus) setSideTab("dumps");
  }
  const sideDefs = visibleTabs(SIDE_TAB_DEFS, tabVisibilityOf(context, mode));
  const sideTabs: SideTab[] = sideDefs.map((def) => def.id);
  const selected = sideTabs.includes(sideTab) ? sideTab : imageSession ? "image" : "bookmarks";
  // vol3 follows its target view: switching between process sub-views keeps the kernel's pane.
  const vol3Key = context.vol3ViewPath || activePath;
  const [openedVol3Path, setOpenedVol3Path] = useState("");
  if ((selected === "vol3" || (selected === "processes" && context.kernelWithProfile))
      && openedVol3Path !== vol3Key) setOpenedVol3Path(vol3Key);
  const [lastRequest, setLastRequest] = useState(imageSettingsRequest);
  if (lastRequest !== imageSettingsRequest) {
    setLastRequest(imageSettingsRequest);
    if (imageSession) setSideTab("image");
  }
  // "Show in RAM Map" from a process sub-view: the RAM Map lives in the image pane.
  const ramMapRequest = useImageStore((s) => s.ramMapRequest);
  const [lastRamMapRequest, setLastRamMapRequest] = useState(ramMapRequest);
  if (lastRamMapRequest !== ramMapRequest) {
    setLastRamMapRequest(ramMapRequest);
    if (ramMapRequest && imageSession) setSideTab("image");
  }
  const [lastVol3Request, setLastVol3Request] = useState(vol3Request);
  if (lastVol3Request !== vol3Request) {
    setLastVol3Request(vol3Request);
    if (sideTabs.includes("vol3")) setSideTab("vol3");
  }
  const [previousMode, setPreviousMode] = useState(mode);
  if (previousMode !== mode) {
    setPreviousMode(mode);
    if (mode === "heap" && !imageSession) setSideTab("heap");
  }
  // Keyed on the image SESSION: opening a process sub-view keeps the selected image tab.
  const [previousContext, setPreviousContext] = useState(imageSession);
  if (previousContext !== imageSession) {
    setPreviousContext(imageSession);
    setSideTab(imageSession ? "image" : "bookmarks");
  }
  const activeDump = useActiveDump();
  const dumpPath = activeDump?.path ?? "";
  // "afterFirstShow" panes (vol3) stay mounted once the guard above has
  // recorded that they were opened for the active dump.
  const isMounted = (def: (typeof sideDefs)[number]) =>
    def.mount === "afterFirstShow" ? openedVol3Path === vol3Key : def.mount === "whileVisible" || selected === def.id;
  const vol3 = { resultsTarget: vol3Target, openRuns: openVol3, requestedPlugin, requestedSource, requestId: vol3Request };

  return (
    <div data-tour-id="workspace-sidebar" className="grid h-full min-w-0 grid-cols-[auto_minmax(0,1fr)] overflow-hidden md-bg-secondary">
      <nav aria-label={t("workspaceTools")} className="flex w-[76px] shrink-0 flex-col overflow-y-auto border-r border-[var(--md-border)] px-1 py-2">
        <button type="button" onClick={openHunt} aria-pressed={huntOpen}
          className="my-0.5 flex min-h-10 flex-col items-center justify-center gap-0.5 rounded-md px-1.5 py-1 text-[11px] md-text-secondary hover:bg-[var(--md-bg-hover)] aria-pressed:bg-[var(--md-bg-selected)] aria-pressed:text-[var(--md-text-primary)]!">
          <WorkspaceIcon name="hunt" />
          {t("keyHunt")}
        </button>
        {sideDefs.map((def) => (
          <button
            key={def.id}
            onClick={() => { onCloseHunt(); setSideTab(def.id); }}
            title={t(def.labelKey)}
            aria-pressed={!huntOpen && selected === def.id}
            data-testid={tabTestId(def)}
            className={`my-0.5 flex min-h-10 flex-col items-center justify-center gap-0.5 rounded-md px-1.5 py-1 text-[11px] leading-tight transition-colors ${
              !huntOpen && selected === def.id ? "bg-[var(--md-bg-selected)] text-[var(--md-text-primary)]" : "md-text-secondary hover:bg-[var(--md-bg-hover)]"
            }`}
          >
            {def.icon && <WorkspaceIcon name={def.icon} />}
            {t(def.labelKey)}
          </button>
        ))}
      </nav>
      <div className="min-w-0 overflow-auto" data-testid="workspace-side-pane">
        {huntOpen && <CohortHuntHistory />}
        <div hidden={huntOpen} className="h-full">
          {sideDefs.filter(isMounted).map(({ id, Pane, paneKey }) => Pane && (
            <Pane key={paneKey ?? id} tabId={id} active={!huntOpen && selected === id} context={context} dumpPath={dumpPath}
              vol3={vol3} onProcessPlugin={onProcessPlugin} onCrossCheck={onCrossCheck} />
          ))}
        </div>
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
              className="w-full text-xs md-text-secondary px-2 py-1 mt-2 rounded md-panel hover:bg-[var(--md-bg-hover)]! disabled:opacity-50"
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
  const activeDump = useActiveDump();
  if (fullImage || (inputMode !== "file" && !activeDump)) return null;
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

function MainContent({ fullImage, imageOnly = false, differencesTarget }: {
  fullImage: boolean;
  /** An image view: no bytes to show (the image is read by `vol` subprocesses only). */
  imageOnly?: boolean;
  differencesTarget?: HTMLElement | null;
}) {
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

  if (imageOnly) return <ImageOnlyMain />;

  if (inputMode === "file" || activeDump) {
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
    if (!fullImage && mainView === "overlay") return <HexOverlayPane differencesTarget={differencesTarget} />;

    const dumpPath = activeDump?.path ?? path;
    const fileSize = activeDump?.fileSize ?? 0;
    const format = activeDump?.format ?? "raw";
    return <HexViewer dumpPath={dumpPath} fileSize={fileSize} format={format} allowComparison={!fullImage} />;
  }

  return <DatasetOverview path={path} />;
}

function DetailPanel({ fullImage, subView }: { fullImage: boolean; subView: ImageSubView | null }) {
  const { t } = useTranslation("layout");
  const neighborhoodOverlay = useHexStore((s) => s.activeNeighborhoodOverlay);
  const overlay = useHexStore((s) => s.activeStructureOverlay);
  const result = useAnalysisStore((s) => s.result);
  const mainView = useDumpStore((s) => s.mainView);
  const inputMode = useAppStore((s) => s.inputMode);
  const activeDump = useActiveDump();

  // In the aligned overlay the detail panel answers the question the overlay
  // itself cannot: WHICH dumps disagree at the cursor. It outranks the
  // structure/neighborhood panels because the user is looking at a byte stream
  // whose whole point is the cross-dump comparison.
  if (!fullImage && mainView === "overlay" && (inputMode === "file" || activeDump)) {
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
      <div role="region" tabIndex={0} aria-label={t("details")} className="h-full overflow-auto md-bg-secondary">
        {subView && <ProcessInImageSection subView={subView} />}
        {fullImage && <ImageSelectionInspector />}
        <div className="p-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider mb-2 md-text-muted">{t("details")}</h3>
          <p className="text-sm md-text-secondary">{t("detailsHint")}</p>
        </div>
      </div>
    );
  }
  const totalHits = result.libraries.reduce((s, l) => s + l.hits.length, 0);
  return (
    <div role="region" tabIndex={0} aria-label={t("resultsSummary")} className="h-full p-3 overflow-auto md-bg-secondary text-xs space-y-2">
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

function BottomTabs({ context, vol3TargetRef, vol3RunRequest, openHunt, crossCheck, onCloseCrossCheck }: {
  context: WorkspaceMemoryContext;
  vol3TargetRef: (node: HTMLDivElement | null) => void;
  vol3RunRequest: number;
  crossCheck: string | null;
  onCloseCrossCheck: () => void;
  openHunt: () => void;
}) {
  const { t } = useTranslation("layout");
  const mode = useAppStore((s) => s.mode);
  const [tab, setTab] = useState<BottomTab>(mode === "heap" ? "heap" : "analysis");
  const totalHits = useResultsStore((s) => s.getTotalHitCount());
  const isRunning = useAnalysisStore((s) => s.isRunning);
  const taskId = usePipelineStore((s) => s.taskId);
  const pipelineStatus = usePipelineStore((s) => s.status);
  const pipelineRunning =
    pipelineStatus === "running" || pipelineStatus === "pending";
  const [prevHits, setPrevHits] = useState(totalHits);
  const activeDump = useActiveDump();
  const dumpPath = activeDump?.path ?? "";
  const availableDefs = visibleTabs(BOTTOM_TAB_DEFS, tabVisibilityOf(context, mode));
  const explorationPanelCount = mode === "verification"
    ? visibleTabs(BOTTOM_TAB_DEFS, tabVisibilityOf(context, "exploration")).filter((def) => def.group === "explore").length
    : 0;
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
  const [unvisitedTabs, setUnvisitedTabs] = useState<readonly BottomTab[]>([]);
  if (unvisitedTabs.includes(activeTab)) {
    setUnvisitedTabs(unvisitedTabs.filter((id) => id !== activeTab));
  }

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
    const previouslyVisible = visibleTabs(BOTTOM_TAB_DEFS, tabVisibilityOf(context, prevMode));
    setUnvisitedTabs(availableTabs.filter((id) =>
      unvisitedTabs.includes(id) || !previouslyVisible.some((def) => def.id === id)));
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
      <div className="flex min-h-10 min-w-0 items-center gap-1 overflow-x-auto px-3 py-1.5 border-b border-[var(--md-border)]">
        {availableDefs.map((def, index) => (
          <div key={def.id} className="flex shrink-0 items-center gap-1">
          {startsGroup(availableDefs, index) && (
            <span className="px-1 text-[10px] font-semibold uppercase tracking-wide md-text-muted">
              {t(`tabGroups.${def.group}`)}
            </span>
          )}
          <button
            onClick={() => {
              setTab(def.id);
              if (def.id === "pipeline") openHunt();
            }}
            data-testid={tabTestId(def)}
            aria-pressed={activeTab === def.id}
            style={activeTab === def.id ? { borderBottomColor: MODE_ACCENT[mode] } : undefined}
            className={`text-xs px-2 py-0.5 capitalize transition-colors flex items-center ${
              activeTab === def.id
                ? "font-semibold border-b-2 border-[var(--md-accent-blue)] bg-[var(--md-bg-hover)] rounded-t"
                : "md-text-secondary hover:bg-[var(--md-bg-hover)] rounded"
            }`}
          >
            {t(def.labelKey)}
            {def.Badge && <def.Badge />}
            {unvisitedTabs.includes(def.id) && <span className="ml-1 inline-block size-1.5 rounded-full"
              title={t("newPanel")} aria-label={t("newPanel")} style={{ background: MODE_ACCENT[mode] }} />}
          </button>
          </div>
        ))}
        {explorationPanelCount > 0 && <span className="ml-1 shrink-0 rounded border border-[var(--md-border)] px-1.5 py-0.5 text-xs md-text-secondary">
          {t("explorationPanelCount", { count: explorationPanelCount })}
        </span>}
      </div>
      {/* Focusable + labelled so keyboard users can scroll panels whose
          content has no focusable child (e.g. the entropy chart). */}
      <div
        className="min-h-0 flex-1 overflow-auto"
        tabIndex={0}
        role="region"
        aria-label={t("bottomPanelContentAria")}
        data-testid="workspace-bottom-pane"
      >
        {activeTab === "pipeline" && <div className="flex items-center gap-3 p-3">
          <span className="md-text-secondary">{taskId ? t(`huntStatus.${pipelineStatus}`) : t("noHuntRuns")}</span>
          <button type="button" onClick={openHunt} className="rounded-md border border-[var(--md-border)] px-3 py-1 text-xs hover:bg-[var(--md-bg-hover)]">
            {t("openHunt")}
          </button>
        </div>}
        {crossCheck && <div hidden={activeTab !== "vol3-runs"}>
          <ProcessCrossCheck inline key={crossCheck} viewPath={crossCheck} onClose={onCloseCrossCheck} />
        </div>}
        {BOTTOM_TAB_DEFS.filter((def) => def.id !== "pipeline" && isMounted(def)).map(({ id, Pane, paneKey }) => Pane && (
          <Pane key={paneKey ?? id} active={id === activeTab && !(id === "vol3-runs" && crossCheck)} dumpPath={dumpPath} selectTab={setTab}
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
  const { t } = useTranslation("layout");
  // Called once, here, on purpose: Ctrl+N is registered in this component while
  // the toolbar button lives two components away, so this is the nearest place
  // that can put BOTH on the same guarded entry point.
  const guard = useNewSessionGuard();
  useBeforeUnloadGuard();
  const existingSessionNames = useExistingSessionNames(guard.open);
  const sidebarRef = useRef<PanelImperativeHandle>(null);
  const detailRef = useRef<PanelImperativeHandle>(null);
  const detailWasExpanded = useRef<boolean | null>(null);
  const context = useWorkspaceMemoryContext();
  const processInventory = useProcessInventoryController({
    viewPath: context.imageSession ? context.vol3ViewPath : "",
    imageOnly: context.imageOnly,
    nativeEligible: context.kernelWithProfile,
  });
  const [huntOpen, setHuntOpen] = useState(false);
  const [differencesTarget, setDifferencesTarget] = useState<HTMLDivElement | null>(null);
  const selectedHuntHit = usePipelineStore((state) => state.hits[state.selectedHit]);
  const huntReferencePath = usePipelineStore((state) => state.form.sourcePaths[0]);
  const hexFocus = useAppStore((state) => state.hexFocus);
  const [previousHexFocus, setPreviousHexFocus] = useState(hexFocus);
  const [huntHitOpen, setHuntHitOpen] = useState(false);
  const [openedFinding, setOpenedFinding] = useState<AssistantFinding>();
  const assistantFinding: AssistantFinding | undefined = huntOpen
    ? selectedHuntHit && huntReferencePath ? {
      capture: baseName(huntReferencePath),
      capturePath: huntReferencePath,
      address: `0x${selectedHuntHit.offset.toString(16)}`,
      coordinate: "aligned",
      length: selectedHuntHit.size,
      verified: selectedHuntHit.verified === true,
    } : undefined
    : openedFinding;
  const [huntFindingFocus, setHuntFindingFocus] = useState<typeof hexFocus>(null);
  if (previousHexFocus !== hexFocus) {
    setPreviousHexFocus(hexFocus);
    if (hexFocus && huntOpen) {
      setHuntHitOpen(true);
      setHuntFindingFocus(hexFocus);
      const pipeline = usePipelineStore.getState();
      const hit = pipeline.hits[pipeline.selectedHit];
      const location = hexFocus.huntLocation;
      const source = location?.capture_path ?? hexFocus.dumpPath ?? context.activePath;
      setOpenedFinding(hit ? {
        capture: baseName(source),
        capturePath: source,
        address: location?.virtual_address ?? `0x${hit.offset.toString(16)}`,
        coordinate: location ? "virtual" : "aligned",
        region: location?.region,
        length: hit.size,
        verified: hit.verified === true,
      } : undefined);
      setHuntOpen(false);
    }
  }
  const [huntMounted, setHuntMounted] = useState(false);
  const extractionFolder = useAppStore((state) => state.captureFolder?.kind === "memory-images" &&
    state.captureFolder.extraction_pending ? state.captureFolder : null);
  const captureIssues = useAppStore((state) => state.captureIssues);
  const checkCaptureFolder = useAppStore((state) => state.checkCaptureFolder);
  const pendingWorkspaceTool = useAppStore((state) => state.pendingWorkspaceTool);
  const openHunt = useCallback(() => {
    if (Object.keys(useAppStore.getState().captureIssues).length > 0) return;
    const pipeline = usePipelineStore.getState();
    const dumps = useDumpStore.getState().dumps;
    if (!pipeline.taskId && !pipeline.form.sourcePaths.length && dumps.length > 1) {
      pipeline.updateForm({ sourcePaths: dumps.map((dump) => dump.path) });
    }
    setHuntMounted(true);
    setHuntOpen(true);
  }, []);
  useEffect(() => {
    if (!pendingWorkspaceTool) return;
    let cancelled = false;
    queueMicrotask(() => {
      if (cancelled || useAppStore.getState().pendingWorkspaceTool !== pendingWorkspaceTool) return;
      if (pendingWorkspaceTool === "key-hunt") {
        openHunt();
      } else {
        const dumps = useDumpStore.getState();
        if (!useAppStore.getState().captureFolder) dumps.setSelectedDumps(dumps.dumps.map((dump) => dump.id));
        dumps.setMainView("overlay");
      }
      useAppStore.getState().setPendingWorkspaceTool(null);
    });
    return () => { cancelled = true; };
  }, [openHunt, pendingWorkspaceTool]);
  const [agentOpen, setAgentOpen] = useState(false);
  const [agentMounted, setAgentMounted] = useState(false);
  const [agentDraft, setAgentDraft] = useState<{ text: string }>();
  useEffect(() => {
    const detail = detailRef.current;
    if (!detail) return;
    if (huntOpen || agentOpen) {
      detailWasExpanded.current ??= !detail.isCollapsed();
      if (agentOpen) detail.expand();
      else detail.collapse();
    } else if (detailWasExpanded.current !== null) {
      if (detailWasExpanded.current) detail.expand();
      else detail.collapse();
      detailWasExpanded.current = null;
    }
  }, [huntOpen, agentOpen]);
  const toggleAgent = () => {
    setAgentMounted(true);
    setAgentOpen((open) => !open);
  };
  const askAboutFinding = () => {
    const text = openedFinding ? t("askAssistantFinding", {
      ...openedFinding,
      capture: openedFinding.capturePath || openedFinding.capture,
      coordinate: t(`findingCoordinate.${openedFinding.coordinate}`),
    }) : t("askAssistantSelected");
    setAgentDraft({ text });
    setAgentMounted(true);
    setAgentOpen(true);
  };
  const [imageSettingsRequest, setImageSettingsRequest] = useState(0);
  const [vol3Request, setVol3Request] = useState(0);
  const [requestedPlugin, setRequestedPlugin] = useState("");
  const [requestedSource, setRequestedSource] = useState<RegisteredVol3Target>();
  const [vol3RunRequest, setVol3RunRequest] = useState(0);
  const [vol3Target, setVol3Target] = useState<HTMLDivElement | null>(null);
  const showImageSettings = () => {
    setHuntOpen(false);
    sidebarRef.current?.expand();
    setImageSettingsRequest((value) => value + 1);
  };
  const showVol3 = useCallback((plugin = "") => {
    if (!context.msl && (!context.imageSession || !context.kernelWithProfile)) return;
    setHuntOpen(false);
    sidebarRef.current?.expand();
    setRequestedPlugin(plugin);
    setRequestedSource(undefined);
    setVol3Request((value) => value + 1);
  }, [context.imageSession, context.kernelWithProfile, context.msl]);
  const canOpenRegistered = context.imageSession && context.kernelWithProfile;
  const openRegistered = (target: RegisteredVol3Target) => {
    showVol3();
    useImageStore.getState().setCaseDir(target.caseDir);
    setRequestedSource(target);
  };
  const [crossCheck, setCrossCheck] = useState<string | null>(null);
  const openVol3Run = useCallback(() => {
    setCrossCheck(null);
    setVol3RunRequest((value) => value + 1);
  }, []);
  const openCrossCheck = (path: string) => {
    setCrossCheck(path);
    setVol3RunRequest((value) => value + 1);
  };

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
    "ctrl+b": toggleSidebar,
    "ctrl+k": () => showVol3(),
  }), [guard.requestNewSession, handleCtrlS, toggleSidebar, showVol3]);

  useKeyboardShortcuts(shortcuts);

  return (
    <ProcessInventoryContext.Provider value={processInventory}>
    <div className="md-session-redesign h-screen flex flex-col" style={{ background: "var(--md-bg-primary)" }}>
      <Toolbar onFindingOpen={() => { setHuntOpen(false); setAgentOpen(false); }} onNewSession={guard.requestNewSession} image={context.imageSession ? context.imagePath : ""}
        onImageSettings={showImageSettings} showHeap={!context.imageSession} agentOpen={agentOpen} onAgent={toggleAgent} />
      <div className="flex min-h-0 flex-1">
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
              <Sidebar context={context} openHunt={openHunt} huntOpen={huntOpen} onCloseHunt={() => setHuntOpen(false)}
                openVol3={openVol3Run} vol3Target={vol3Target} imageSettingsRequest={imageSettingsRequest} vol3Request={vol3Request} requestedPlugin={requestedPlugin} requestedSource={requestedSource} onProcessPlugin={showVol3} onCrossCheck={openCrossCheck} />
            </Panel>
            <ResizeHandle />
            <Panel id="main" defaultSize={context.imageSession ? "55%" : "49%"} minSize="20%">
              <HexFocusBridge />
              <KernelBannerFocus activePath={context.activePath} />
              <div data-tour-id="workspace-main" className="h-full flex flex-col min-h-0">
                {!context.imageSession && <HeapModeBridge />}
                {Object.keys(captureIssues).length > 0 && <ul className="max-h-28 overflow-auto border-b border-[var(--md-border)] p-2 text-xs" aria-label={t("captureIssues.title")}>
                  {Object.entries(captureIssues).map(([path, issue]) => <li key={path} className="flex items-center justify-between gap-2 py-1">
                    <span title={path}>{t(`captureIssues.${issue}`, { name: baseName(path) })}</span>
                    <button type="button" className="rounded px-2 py-1 md-text-accent hover:bg-[var(--md-bg-hover)]"
                      onClick={() => void checkCaptureFolder(path)}>{t("captureIssues.recheck", { name: baseName(path) })}</button>
                  </li>)}
                </ul>}
                {huntMounted && <div className="flex items-center gap-2 border-b border-[var(--md-border)] px-2 py-1 text-xs">
                  <button type="button" className="rounded px-2 py-1 aria-pressed:bg-[var(--md-bg-hover)]" aria-pressed={!huntOpen} onClick={() => setHuntOpen(false)}>{t("memoryView")}</button>
                  <button type="button" className="rounded px-2 py-1 aria-pressed:bg-[var(--md-bg-hover)]" aria-pressed={huntOpen} onClick={openHunt}>{t("keyHunt")}</button>
                </div>}
                <div hidden={huntOpen} className={huntOpen ? "" : "flex min-h-0 flex-1 flex-col"}>
                  {huntHitOpen && <div className="flex items-center justify-between border-b border-[var(--md-border)] px-3 py-1 text-xs md-bg-secondary">
                    <span className="font-semibold">{t("huntHit")}</span>
                    {huntFindingFocus?.huntImage && <HuntImageAddressSwitch key={`${huntFindingFocus.dumpPath}:${huntFindingFocus.offset}`}
                      location={huntFindingFocus.huntImage} length={huntFindingFocus.length} activePath={context.activePath} />}
                    <div className="flex flex-wrap gap-2">
                      <button type="button" onClick={askAboutFinding} className="rounded px-2 py-1 md-text-accent hover:bg-[var(--md-bg-hover)]">{t("askAssistant")}</button>
                      <button type="button" onClick={openHunt} className="rounded px-2 py-1 md-text-accent hover:bg-[var(--md-bg-hover)]">{t("backToHunt")}</button>
                    </div>
                  </div>}
                  {context.imageSession
                    ? <ImageBreadcrumb context={context} onShowImage={showImageSettings} />
                    : <MainAreaDumpBar fullImage={false} />}
                  {/* An image session is always one view at a time: the N-dump layouts stay stored, not shown. */}
                  <div className="flex-1 min-h-0"><MainContent fullImage={context.imageSession} imageOnly={context.kind === "image"} differencesTarget={differencesTarget} /></div>
                </div>
                {huntMounted && <div hidden={!huntOpen} className="min-h-0 flex-1 overflow-auto">{extractionFolder
                  ? <ImageHuntExtraction key={extractionFolder.path} folder={extractionFolder} />
                  : <PipelinePanel onOpenRegistered={canOpenRegistered ? openRegistered : undefined} />}</div>}
              </div>
            </Panel>
            <ResizeHandle />
            <Panel
              id="detail"
              defaultSize={context.imageSession ? "20%" : "26%"}
              minSize="8%"
              maxSize="45%"
              collapsible={true}
              collapsedSize="0%"
              panelRef={detailRef}
            >
              <div data-tour-id="workspace-detail" className="h-full">
                <div hidden={!agentOpen} id="workspace-assistant" className="h-full">
                  {agentMounted && <AgentWorkspace onBack={() => setAgentOpen(false)} suggestedDraft={agentDraft} finding={assistantFinding}
                    view={context.activePath || context.imagePath ? {
                      label: baseName(context.activePath || context.imagePath),
                      path: context.activePath || context.imagePath,
                      image: !!context.imagePath || context.fullImage,
                    } : undefined} />}
                </div>
                <div hidden={agentOpen} className={agentOpen ? "" : "flex h-full min-h-0 flex-col"}>
                  <div ref={setDifferencesTarget} hidden={huntOpen} className="shrink-0" />
                  <div className="min-h-0 flex-1"><DetailPanel fullImage={context.imageSession} subView={context.subView} /></div>
                </div>
              </div>
            </Panel>
          </Group>
        </Panel>
        <ResizeHandle orientation="horizontal" />
        <Panel id="bottom" defaultSize="28%" minSize="12%" maxSize="60%">
          <BottomTabs context={context} vol3TargetRef={setVol3Target} vol3RunRequest={vol3RunRequest} openHunt={openHunt}
            crossCheck={crossCheck === context.activePath ? crossCheck : null} onCloseCrossCheck={() => setCrossCheck(null)} />
        </Panel>
      </Group>
      </div>
      <NotificationStack />
      <ProcessInventoryProgress />
      {guard.open && <NewSessionDialog guard={guard} existingNames={existingSessionNames} />}
    </div>
    </ProcessInventoryContext.Provider>
  );
}
