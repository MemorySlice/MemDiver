import type { RegisteredVol3Target } from "@/api/vol3";
/**
 * The pane each workspace tab shows, one small component per tab, so the tab
 * registry (`workspace-tabs.ts`) can name a component instead of the Sidebar
 * and BottomTabs each keeping a `selected === "x" && <Panel/>` chain. The
 * bodies are the JSX those chains held, moved without change.
 */
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";
import { AnalysisPanel } from "@/components/analysis/AnalysisPanel";
import { ConsensusBuilder } from "@/components/analysis/ConsensusBuilder";
import { ConsensusReferenceCheck } from "@/components/analysis/ConsensusReferenceCheck";
import { BlockNavigator } from "@/components/blocks/BlockNavigator";
import { CandidatePanel } from "@/components/charts/CandidatePanel";
import { ConsensusChart } from "@/components/charts/ConsensusChart";
import { ConvergenceChart } from "@/components/charts/ConvergenceChart";
import { VarianceMap } from "@/components/charts/VarianceMap";
import { DumpList } from "@/components/dumps/DumpList";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { ExperimentPanel } from "@/components/experiment/ExperimentPanel";
import { FormatNavigator } from "@/components/format/FormatNavigator";
import { HeapOverview } from "@/components/heap/HeapOverview";
import { HeapPanel } from "@/components/heap/HeapPanel";
import { ImagePanel } from "@/components/image/ImagePanel";
import { ImageOnlyPanel } from "@/components/image/ImageOnlyPanel";
import { BookmarkList } from "@/components/investigation/BookmarkList";
import { InvestigationPanel } from "@/components/investigation/InvestigationPanel";
import { IsfBuilder } from "@/components/isf/IsfBuilder";
import { KeyFindersPanel } from "@/components/keyfinders/KeyFindersPanel";
import { ConnectionList } from "@/components/msl/ConnectionList";
import { HandleList } from "@/components/msl/HandleList";
import { ModuleIndex } from "@/components/msl/ModuleIndex";
import { ModuleList } from "@/components/msl/ModuleList";
import { ProcessList } from "@/components/msl/ProcessList";
import { ReservedBlocksList } from "@/components/msl/ReservedBlocksList";
import PipelinePanel from "@/components/pipeline/PipelinePanel";
import { ArchitectPlaceholder } from "@/components/research/ArchitectPlaceholder";
import { ScanResultsPanel } from "@/components/results/ScanResultsPanel";
import { ObjectModelPanel } from "@/components/semantic/ObjectModelPanel";
import { SessionInfoPanel } from "@/components/session/SessionInfoPanel";
import { SessionManager } from "@/components/session/SessionManager";
import { StringsWorkbench } from "@/components/strings/StringsWorkbench";
import { StructureList } from "@/components/structures/StructureList";
import { FileUpload } from "@/components/upload/FileUpload";
import { KeyVerificationPanel } from "@/components/verification/KeyVerificationPanel";
import { Vol3Panel } from "@/components/vol3/Vol3Panel";
import { YaraPanel } from "@/components/yara/YaraPanel";
import { useAnalysisStore } from "@/stores/analysis-store";
import { useHexStore } from "@/stores/hex-store";
import { useResultsStore } from "@/stores/results-store";
import type { WorkspaceMemoryContext } from "./workspace-context";
import type { BottomTab } from "./workspace-tabs";

/** The Vol3 panel's links to the bottom bar, owned by `Workspace`. */
export interface Vol3Wiring {
  /** Where an image run's results portal into (the bottom bar's vol3-runs pane). */
  resultsTarget: HTMLElement | null;
  openRuns: () => void;
  requestedPlugin: string;
  requestedSource?: RegisteredVol3Target;
  requestId: number;
}

/** Everything a side pane may read; each pane takes only what it needs. */
export interface SidePaneProps {
  tabId: string;
  active: boolean;
  context: WorkspaceMemoryContext;
  dumpPath: string;
  vol3: Vol3Wiring;
  onProcessPlugin: (plugin: string) => void;
  onCrossCheck?: (viewPath: string) => void;
}

/** Everything a bottom pane may read; each pane takes only what it needs. */
export interface BottomPaneProps {
  active: boolean;
  dumpPath: string;
  selectTab: (tab: BottomTab) => void;
  vol3TargetRef: (node: HTMLDivElement | null) => void;
}

// --- side panes ------------------------------------------------------------

export function BookmarksPane({ dumpPath }: SidePaneProps) {
  const { bookmarks, addBookmark, removeBookmarkEntry, jumpToBookmark, multiView } = useHexStore(
    useShallow((s) => ({
      bookmarks: s.bookmarks,
      addBookmark: s.addBookmark,
      removeBookmarkEntry: s.removeBookmarkEntry,
      jumpToBookmark: s.jumpToBookmark,
      multiView: s.format === "msl" || s.availableViews.length > 1,
    })),
  );
  const cursorOffset = useHexStore((s) => s.cursorOffset);
  return (
    <>
      <BookmarkList
        bookmarks={bookmarks}
        onAdd={addBookmark}
        // Exact entry + its recorded view: the same offset in another
        // view is a different byte (and a different bookmark).
        onRemove={(_off, _len, b) => removeBookmarkEntry(b)}
        onSelect={(_off, b) => jumpToBookmark(b)}
        showViews={multiView}
      />
      {cursorOffset !== null && dumpPath && (
        <InvestigationPanel dumpPath={dumpPath} offset={cursorOffset} />
      )}
    </>
  );
}

export function DumpsPane() {
  return <DumpList />;
}

const RESERVED_BLOCKS = [
  ["thread-contexts", "threadContexts"],
  ["file-descriptors", "fileDescriptors"],
  ["network-connections", "networkConnections"],
  ["env-blocks", "environmentBlocks"],
  ["security-tokens", "securityTokens"],
  ["system-context", "systemContext"],
] as const;

function MslFormatDetails({ dumpPath }: { dumpPath: string }) {
  const { t } = useTranslation("layout");
  return (
    <>
      <SessionInfoPanel mslPath={dumpPath} />
      <div className="border-t border-[var(--md-border)] mt-2 pt-2 px-3">
        <h4 className="text-xs font-semibold mb-1 md-text-muted">{t("mslBlocks")}</h4>
      </div>
      <BlockNavigator mslPath={dumpPath} onBlockClick={(off) => useHexStore.getState().scrollToOffset(off)} />
      <div className="border-t border-[var(--md-border)] mt-2 pt-2 px-3">
        <h4 className="text-xs font-semibold mb-1 md-text-muted">{t("modules")}</h4>
      </div>
      <ModuleList mslPath={dumpPath} />
      <ModuleIndex mslPath={dumpPath} />
      <div className="border-t border-[var(--md-border)] mt-2 pt-2" />
      <ProcessList mslPath={dumpPath} />
      <ConnectionList mslPath={dumpPath} />
      <HandleList mslPath={dumpPath} />
      <div className="border-t border-[var(--md-border)] mt-2 pt-2" />
      {RESERVED_BLOCKS.map(([endpoint, titleKey]) => (
        <ReservedBlocksList key={endpoint} mslPath={dumpPath} endpoint={endpoint} title={t(titleKey)} />
      ))}
    </>
  );
}

export function FormatPane({ dumpPath }: SidePaneProps) {
  const { t } = useTranslation("layout");
  if (!dumpPath) return <p className="p-3 text-xs md-text-muted">{t("loadFileToDetectFormat")}</p>;
  return (
    <>
      <FormatNavigator dumpPath={dumpPath} />
      {dumpPath.endsWith(".msl") && <MslFormatDetails dumpPath={dumpPath} />}
    </>
  );
}

export function StructuresPane() {
  return <StructureList />;
}

export function SessionsPane() {
  return <SessionManager />;
}

export function ImportPane() {
  return <FileUpload />;
}

export function HeapOverviewPane({ dumpPath }: SidePaneProps) {
  return <HeapOverview dumpPath={dumpPath} />;
}

/** One pane for both the "image" and "processes" tabs: switching between them keeps the panel. */
export function ImageSectionPane({ tabId, context, onProcessPlugin, onCrossCheck }: SidePaneProps) {
  if (context.imageOnly) {
    return <ImageOnlyPanel section={tabId === "processes" ? "processes" : "image"} imagePath={context.imagePath}
      viewPath={context.vol3ViewPath} onProcessPlugin={onProcessPlugin} />;
  }
  return (
    <ImagePanel
      section={tabId === "processes" ? "processes" : "image"}
      sourcePath={context.imagePath} subView={context.subView} toolsView={context.vol3ViewPath}
      onProcessPlugin={onProcessPlugin} onCrossCheck={onCrossCheck}
    />
  );
}

/** Kept mounted (hidden) once opened for the active dump, so a running plugin survives tab switches. */
export function Vol3Pane({ active, context, vol3, onProcessPlugin }: SidePaneProps) {
  // Keyed on the vol3 target: in an image sub-view that is the kernel view, so switching
  // between process views keeps the panel (and a running plugin).
  const { activePath, imageSession, vol3ViewPath } = context;
  return (
    <div hidden={!active}>
      <Vol3Panel key={vol3ViewPath || activePath} active={active} resultsTarget={imageSession ? vol3.resultsTarget : null}
        onRunStarted={imageSession ? vol3.openRuns : undefined}
        requestedPlugin={vol3.requestedPlugin} requestedSource={vol3.requestedSource} requestId={vol3.requestId}
        onProcessPlugin={onProcessPlugin} />
    </div>
  );
}

export function KeyFindersPane() {
  return <KeyFindersPanel />;
}

export function YaraPane() {
  return <YaraPanel />;
}

export function IsfPane() {
  return <IsfBuilder />;
}

export function ObjectModelPane() {
  return <ObjectModelPanel />;
}

// --- bottom panes ----------------------------------------------------------

export function AnalysisPane() {
  return <AnalysisPanel />;
}

export function ResultsPane() {
  return <ScanResultsPanel />;
}

export function StringsPane({ dumpPath }: BottomPaneProps) {
  const { t } = useTranslation("layout");
  if (!dumpPath) return <p className="p-3 text-sm md-text-muted">{t("loadDumpForStrings")}</p>;
  return <StringsWorkbench dumpPath={dumpPath} />;
}

export function ConsensusPane({ selectTab }: BottomPaneProps) {
  return (
    <div className="space-y-2">
      <ConsensusChart onNavigate={selectTab} />
      <ConsensusReferenceCheck />
      {/* The ranked candidate list belongs under the histogram it
          explains, not behind a new tab: the analyst who just ran a
          consensus is already here. */}
      <ErrorBoundary>
        <CandidatePanel />
      </ErrorBoundary>
    </div>
  );
}

export function LiveConsensusPane() {
  return <ConsensusBuilder />;
}

export function ArchitectPane() {
  return <ArchitectPlaceholder />;
}

export function ExperimentPane() {
  return <ExperimentPanel />;
}

export function ConvergencePane() {
  return <ConvergenceChart data={null} />;
}

/**
 * The variance tab mirrors whatever neighborhood the user is currently
 * inspecting in the hex viewer (see NeighborhoodOverlayPanel), rather than
 * a pipeline-run-scoped hit — that overlay is the one "live" variance
 * series the workspace already tracks.
 */
export function VariancePane() {
  const { t } = useTranslation("layout");
  const neighborhoodOverlay = useHexStore((s) => s.activeNeighborhoodOverlay);
  if (neighborhoodOverlay && neighborhoodOverlay.variance.length > 0) {
    return <VarianceMap variance={neighborhoodOverlay.variance} />;
  }
  return <p className="p-3 text-sm md-text-muted">{t("noVarianceData")}</p>;
}

export function VerifyKeyPane() {
  return <KeyVerificationPanel />;
}

export function PipelinePane() {
  return <PipelinePanel />;
}

export function HeapPane({ dumpPath }: BottomPaneProps) {
  return <HeapPanel dumpPath={dumpPath} />;
}

/** The portal target the Vol3 panel renders an image run's results into. */
export function Vol3RunsPane({ active, vol3TargetRef }: BottomPaneProps) {
  return <div ref={vol3TargetRef} hidden={!active} className="h-full min-h-0 p-3" />;
}

// --- bottom tab badges -----------------------------------------------------

export function AnalysisRunningBadge() {
  const { t } = useTranslation("layout");
  const isRunning = useAnalysisStore((s) => s.isRunning);
  if (!isRunning) return null;
  return (
    <span
      className="ml-1 md-spinner"
      role="status"
      aria-live="polite"
      aria-label={t("analysisRunningAria")}
    />
  );
}

export function ResultsCountBadge() {
  const totalHits = useResultsStore((s) => s.getTotalHitCount());
  if (totalHits <= 0) return null;
  return (
    <span
      className="ml-1 px-1.5 py-0.5 text-[10px] rounded-full bg-[var(--md-accent-blue)] md-text-on-accent"
      aria-live="polite"
    >
      {totalHits}
    </span>
  );
}
