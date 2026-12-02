/**
 * The workspace tab registry: every side-bar and bottom-bar tab is ONE entry
 * here. Adding a tab = one entry + its `layout` label key (the i18n drift guard
 * `tests/frontend/i18n/registry-keys.test.ts` fails on a missing key, and
 * `tests/frontend/components/layout/workspace-tabs.test.tsx` fails on an entry
 * whose pane renders nothing).
 *
 * `order` doubles as the per-layout membership: an entry appears in a
 * workspace kind only if it has an order for it, sorted ascending. The two
 * layouts order the shared tabs differently (bookmarks lead a process
 * workspace but follow structures in an image one), hence a number per kind.
 * `visible` narrows further on mode / dump facts.
 *
 * `mount` says how long a pane stays in the DOM:
 *   "active"         only while it is the selected tab (default);
 *   "whileVisible"   whenever the tab is offered (a portal target);
 *   "afterFirstShow" from the first time it is shown, hidden when not selected
 *                    (expensive state: a fetched chart, a running plugin).
 * Panes with the same `paneKey` share one React instance across tabs.
 *
 * The tab-id unions `SideTab` / `BottomTab` are derived from the arrays below.
 */
import type { ComponentType } from "react";
import type { AppMode } from "@/stores/app-store";
import { workspaceKindOf, type WorkspaceKind, type WorkspaceMemoryContext } from "./workspace-context";
import { EntropyTab } from "./EntropyTab";
import { VasTab } from "./VasTab";
import {
  AnalysisPane, AnalysisRunningBadge, ArchitectPane, BookmarksPane, ConsensusPane,
  ConvergencePane, DumpsPane, ExperimentPane, FormatPane, HeapOverviewPane, HeapPane,
  ImageSectionPane, ImportPane, IsfPane, KeyFindersPane, LiveConsensusPane, ObjectModelPane,
  PipelinePane, ResultsCountBadge, ResultsPane, SessionsPane, StringsPane, StructuresPane,
  VariancePane, VerifyKeyPane, Vol3Pane, Vol3RunsPane, YaraPane,
  type BottomPaneProps, type SidePaneProps,
} from "./workspace-tab-panes";

/** The facts a tab's visibility may depend on. */
export interface TabVisibilityContext {
  kind: WorkspaceKind;
  mode: AppMode;
  /** The active dump's path ("" when only an image or a dataset directory is open). */
  activePath: string;
  msl: boolean;
  /** An image view of a kernel with a symbol profile: vol3 can run over it. */
  kernelWithProfile: boolean;
  /** A process view opened inside the image session: it keeps the process tools too. */
  imageSubView: boolean;
  /** An image view (vol subprocess runs only): tools that read the view's bytes are hidden. */
  imageOnly?: boolean;
}

export type TabMount = "active" | "whileVisible" | "afterFirstShow";

interface TabDef<P> {
  readonly id: string;
  /** Key in the `layout` namespace. */
  readonly labelKey: string;
  readonly order: Readonly<Partial<Record<WorkspaceKind, number>>>;
  readonly visible?: (ctx: TabVisibilityContext) => boolean;
  /** The pane displayed on selection. */
  readonly Pane: ComponentType<P> | null;
  readonly mount?: TabMount;
  readonly paneKey?: string;
  /** Overrides `tab-<id>`; kept where specs and tests already pin a different id. */
  readonly testId?: string;
}

export interface SideTabDef extends TabDef<SidePaneProps> {
  /** Sprite id suffix in public/workspace-icons.svg (`md-nav-<icon>`). */
  readonly icon?: string;
}

export type BottomTabGroup = "analyse" | "explore" | "heap" | "vol3";

export interface BottomTabDef extends TabDef<BottomPaneProps> {
  /** A `tabGroups.<group>` header precedes the first tab of each run of a group. */
  readonly group: BottomTabGroup;
  /** Drawn after the label inside the tab button (spinner, hit count). */
  readonly Badge?: ComponentType;
}

const withDump = (ctx: TabVisibilityContext) => ctx.activePath !== "" && !ctx.imageOnly;
const kernelWithProfile = (ctx: TabVisibilityContext) => ctx.kernelWithProfile;
const heapMode = (ctx: TabVisibilityContext) => ctx.mode === "heap";
/** The bottom analysis tabs read the active dump's bytes: an image view has none in-process. */
const readsBytes = (ctx: TabVisibilityContext) => !ctx.imageOnly;
const exploring = (ctx: TabVisibilityContext) => ctx.mode !== "verification";
/** Process tools: always in a process workspace, and in an image only on a process sub-view. */
const processTools = (ctx: TabVisibilityContext) => ctx.kind === "process" || ctx.imageSubView;

export const SIDE_TABS = [
  { id: "image", labelKey: "tabs.image", icon: "image", order: { image: 10 }, Pane: ImageSectionPane, paneKey: "image-panel" },
  { id: "processes", labelKey: "tabs.processes", icon: "processes", order: { image: 20 }, visible: kernelWithProfile,
    Pane: ImageSectionPane, paneKey: "image-panel" },
  { id: "bookmarks", labelKey: "tabs.bookmarks", icon: "bookmarks", order: { process: 10, image: 60 }, Pane: BookmarksPane },
  { id: "dumps", labelKey: "tabs.dumps", icon: "dumps", order: { process: 20, image: 75 }, visible: processTools,
    Pane: DumpsPane },
  { id: "format", labelKey: "tabs.format", icon: "format", order: { process: 30, image: 80 }, visible: processTools,
    Pane: FormatPane },
  { id: "structures", labelKey: "tabs.structures", icon: "structs", order: { process: 40, image: 50 }, Pane: StructuresPane },
  { id: "sessions", labelKey: "tabs.sessions", icon: "sessions", order: { process: 50, image: 70 }, Pane: SessionsPane },
  { id: "import", labelKey: "tabs.import", icon: "import", order: { process: 60 }, Pane: ImportPane },
  { id: "heap", labelKey: "tabs.heap", icon: "heap", order: { process: 70 }, visible: heapMode,
    Pane: HeapOverviewPane, testId: "tab-heap-overview" },
  { id: "vol3", labelKey: "tabs.vol3", icon: "vol3", order: { process: 80, image: 30 },
    visible: (ctx) => (ctx.kind === "image" ? ctx.kernelWithProfile : ctx.msl), Pane: Vol3Pane, mount: "afterFirstShow" },
  { id: "isf", labelKey: "tabs.isf", icon: "isf", order: { image: 40 }, Pane: IsfPane },
  { id: "keyfinders", labelKey: "tabs.keyfinders", icon: "keys", order: { process: 90, image: 90 }, visible: withDump,
    Pane: KeyFindersPane },
  { id: "yara", labelKey: "tabs.yara", icon: "yara", order: { process: 100, image: 100 }, visible: withDump, Pane: YaraPane },
  { id: "object", labelKey: "tabs.object", icon: "object", order: { process: 110, image: 110 },
    visible: (ctx) => withDump(ctx) && processTools(ctx), Pane: ObjectModelPane },
] as const satisfies readonly SideTabDef[];

export const BOTTOM_TABS = [
  { id: "analysis", labelKey: "bottomTabs.analysis", group: "analyse", order: { process: 10, image: 10 }, visible: readsBytes,
    Pane: AnalysisPane, Badge: AnalysisRunningBadge },
  { id: "results", labelKey: "bottomTabs.results", group: "analyse", order: { process: 20, image: 20 }, visible: readsBytes,
    Pane: ResultsPane, Badge: ResultsCountBadge },
  { id: "strings", labelKey: "bottomTabs.strings", group: "analyse", order: { process: 30, image: 30 }, visible: readsBytes, Pane: StringsPane },
  { id: "verify-key", labelKey: "bottomTabs.verify-key", group: "analyse", order: { process: 40, image: 40 }, visible: readsBytes,
    Pane: VerifyKeyPane },
  { id: "pipeline", labelKey: "bottomTabs.pipeline", group: "analyse", order: { process: 50, image: 50 }, visible: readsBytes, Pane: PipelinePane },
  { id: "vol3-runs", labelKey: "bottomTabs.vol3-runs", group: "vol3", order: { image: 60 }, visible: kernelWithProfile,
    Pane: Vol3RunsPane, mount: "whileVisible" },
  { id: "heap", labelKey: "bottomTabs.heap", group: "heap", order: { process: 60 }, visible: heapMode, Pane: HeapPane },
  { id: "entropy", labelKey: "bottomTabs.entropy", group: "explore", order: { process: 70, image: 70 },
    visible: (ctx) => exploring(ctx) && processTools(ctx),
    Pane: EntropyTab, mount: "afterFirstShow" },
  { id: "consensus", labelKey: "bottomTabs.consensus", group: "explore", order: { process: 80 }, visible: exploring,
    Pane: ConsensusPane },
  { id: "live-consensus", labelKey: "bottomTabs.live-consensus", group: "explore", order: { process: 90 },
    visible: exploring, Pane: LiveConsensusPane },
  { id: "architect", labelKey: "bottomTabs.architect", group: "explore", order: { process: 100 }, visible: exploring,
    Pane: ArchitectPane },
  { id: "experiment", labelKey: "bottomTabs.experiment", group: "explore", order: { process: 110 }, visible: exploring,
    Pane: ExperimentPane },
  { id: "convergence", labelKey: "bottomTabs.convergence", group: "explore", order: { process: 120 }, visible: exploring,
    Pane: ConvergencePane },
  { id: "variance", labelKey: "bottomTabs.variance", group: "explore", order: { process: 130 }, visible: exploring,
    Pane: VariancePane },
  { id: "vas", labelKey: "bottomTabs.vas", group: "explore", order: { process: 140, image: 140 },
    visible: (ctx) => exploring(ctx) && processTools(ctx),
    Pane: VasTab, mount: "afterFirstShow" },
] as const satisfies readonly BottomTabDef[];

export type SideTab = (typeof SIDE_TABS)[number]["id"];
export type BottomTab = (typeof BOTTOM_TABS)[number]["id"];

/** The tabs offered in `ctx`, in display order. */
export function visibleTabs<D extends SideTabDef | BottomTabDef>(
  defs: readonly D[],
  ctx: TabVisibilityContext,
): D[] {
  return defs
    .filter((def) => def.order[ctx.kind] !== undefined && (def.visible?.(ctx) ?? true))
    .sort((a, b) => (a.order[ctx.kind] ?? 0) - (b.order[ctx.kind] ?? 0));
}

export const tabTestId = (def: SideTabDef | BottomTabDef): string => def.testId ?? `tab-${def.id}`;

/** True when `def` starts a new run of its group (so a group header precedes it). */
export function startsGroup(tabs: readonly BottomTabDef[], index: number): boolean {
  return index === 0 || tabs[index - 1].group !== tabs[index].group;
}

type Registered<D, Id extends string> = D & { readonly id: Id };

/** The registries widened to their def interfaces (optional fields readable on every entry). */
export const SIDE_TAB_DEFS: readonly Registered<SideTabDef, SideTab>[] = SIDE_TABS;
export const BOTTOM_TAB_DEFS: readonly Registered<BottomTabDef, BottomTab>[] = BOTTOM_TABS;

/** The visibility facts for a workspace memory context and mode. */
export function tabVisibilityOf(
  context: Pick<WorkspaceMemoryContext, "activePath" | "imageSession" | "subView" | "msl" | "kernelWithProfile">
    & Partial<Pick<WorkspaceMemoryContext, "imageOnly">>,
  mode: AppMode,
): TabVisibilityContext {
  return {
    kind: workspaceKindOf(context.imageSession),
    mode,
    activePath: context.activePath,
    msl: context.msl,
    kernelWithProfile: context.kernelWithProfile,
    imageSubView: context.subView !== null,
    imageOnly: context.imageOnly ?? false,
  };
}
