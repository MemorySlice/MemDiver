/**
 * The workspace tab registry (components/layout/workspace-tabs.ts).
 *
 * 1. Order and membership per context are pinned to the pre-registry baseline
 *    (the hand-written lists the registry replaced), so a reorder is a visible diff.
 * 2. Every registry entry, clicked in a context that offers it, renders a
 *    non-empty pane: a tab added without a working pane fails here instead of
 *    shipping an empty panel.
 */
import { describe, expect, it, vi, beforeEach } from "vitest";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

vi.mock("@/hooks/useImageViewFacts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/hooks/useImageViewFacts")>();
  return {
    ...actual,
    useImageViewFacts: (path: string) => path.endsWith(".mdview")
      ? { status: "ready", preview: { view: { kind: "kernel", has_profile: true, image_path: "/d/host.lime" } } }
      : { status: "idle" },
  };
});
// The real chart pulls in Plotly.
vi.mock("@/components/charts/EntropyChart", () => ({
  EntropyChart: () => <p data-testid="entropy-chart-stub" />,
}));

import {
  BOTTOM_TAB_DEFS,
  SIDE_TAB_DEFS,
  tabTestId,
  visibleTabs,
  type TabVisibilityContext,
} from "@/components/layout/workspace-tabs";
import { Workspace } from "@/components/layout/Workspace";
import { ThemeProvider } from "@/providers/ThemeProvider";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";

class NoopObserver { observe() {} unobserve() {} disconnect() {} takeRecords() { return []; } }
vi.stubGlobal("ResizeObserver", NoopObserver);
vi.stubGlobal("IntersectionObserver", NoopObserver);
// Every request stays in flight: this file is about which pane mounts, not its data.
vi.stubGlobal("fetch", vi.fn(() => new Promise<never>(() => {})));

const ctx = (over: Partial<TabVisibilityContext>): TabVisibilityContext => ({
  kind: "process", mode: "verification", activePath: "/d/a.msl", msl: true, kernelWithProfile: false, ...over,
});
const sideIds = (c: TabVisibilityContext) => visibleTabs(SIDE_TAB_DEFS, c).map((d) => d.id);
const bottomIds = (c: TabVisibilityContext) => visibleTabs(BOTTOM_TAB_DEFS, c).map((d) => d.id);

const VERIFY = ["analysis", "results", "strings", "verify-key", "pipeline"];
const EXPLORE = ["entropy", "consensus", "live-consensus", "architect", "experiment", "convergence", "variance", "vas"];

describe("tab order and membership (pinned to the pre-registry baseline)", () => {
  it("process workspace side tabs", () => {
    expect(sideIds(ctx({}))).toEqual(
      ["bookmarks", "dumps", "format", "structures", "sessions", "import", "vol3", "keyfinders", "yara", "object", "agent"]);
    expect(sideIds(ctx({ mode: "heap" }))).toEqual(
      ["bookmarks", "dumps", "format", "structures", "sessions", "import", "heap", "vol3", "keyfinders", "yara", "object", "agent"]);
    expect(sideIds(ctx({ activePath: "", msl: false }))).toEqual(
      ["bookmarks", "dumps", "format", "structures", "sessions", "import", "agent"]);
  });

  it("image workspace side tabs", () => {
    expect(sideIds(ctx({ kind: "image", kernelWithProfile: true }))).toEqual(
      ["image", "processes", "vol3", "isf", "structures", "bookmarks", "sessions", "keyfinders", "yara", "agent"]);
    expect(sideIds(ctx({ kind: "image", activePath: "", msl: false }))).toEqual(
      ["image", "isf", "structures", "bookmarks", "sessions", "agent"]);
  });

  it("bottom tabs per mode and workspace kind", () => {
    expect(bottomIds(ctx({}))).toEqual(VERIFY);
    expect(bottomIds(ctx({ mode: "exploration" }))).toEqual([...VERIFY, ...EXPLORE]);
    expect(bottomIds(ctx({ mode: "heap" }))).toEqual([...VERIFY, "heap", ...EXPLORE]);
    expect(bottomIds(ctx({ kind: "image", mode: "exploration" }))).toEqual(VERIFY.slice(0, 4));
    expect(bottomIds(ctx({ kind: "image", kernelWithProfile: true }))).toEqual([...VERIFY.slice(0, 4), "vol3-runs"]);
  });

  it("ids and test ids are unique, and only the action tab has no pane", () => {
    for (const defs of [SIDE_TAB_DEFS, BOTTOM_TAB_DEFS]) {
      expect(new Set(defs.map((d) => d.id)).size).toBe(defs.length);
      expect(new Set(defs.map(tabTestId)).size).toBe(defs.length);
    }
    expect(SIDE_TAB_DEFS.filter((d) => d.Pane === null).map((d) => d.id)).toEqual(["agent"]);
    expect(SIDE_TAB_DEFS.filter((d) => d.opensAgent).map((d) => d.id)).toEqual(["agent"]);
    expect(BOTTOM_TAB_DEFS.every((d) => d.Pane !== null)).toBe(true);
  });
});

/** A pane counts as rendered when its area holds at least one element that is not hidden. */
function expectNonEmptyPane(area: HTMLElement, label: string) {
  const shown = [...area.children].filter((el) => !(el as HTMLElement).hidden);
  expect(shown.length, `${label}: pane rendered nothing`).toBeGreaterThan(0);
}

async function clickEveryTab(defs: readonly { id: string; testId?: string; opensAgent?: true }[]) {
  const side = screen.getByTestId("workspace-side-pane");
  const bottom = screen.getByTestId("workspace-bottom-pane");
  const seen: string[] = [];
  for (const def of defs) {
    const tab = screen.queryByTestId(tabTestId(def as never));
    if (!tab || def.opensAgent) continue;
    await act(async () => { fireEvent.click(tab); });
    const isSide = SIDE_TAB_DEFS.some((d) => d === def);
    expect(tab.getAttribute("aria-pressed") ?? "true").not.toBe("false");
    expectNonEmptyPane(isSide ? side : bottom, def.id);
    seen.push(def.id);
  }
  return seen;
}

function renderWorkspace() {
  return render(<ThemeProvider><Workspace /></ThemeProvider>);
}

describe("every registry entry renders a non-empty pane", () => {
  beforeEach(() => {
    useDumpStore.setState({ dumps: [], activeDumpId: null, selectedDumpIds: [], mainView: "single",
      viewMode: "single", comparisonDumpIds: null });
    useImageStore.setState({ imagePath: "" });
  });

  it("process workspace in heap mode offers (and renders) every process tab", async () => {
    useAppStore.setState({ inputMode: "file", inputPath: "/d/p813.msl", mode: "heap" });
    renderWorkspace();
    const seen = [...await clickEveryTab(SIDE_TAB_DEFS), ...await clickEveryTab(BOTTOM_TAB_DEFS)];
    const process = (defs: readonly { id: string; order: { process?: number }; opensAgent?: true }[]) =>
      defs.filter((d) => d.order.process !== undefined && !d.opensAgent).map((d) => d.id);
    expect(seen).toEqual([...process(SIDE_TAB_DEFS), ...process(BOTTOM_TAB_DEFS)]);
  });

  it("image workspace over a kernel with a profile offers (and renders) every image tab", async () => {
    useAppStore.setState({ inputMode: "file", inputPath: "/d/host.kernel.mdview", mode: "verification" });
    useImageStore.setState({ imagePath: "/d/host.lime" });
    renderWorkspace();
    const seen = [...await clickEveryTab(SIDE_TAB_DEFS), ...await clickEveryTab(BOTTOM_TAB_DEFS)];
    const image = (defs: readonly { id: string; order: { image?: number }; opensAgent?: true }[]) =>
      defs.filter((d) => d.order.image !== undefined && !d.opensAgent).map((d) => d.id);
    expect(seen).toEqual([...image(SIDE_TAB_DEFS), ...image(BOTTOM_TAB_DEFS)]);
  });

  it("the bottom bar labels are translated, not raw ids", () => {
    useAppStore.setState({ inputMode: "file", inputPath: "/d/p813.msl", mode: "heap" });
    renderWorkspace();
    expect(screen.getByTestId("tab-verify-key")).toHaveTextContent("verify key");
    expect(screen.getByTestId("tab-live-consensus")).toHaveTextContent("live consensus");
    const bar = screen.getByTestId("tab-analysis").closest("div")!.parentElement!;
    expect(within(bar).getByText("Heap", { selector: "span" })).toBeInTheDocument();
  });
});
