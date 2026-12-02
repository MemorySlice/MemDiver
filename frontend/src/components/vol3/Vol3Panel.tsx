import { createPortal } from "react-dom";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { readableFailure } from "@/api/client";
import {
  describeVol3Plugin, listVol3Plugins, listVol3Sources, type RegisteredVol3Target, type Vol3SourceMeta, type Vol3Plugin, type Vol3PluginDescription, type Vol3QueryResult,
  type Vol3ExecViewRequest, type Vol3ExecViewResult, type Vol3PluginSource, type Vol3Requirement, type Vol3RunRequest, type Vol3RunResult,
} from "@/api/vol3";
import { caseDirOfView } from "@/components/image/image-only";
import { cancelPendingImageFocus, focusImageLocation, imageFocusGuard } from "@/components/image/focus-image-location";
import { useProcessInventory } from "@/components/image/useProcessInventory";
import { isMslImage } from "@/components/image/open-view-in-workspace";
import { useWorkspaceMemoryContext } from "@/components/layout/workspace-context";
import { useActiveDump } from "@/hooks/useActiveDump";
import { useHexStore } from "@/stores/hex-store";
import { useImageStore } from "@/stores/image-store";
import { useSelectionStore } from "@/stores/selection-store";
import { downloadCsv } from "@/utils/download-csv";
import { ArgsForm } from "./ArgsForm";
import { PluginEditor } from "./PluginEditor";
import { PluginPicker } from "./PluginPicker";
import { ProcessTree } from "./ProcessTree";
import { QueryBox } from "./QueryBox";
import { ResultActions } from "./ResultActions";
import { ResultsTable } from "./ResultsTable";
import { RuleEditor } from "./RuleEditor";
import { canBuildTree } from "./process-tree";
import { useTableRules } from "./useTableRules";
import type { ColumnOverrides } from "./vol3-columns";
import { RunSummary } from "./RunSummary";
import { useVol3Run } from "./useVol3Run";
import { Vol3ExecForm } from "./Vol3ExecForm";
import { Vol3ExecViewControls, Vol3ExecViewOutput, Vol3ExecViewStatus } from "./Vol3ExecViewForm";
import { useVol3ExecView } from "./useVol3ExecView";
import { execRowLocations, execRowPid, isExecProcessListing } from "./exec-row-location";
import { useViewContext } from "./useViewContext";
import { buildArgs, initialDraft, type ArgDraft, type ArgErrors } from "./vol3-args";
import {
  QUERY_HIGHLIGHT_PLUGIN, addressRef, paintPluginHighlights, planColumnHighlights, planQueryHighlights, rowPid,
} from "./vol3-highlights";
import { asSubprocessPlugins, execViewTarget, isSubprocessPlugin } from "./vol3-exec-view";
import { resolveOffset, type AddressRef, type NavResolution } from "./vol3-navigation";
import { cellToBigInt } from "./vol3-address";

const inputClass =
  "w-full px-2 py-1 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]";
const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

const MODES = ["run", "editor", "processes", "query"] as const;
type Mode = (typeof MODES)[number];
type RunEntry =
  | { kind: "inprocess"; result: Vol3RunResult; request: Vol3RunRequest | null }
  | { kind: "subprocess"; result: Vol3ExecViewResult; request: Vol3ExecViewRequest };

const PROCESS_PLUGIN = "linux.pstree.PsTree";
const PROCESS_SOURCES = /^(linux\.(?:pslist|pstree|psscan|pidhashtable))(?:\.|$)/i;

/** A plugin by name, and by group when the picker named one (names may repeat across groups). */
const matchesPlugin = (p: Vol3Plugin, name: string, from?: Vol3PluginSource) =>
  p.name === name && (!from || (p.source ?? "volatility3") === from);

function processSource(plugin: string) {
  return plugin.match(PROCESS_SOURCES)?.[1]?.toLowerCase() ?? "";
}

const pidArgument = (reqs: readonly Vol3Requirement[]) =>
  reqs.find((r) => r.type === "array" && (r.name === "pid" || r.name === "pids"))?.name ?? null;

/** Run a Volatility 3 plugin over the active `.mdview` and work with its rows. */
export function Vol3Panel({ resultsTarget, onRunStarted, requestedPlugin = "", requestedSource, requestId = 0, onProcessPlugin, active = true }: {
  resultsTarget?: HTMLElement | null;
  onRunStarted?: () => void;
  active?: boolean;
  onProcessPlugin?: (plugin: string) => void;
  requestedPlugin?: string;
  requestedSource?: RegisteredVol3Target;
  requestId?: number;
} = {}) {
  const { t } = useTranslation("vol3");
  const activeDump = useActiveDump();
  const activePath = activeDump?.path ?? "";
  // The kernel view when a process sub-view is active (a process view is no in-process target).
  const { vol3ViewPath: viewPath, subView, imageOnly, kernelWithProfile } = useWorkspaceMemoryContext();
  /** The open process view: a subprocess plugin with a pid argument runs on it so the backend adds `--pid`. */
  const processViewPath = subView ? activePath : "";
  const inventory = useProcessInventory(viewPath, { imageOnly, nativeEligible: kernelWithProfile });
  /** A `.msl` runs under stock vol (`-f x.msl`), not through the in-process `.mdview` runner. */
  const mslPath = activeDump?.format === "msl" || isMslImage(activePath) ? activePath : "";
  const caseDir = useImageStore((s) => s.caseDir);
  const [plugins, setPlugins] = useState<Vol3Plugin[]>([]);
  const [caseSources, setCaseSources] = useState<{ caseDir: string; sources: Vol3SourceMeta[] }>();
  const [selectedSource, setSelectedSource] = useState<{ name: string; caseDir: string; sha256: string; version: number | null }>();
  // An image view's synthesized plugins live in the case the view was written to.
  const activeCaseDir = caseDir.trim() || (imageOnly ? caseDirOfView(viewPath) : "");
  const sources = caseSources?.caseDir === activeCaseDir ? caseSources.sources : [];
  const sourceSelectionValid = !selectedSource || (
    selectedSource.caseDir === activeCaseDir &&
    sources.some((source) => source.name === selectedSource.name && source.sha256 === selectedSource.sha256 && source.version === selectedSource.version)
  );
  const [selected, setSelected] = useState("");
  const [selectedFrom, setSelectedFrom] = useState<Vol3PluginSource>();
  const [description, setDescription] = useState<Vol3PluginDescription | null>(null);
  const [draft, setDraft] = useState<ArgDraft>({});
  const [errors, setErrors] = useState<ArgErrors>({});
  const [overrides, setOverrides] = useState<ColumnOverrides>({});
  const [limit, setLimit] = useState("10000");
  const [timeoutS, setTimeoutS] = useState("30");
  const [asJob, setAsJob] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [mode, setMode] = useState<Mode>("run");
  const visitProcesses = inventory.visit;
  useEffect(() => {
    if (active && mode === "processes") visitProcesses();
  }, [active, mode, visitProcesses]);
  const [processPlugin, setProcessPlugin] = useState(PROCESS_PLUGIN);
  const [processResult, setProcessResult] = useState<Vol3RunResult | null>(null);
  const [processRuns, setProcessRuns] = useState<Record<string, Vol3RunResult>>({});
  const [noticeDismissed, setNoticeDismissed] = useState(false);
  const [filterToPid, setFilterToPid] = useState(false);
  const [rowFilter, setRowFilter] = useState("");
  const [queryNote, setQueryNote] = useState<string | null>(null);
  const selectedPid = useSelectionStore((s) => s.pid);
  const pluginPids = useSelectionStore((s) => s.pluginPids);
  const lastAutoPid = useRef<string>("");
  const [hint, setHint] = useState<NavResolution | null>(null);
  const [selectedRow, setSelectedRow] = useState<number | null>(null);
  const { state, run, cancel, reset: resetInProcess } = useVol3Run();
  const execution = useVol3ExecView();
  const { reset: resetSubprocess } = execution;
  useEffect(() => () => {
    resetInProcess();
    resetSubprocess();
  }, [resetInProcess, resetSubprocess]);
  const [submitted, setSubmitted] = useState<Vol3RunRequest | null>(null);
  const [submittedExec, setSubmittedExec] = useState<Vol3ExecViewRequest | null>(null);
  const [runner, setRunner] = useState<RunEntry["kind"] | null>(null);
  const [history, setHistory] = useState<RunEntry[]>([]);
  const [openedRun, setOpenedRun] = useState<RunEntry | null>(null);
  const result = openedRun?.kind === "inprocess" ? openedRun.result : null;
  const showInventory = Boolean(onRunStarted && runner === null && !openedRun);
  const execResult = openedRun?.kind === "subprocess" ? openedRun.result : showInventory ? inventory.execResult : null;
  const nativeInventory = showInventory && !execResult ? inventory.inventory : null;
  const inventoryGrid = useMemo(() => !nativeInventory ? null : {
    plugin: inventory.plugin,
    columns: [
      { name: "PID", type: "int", space: null },
      { name: "PPID", type: "int", space: null },
      { name: "COMM", type: "str", space: null },
      { name: "Offset (V)", type: "hex", space: "kernel_va", object_type: "task_struct" },
    ],
    rows: nativeInventory.processes.map((row) => ({
      values: [row.pid, row.ppid, row.comm, row.location?.value ?? null], depth: 0, absent: {},
    })),
  }, [nativeInventory, inventory.plugin]);
  const { ctx, loadIntervals, view } = useViewContext(viewPath, result);
  const requirements = useMemo(() => description?.requirements ?? [], [description]);
  const pidArg = pidArgument(requirements);
  const captureId = view?.capture_id ?? result?.view?.capture_id ?? result?.capture_id ?? null;
  const tableRules = useTableRules(caseDir, captureId);
  const visibleRowIndices = useMemo(() => {
    const needle = rowFilter.trim().toLowerCase();
    const pid = filterToPid ? selectedPid : null;
    if (!result || (!needle && pid === null)) return undefined;
    return result.rows.flatMap((row, index) =>
      (pid === null || rowPid(result, index) === pid)
      && (!needle || row.values.some((value) => String(value ?? "").toLowerCase().includes(needle))) ? [index] : []);
  }, [result, filterToPid, selectedPid, rowFilter]);
  const resultHasPid = Boolean(result?.columns.some((c) => c.name.trim().toLowerCase() === "pid"));

  // The view's capture is the selection's capture (D14); a different capture drops the pid.
  useEffect(() => { if (captureId !== null) useSelectionStore.getState().setCaptureId(captureId); }, [captureId]);
  // Remember the latest process listing (adjusting state while rendering, not in an effect).
  const [seenResult, setSeenResult] = useState<Vol3RunResult | null>(null);
  if (state.result !== seenResult) {
    setSeenResult(state.result);
    if (state.result) {
      const source = processSource(state.result.plugin);
      if (source) {
        setProcessResult(state.result);
        setProcessRuns({ ...processRuns, [source]: state.result });
        setNoticeDismissed(false);
      }
      const entry: RunEntry = { kind: "inprocess", result: state.result, request: submitted };
      setHistory((previous) => [...previous.slice(-11), entry]);
      setOpenedRun(entry);
    }
  }
  const [seenExecResult, setSeenExecResult] = useState<Vol3ExecViewResult | null>(null);
  if (execution.state.result !== seenExecResult) {
    setSeenExecResult(execution.state.result);
    if (execution.state.result && submittedExec) {
      const entry: RunEntry = { kind: "subprocess", result: execution.state.result, request: submittedExec };
      setHistory((previous) => [...previous.slice(-11), entry]);
      setOpenedRun(entry);
    }
  }
  // Default the plugin's pid argument to the selected scope and keep manual edits.
  useEffect(() => {
    if (!pidArg) return;
    const next = pluginPids?.join(", ") ?? (ctx.kind === "process" || selectedPid === null ? "" : String(selectedPid));
    setDraft((d) => {
      const current = d[pidArg];
      if (current !== "" && current !== lastAutoPid.current) return d;
      lastAutoPid.current = next;
      return { ...d, [pidArg]: next };
    });
  }, [pidArg, selectedPid, pluginPids, ctx.kind, description]);

  // Detailed listing: stock + MemDiver + case plugins, each with its runner (the view picks the OS family).
  useEffect(() => {
    if (!active || mslPath) return;
    // A newer view / case aborts the superseded catalogue request (the cleanup), not just ignores it.
    const controller = new AbortController();
    listVol3Plugins("linux", { viewPath, caseDir: activeCaseDir }, controller.signal)
      // An image view has no in-process context: every plugin, stock ones too, runs under `vol`.
      .then((l) => { if (!controller.signal.aborted) { setPlugins(imageOnly ? asSubprocessPlugins(l.plugins) : l.plugins); setLoadError(null); } })
      .catch((e) => { if (!controller.signal.aborted) setLoadError(readableFailure(e)); });
    return () => controller.abort();
  }, [active, mslPath, viewPath, activeCaseDir, imageOnly]);

  useEffect(() => {
    if (!active || !activeCaseDir || mslPath || mode !== "run") return;
    let current = true;
    void listVol3Sources(activeCaseDir).then(({ sources }) => {
      if (!current) return;
      const shadowed = new Set(sources.filter((source) => source.origin === "user").map((source) => source.name));
      const registered = sources.filter((source) => source.proof && !source.modified_externally && !shadowed.has(source.name));
      setCaseSources({ caseDir: activeCaseDir, sources: registered });
    }).catch(() => {
      if (current) setCaseSources({ caseDir: activeCaseDir, sources: [] });
    });
    return () => { current = false; };
  }, [active, activeCaseDir, mode, mslPath, requestId]);

  /** Clear the previous plugin's form for *name* (state only; safe while rendering). */
  const resetSelection = useCallback((name: string, from?: Vol3PluginSource) => {
    setSelected(name);
    setSelectedFrom(from);
    setSelectedSource(undefined);
    setLoadError(null);
    setDescription(null);
    setOverrides({});
    setErrors({});
  }, []);
  const describeRequest = useRef(0);
  /** Fetch *name*'s requirements; only the latest request may fill the form. */
  const describe = useCallback((name: string, storedCase?: string, sourceSha256?: string) => {
    const request = ++describeRequest.current;
    const query = storedCase ? describeVol3Plugin(name, storedCase, sourceSha256) : describeVol3Plugin(name);
    query
      .then((d) => {
        if (request !== describeRequest.current) return;
        setDescription(d);
        lastAutoPid.current = "";
        setDraft(initialDraft(d.requirements));
      })
      .catch((e) => { if (request === describeRequest.current) setLoadError(readableFailure(e)); });
  }, []);
  const choose = useCallback((name: string, from?: Vol3PluginSource) => {
    if (name !== selected || from !== selectedFrom) resetSubprocess();
    resetSelection(name, from);
    // A subprocess plugin has no in-process requirements to describe: it runs by name under `vol`.
    if (!isSubprocessPlugin(plugins.find((p) => matchesPlugin(p, name, from)))) describe(name);
  }, [describe, resetSelection, resetSubprocess, selected, selectedFrom, plugins]);

  // A different view may be another OS family: drop the old list and selection before the refetch answers.
  const [listedFor, setListedFor] = useState(viewPath);
  if (listedFor !== viewPath) {
    setListedFor(viewPath);
    setPlugins([]);
    resetSelection("");
    setLoadError(null);
  }
  const chooseSource = (name: string) => {
    const source = sources.find((entry) => entry.name === name);
    if (!source) return;
    resetSelection(name);
    setSelectedSource({ name, caseDir: activeCaseDir, sha256: source.sha256, version: source.version });
    describe(name, activeCaseDir, source.sha256);
  };

  // An external "run this plugin" request (a new requestId, even for the same plugin)
  // switches to Run and selects it: the state reset happens while rendering (like
  // seenResult above), only the describe fetch is an effect. A `.msl` ignores requests;
  // leaving it re-applies the pending one.
  const requestKey = (requestId > 0 || requestedSource || requestedPlugin) && !mslPath
    ? `${requestId}\u0000${requestedSource?.name ?? requestedPlugin}` : null;
  const [handledRequest, setHandledRequest] = useState<string | null>(null);
  if (requestKey !== handledRequest) {
    setHandledRequest(requestKey);
    if (requestKey !== null) {
      setMode(requestedSource?.destination ?? "run");
      resetSelection(requestedSource?.name ?? requestedPlugin);
      if (requestedSource?.destination === "run") setSelectedSource(requestedSource);
    }
  }
  useEffect(() => {
    if (requestKey === null) return;
    // An image view runs every plugin under `vol`: there is nothing to describe in-process.
    if (!requestedSource) { if (!imageOnly && requestedPlugin) describe(requestedPlugin); }
    else if (requestedSource.destination === "run")
      describe(requestedSource.name, requestedSource.caseDir, requestedSource.sha256);
  }, [describe, requestKey, requestedPlugin, requestedSource, imageOnly]);

  const running = state.status === "running" || state.status === "cancelling";
  const execRunning = execution.state.status === "running" || execution.state.status === "cancelling";
  const busy = running || execRunning;
  const lastNavigation = useRef(0);
  const resetResultSelection = () => {
    lastNavigation.current += 1;
    cancelPendingImageFocus();
    setOpenedRun(null);
    setSelectedRow(null);
    setHint(null);
    setFilterToPid(false);
    setRowFilter("");
  };
  const submit = (request: Vol3RunRequest) => {
    if (busy) return;
    resetResultSelection();
    setRunner("inprocess");
    setSubmitted(request);
    onRunStarted?.();
    void run(request);
  };
  const submitExec = (request: Vol3ExecViewRequest) => {
    if (busy) return;
    resetResultSelection();
    setRunner("subprocess");
    setSubmittedExec(request);
    onRunStarted?.();
    void execution.run(request);
  };

  const loadProcessTree = () => {
    submit({ view_path: viewPath, plugin: processPlugin, case_dir: caseDir.trim() });
  };

  const sendQueryToHighlights = async (q: Vol3QueryResult) => {
    const intervals = ctx.mode === "vas" ? await loadIntervals() : null;
    const plan = planQueryHighlights(q, ctx, intervals, { dumpPath: viewPath });
    paintPluginHighlights(QUERY_HIGHLIGHT_PLUGIN, plan.regions);
    setQueryNote(plan.placed === 0
      ? t(plan.firstRefusal && !plan.firstRefusal.ok ? plan.firstRefusal.hint : "nav.noAddress",
          plan.firstRefusal && !plan.firstRefusal.ok ? plan.firstRefusal.params : undefined)
      : t("query.placed", { placed: plan.placed, skipped: plan.skipped }));
  };

  const start = () => {
    if (!sourceSelectionValid) return;
    const built = buildArgs(requirements, draft);
    setErrors(built.errors);
    if (Object.keys(built.errors).length > 0) return;
    submit({
      view_path: viewPath, ...(selectedSource ? { source_name: selectedSource.name, source_sha256: selectedSource.sha256 } : { plugin: selected }), args: built.args, case_dir: caseDir.trim(),
      limit: Number(limit) || undefined, timeout_s: Number(timeoutS) || undefined,
      column_map: Object.keys(overrides).length ? overrides as Record<string, string | null> : undefined,
      async: asJob || undefined,
    });
  };

  const openProcessPlugin = (pid: number) => {
    lastNavigation.current += 1;
    cancelPendingImageFocus();
    useSelectionStore.getState().setPid(pid);
    onProcessPlugin?.("");
  };
  const navigateRow = async (refs: AddressRef[], sourceCaptureId = captureId) => {
    const click = ++lastNavigation.current;
    cancelPendingImageFocus();
    const useLocalContext = !onRunStarted && activePath === viewPath;
    const intervals = useLocalContext && ctx.mode === "vas" ? await loadIntervals() : null;
    if (click !== lastNavigation.current) return;
    const tried = refs.map((ref) => resolveOffset(ref, ctx, intervals));
    const hit = useLocalContext ? tried.find((resolution) => resolution.ok) : null;
    if (hit?.ok) {
      setHint(null);
      const hex = useHexStore.getState();
      hex.selectRange(hit.offset, hit.offset);
      hex.scrollToOffset(hit.offset);
      return;
    }
    for (const ref of refs) {
      if (click !== lastNavigation.current) return;
      const focusing = focusImageLocation(viewPath, {
        capture_id: sourceCaptureId, space: ref.space, value: ref.value, pid: ref.pid,
      });
      const ownsFocus = imageFocusGuard();
      const opened = await focusing;
      if (!ownsFocus()) return;
      if (opened) {
        if (click === lastNavigation.current) setHint(null);
        return;
      }
    }
    if (click === lastNavigation.current) {
      const refusal = !onRunStarted && tried.find((resolution) => !resolution.ok);
      setHint(refusal || { ok: false, hint: refs.length ? "nav.locationUnavailable" : "nav.noAddress" });
    }
  };
  const navigateProcessLocation = (location: { space: string; value: unknown; capture_id?: string | null } | null, pid: number) => {
    const value = cellToBigInt(location?.value);
    void navigateRow(location && value !== null ? [{ space: location.space, value, pid }] : [], location?.capture_id);
  };
  const rowClick = (row: number) => {
    if (!result) return;
    setSelectedRow(row);
    const pid = rowPid(result, row);
    if (pid !== null && processSource(result.plugin)) useSelectionStore.getState().setPid(pid);
    void navigateRow(result.columns.flatMap((column) => addressRef(result, row, column.name) ?? []));
  };
  const execRowClick = (row: number) => {
    if (!execResult) return;
    setSelectedRow(row);
    const entry = execResult.rows[row];
    const pid = execRowPid(entry);
    if (pid !== null && isExecProcessListing(execResult.plugin)) useSelectionStore.getState().setPid(pid);
    void navigateRow(execRowLocations(execResult.plugin, entry));
  };

  const highlight = async (column: string) => {
    if (!result) return;
    const intervals = ctx.mode === "vas" ? await loadIntervals() : null;
    const plan = planColumnHighlights(result, column, ctx, intervals, { dumpPath: viewPath });
    paintPluginHighlights(result.plugin, plan.regions);
    setHint(plan.placed === 0 ? (plan.firstRefusal ?? { ok: false, hint: "nav.noAddress" }) : null);
  };

  const selectedPlugin = selectedSource ? undefined : plugins.find((p) => matchesPlugin(p, selected, selectedFrom));
  const subprocessPlugin = isSubprocessPlugin(selectedPlugin) ? selectedPlugin : undefined;
  const scopedPids = pluginPids ?? (selectedPid === null ? [] : [selectedPid]);
  const descriptorMatches = scopedPids.length === 0 || (scopedPids.length === 1 && scopedPids[0] === subView?.pid);
  const execTarget = execViewTarget(subprocessPlugin, {
    kernelViewPath: viewPath, processViewPath: descriptorMatches ? processViewPath : "",
  });
  const execPidScoped = Boolean(processViewPath && execTarget === processViewPath);
  const execArgs = !execPidScoped && subprocessPlugin?.pid_argument && scopedPids.length
    ? `--${subprocessPlugin.pid_argument} ${scopedPids.join(" ")}` : "";
  const processOptions = [...new Set([PROCESS_PLUGIN, ...plugins.map(({ name }) => name).filter(processSource)])];
  const listRun = processRuns["linux.pslist"];
  const scanRun = processRuns["linux.psscan"];
  let scanOnly = 0;
  if (listRun && scanRun && !listRun.truncated && !scanRun.truncated
      && listRun.rows.length === listRun.row_count && scanRun.rows.length === scanRun.row_count
      && listRun.columns.some((column) => column.name.trim().toLowerCase() === "pid")
      && scanRun.columns.some((column) => column.name.trim().toLowerCase() === "pid")) {
    const listed = new Set(listRun.rows.map((_, index) => rowPid(listRun, index)));
    scanOnly = new Set(scanRun.rows.map((_, index) => rowPid(scanRun, index))
      .filter((pid) => pid !== null && !listed.has(pid))).size;
  }
  const pct = state.pct === null ? null : Math.round(state.pct * 100);
  const rerunRequest = openedRun?.kind === "inprocess" ? openedRun.request : null;
  // A saved source may have been replaced since this result. Its current version
  // must be chosen from Your plugins before starting another run.
  const canRerun = rerunRequest && !rerunRequest.source_name && rerunRequest.view_path === viewPath;
  const fillHeight = Boolean(resultsTarget);
  const hasInventory = Boolean(inventory.inventory || inventory.execResult);
  const results = (
    <div className={fillHeight ? "flex h-full min-h-40 flex-col gap-1" : "space-y-2"}>
      {onRunStarted && history.length > 0 && <div className="flex shrink-0 gap-2 overflow-x-auto" role="group" aria-label={t("result.runHistory")}>
        {hasInventory && <button type="button" className={`${buttonClass} shrink-0 ${showInventory ? "bg-[var(--md-bg-selected)]" : ""}`}
          aria-pressed={showInventory} onClick={() => { resetResultSelection(); setRunner(null); }}>
          {t("result.processInventory")}
        </button>}
        {history.map((item, index) => (
          <button type="button" key={index} className={`${buttonClass} shrink-0 ${item === openedRun ? "bg-[var(--md-bg-selected)]" : ""}`}
            aria-pressed={item === openedRun} onClick={() => { resetResultSelection(); setOpenedRun(item); }}>
            {item.result.plugin} · {item.kind === "inprocess" ? item.result.rows_returned : item.result.row_count}
          </button>
        ))}
      </div>}
      {runner === "inprocess" && state.status === "running" && (
        <p role="status" data-testid="vol3-progress">
          {state.msg ?? t("run.running")}{pct !== null && ` ${t("run.progress", { pct })}`}</p>
      )}
      {runner === "inprocess" && state.status === "cancelling" && <p role="status" data-testid="vol3-cancelling">{t("run.cancelling")}</p>}
      {runner === "inprocess" && state.status === "cancelled" && <p role="status" data-testid="vol3-cancelled">{t("run.cancelled")}</p>}
      {runner === "inprocess" && state.status === "error" && <p role="alert" data-testid="vol3-error" style={{ color: "var(--md-accent-red)" }}>{state.error}</p>}
      {runner === "subprocess" && submittedExec &&
        <Vol3ExecViewStatus execution={execution} plugin={submittedExec.plugin} />}
      {nativeInventory && inventoryGrid && <>
        <h4 className="font-mono font-semibold">{inventoryGrid.plugin}</h4>
        <p>{t("result.rows", { returned: nativeInventory.processes.length, total: nativeInventory.count })}</p>
        <ResultsTable result={inventoryGrid} fillHeight={fillHeight} overrides={{}} selectedPid={selectedPid}
          rowPid={(row) => nativeInventory.processes[row].pid}
          onProcessPlugin={onProcessPlugin ? (row) => openProcessPlugin(nativeInventory.processes[row].pid) : undefined}
          onRowClick={(row) => {
            const process = nativeInventory.processes[row];
            useSelectionStore.getState().setPid(process.pid);
            navigateProcessLocation(process.location, process.pid);
          }} />
      </>}
      {execResult && (
        <>
          {onRunStarted && <div className="flex items-center justify-between">
            <h4 className="font-mono font-semibold">{execResult.plugin}</h4>
            {openedRun?.kind === "subprocess" && <button type="button" className={buttonClass} disabled={busy}
              onClick={() => submitExec(openedRun.request)}>{t("result.rerun")}</button>}
          </div>}
          <Vol3ExecViewOutput result={execResult} selectedRow={selectedRow} fillHeight={fillHeight}
            selectedPid={isExecProcessListing(execResult.plugin) ? selectedPid : null}
            onRowClick={execRowClick} onProcessPlugin={onProcessPlugin && isExecProcessListing(execResult.plugin) ? (row) => {
              const pid = execRowPid(execResult.rows[row]);
              if (pid !== null) openProcessPlugin(pid);
            } : undefined} />
        </>
      )}
      {result && (
        <>
          {history.length > 0 && <h4 className="font-mono font-semibold">{result.plugin}</h4>}
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 py-1">
            <RunSummary result={result} />
            <div className="flex flex-wrap items-center gap-2">
              <input type="search" aria-label={t("result.filterRows")} placeholder={t("result.filterRows")}
                className={`${inputClass} max-w-40`} value={rowFilter} onChange={(event) => setRowFilter(event.target.value)} />
              <button type="button" className={buttonClass} disabled={!canRerun || busy}
                onClick={() => { if (canRerun) submit(rerunRequest); }}>{t("result.rerun")}</button>
              <button type="button" className={buttonClass} disabled={(visibleRowIndices?.length ?? result.rows.length) === 0}
                onClick={() => downloadCsv("volatility-results.csv", [
                  result.columns.map((column) => column.name),
                  ...(visibleRowIndices?.map((index) => result.rows[index]) ?? result.rows).map((row) => row.values),
                ])}>{t("result.export")}</button>
            </div>
          </div>
          {Object.keys(overrides).length > 0 && <p className="md-text-muted" data-testid="override-hint">{t("table.reRunHint")}</p>}
          {resultHasPid && (
            <label className="flex items-center gap-1" data-testid="pid-filter">
              <input type="checkbox" checked={filterToPid} disabled={selectedPid === null}
                onChange={(e) => setFilterToPid(e.target.checked)} data-testid="pid-filter-toggle" />
              <span>{selectedPid === null ? t("selection.filterNone") : t("selection.filter", { pid: selectedPid })}</span>
            </label>
          )}
          <ResultsTable result={result} overrides={overrides} rules={tableRules.rules}
            indices={visibleRowIndices} onRowClick={rowClick} fillHeight={fillHeight} selectedRow={selectedRow}
            selectedPid={processSource(result.plugin) ? selectedPid : null}
            rowPid={processSource(result.plugin) ? (row) => rowPid(result, row) : undefined}
            onProcessPlugin={onProcessPlugin && processSource(result.plugin) ? (row) => {
              const pid = rowPid(result, row);
              if (pid !== null) openProcessPlugin(pid);
            } : undefined}
            onOverride={(column, space) => setOverrides((o) => {
              const next = { ...o };
              if (space === undefined) delete next[column]; else next[column] = space;
              return next;
            })} />
          {fillHeight ? <details className="shrink-0">
            <summary className="cursor-pointer md-text-secondary">{t("result.actions")}</summary>
            <ResultActions result={result} caseDir={caseDir} onHighlight={(c) => void highlight(c)} />
          </details> : <ResultActions result={result} caseDir={caseDir} onHighlight={(c) => void highlight(c)} />}
        </>
      )}

      {hint && !hint.ok && (
        <p role="status" data-testid="vol3-nav-hint" className="md-text-muted">{t(hint.hint, hint.params)}</p>
      )}
    </div>
  );
  return (
    <div data-testid="vol3-panel" className="h-full space-y-2.5 overflow-auto p-3.5 text-xs">
      <h3 className="font-semibold md-text-accent">{t("title")}</h3>
      {loadError && <p role="alert" data-testid="vol3-load-error" style={{ color: "var(--md-accent-red)" }}>{loadError}</p>}
      <label className="block space-y-0.5"><span className="md-text-secondary">{t("run.caseDir")}</span>
        <input type="text" value={caseDir} onChange={(e) => useImageStore.getState().setCaseDir(e.target.value)}
            placeholder={t("run.casePlaceholder")} className={inputClass} data-testid="vol3-case-dir" /></label>
      {!mslPath && !imageOnly && <div role="tablist" aria-label={t("mode.label")} className="flex flex-wrap gap-1" data-testid="vol3-mode">
        {MODES.map((m) => (
          <button key={m} type="button" role="tab" aria-selected={mode === m} data-testid={`vol3-mode-${m}`}
            onClick={() => setMode(m)}
            className={`${buttonClass} ${mode === m ? "bg-[var(--md-bg-hover)] md-text-accent" : ""}`}>{t(`mode.${m}`)}</button>
        ))}
      </div>}
      {/* Hidden, not unmounted: switching to Run must not discard the source being edited. */}
      {!mslPath && <div hidden={mode !== "editor"}>
        <PluginEditor viewPath={viewPath} caseDir={caseDir} running={busy}
          target={requestedSource?.destination === "editor" ? requestedSource : undefined}
          requestId={requestId} onRun={submit} />
      </div>}
      {mode === "processes" && (
        <section className="space-y-2">
          <label className="block space-y-1">
            <span>{t("processes.source")}</span>
            <select className={inputClass} value={processPlugin} onChange={(event) => {
              setProcessPlugin(event.target.value);
              setProcessResult(processRuns[processSource(event.target.value)] ?? null);
            }}>
              {processOptions.map((name) => <option key={name} value={name}>{processSource(name)}</option>)}
            </select>
          </label>
          {!processResult && inventory.inventory && <p className="md-text-secondary">
            {t("processes.showingInventory", { plugin: inventory.plugin })}
          </p>}
          {!processResult && inventory.error && <p role="alert" className="md-text-secondary">{inventory.error}</p>}
          {Object.keys(processRuns).length > 0 && <ul className="space-y-1 rounded border border-[var(--md-border)] p-2">
            {Object.entries(processRuns).map(([source, run]) => <li key={source} className="flex justify-between gap-1">
              <span className="font-mono">{source}</span><span>{t("result.rows", { returned: run.rows_returned, total: run.row_count })}</span>
            </li>)}
          </ul>}
          {scanOnly > 0 && !noticeDismissed && <div className="rounded border border-[var(--md-border)] p-2">
            <p>{t("processes.scanOnly", { count: scanOnly })}</p>
            <button type="button" className={buttonClass} onClick={() => setNoticeDismissed(true)}>{t("processes.dismiss")}</button>
          </div>}
          <ProcessTree result={processResult && canBuildTree(processResult.columns) ? processResult : null}
            inventory={inventory.inventory} loading={busy || inventory.status === "running"} onLoad={loadProcessTree}
            onProcessPlugin={onProcessPlugin ? openProcessPlugin : undefined}
            onSelect={(pid, rowIndex, location) => {
              if (location) navigateProcessLocation(location, pid);
              else if (processResult && rowIndex !== null) {
                void navigateRow(processResult.columns.flatMap((column) =>
                  addressRef(processResult, rowIndex, column.name) ?? []).map((ref) => ({ ...ref, pid })));
              } else void navigateRow([]);
            }} />
          {processResult && !canBuildTree(processResult.columns) && <p className="md-text-secondary">{t("processes.flatResult")}</p>}
        </section>
      )}
      {mode === "query" && (
        <QueryBox caseDir={caseDir} note={queryNote} onSendToHighlights={(q) => void sendQueryToHighlights(q)} />
      )}
      {/* The in-process runner needs an `.mdview`; an `.msl` gets the stock-vol form below instead. */}
      {mode === "run" && !mslPath && (
        <>
          {view && <div className="rounded-md border border-[var(--md-border)] p-2">
            <p>{t("run.context", { kind: view.kind, profile: view.profile?.origin ?? t("run.noProfile") })}</p>
            {selectedPid !== null && <span className="mt-1 inline-block rounded bg-[var(--md-bg-selected)] px-2 py-1">PID {selectedPid}</span>}
          </div>}
          <PluginPicker key={requestId} plugins={plugins} selected={selectedSource ? "" : selected} selectedFrom={selectedFrom} onSelect={choose}
            sources={sources} selectedSource={selectedSource?.name} onSelectSource={chooseSource} />
          {subprocessPlugin && viewPath && (
            <Vol3ExecViewControls key={`${subprocessPlugin.source}:${subprocessPlugin.name}`} plugin={subprocessPlugin}
              execution={execution} onRun={submitExec} disabled={running}
              viewPath={execTarget} pidScoped={execPidScoped} caseDir={activeCaseDir} defaultArgs={execArgs} />
          )}
          {!subprocessPlugin && description && (
            <ArgsForm requirements={requirements} draft={draft} errors={errors}
              pidAutoFill={ctx.kind === "process" ? pidArg : null}
              selectedPid={ctx.kind === "process" || pidArg === null ? null : selectedPid}
              selectedPidArg={pidArg}
              onChange={(name, value) => setDraft((d) => ({ ...d, [name]: value }))} />
          )}
          {!subprocessPlugin && description && <pre className="rounded border border-[var(--md-border)] p-2 font-mono whitespace-pre-wrap break-all">
            {selected} {JSON.stringify(buildArgs(requirements, draft).args)}
          </pre>}
          {!subprocessPlugin && <><div className="grid grid-cols-2 gap-2">
            <label className="space-y-0.5"><span className="md-text-secondary">{t("run.limit")}</span>
              <input type="text" value={limit} onChange={(e) => setLimit(e.target.value)} className={inputClass} data-testid="run-limit" /></label>
            <label className="space-y-0.5"><span className="md-text-secondary">{t("run.timeout")}</span>
              <input type="text" value={timeoutS} onChange={(e) => setTimeoutS(e.target.value)} className={inputClass} data-testid="run-timeout" /></label>
          </div>
          <label className="flex items-center gap-1"><input type="checkbox" checked={asJob} onChange={(e) => setAsJob(e.target.checked)} data-testid="run-async" />
            <span>{t("run.async")}</span></label>
          <div className="flex gap-2">
            <button type="button" className={buttonClass} data-testid="vol3-run"
              disabled={!viewPath || !selected || !description || !sourceSelectionValid || busy} onClick={start}>{t("run.button")}</button>
            {running && state.taskId && <button type="button" className={buttonClass} data-testid="vol3-cancel"
              onClick={() => void cancel()}>{t("run.cancel")}</button>}
          </div></>}
        </>
      )}
      {mode === "run" && !viewPath && !mslPath && <p className="md-text-muted" data-testid="needs-view">{t("run.needView")}</p>}
      {mode === "run" && mslPath && <Vol3ExecForm imagePath={mslPath} caseDir={caseDir} mslOnly />}
      {resultsTarget ? createPortal(results, resultsTarget) : !onRunStarted && results}
      {mode === "run" && !mslPath && (
        <details data-testid="rules-details">
          <summary className="cursor-pointer md-text-secondary">{t("rules.title")}</summary>
          <RuleEditor stored={tableRules.stored} ready={tableRules.ready} error={tableRules.error}
            plugin={result?.plugin ?? selected} columns={result?.columns.map((c) => c.name) ?? []}
            onAdd={(rule) => void tableRules.add(rule)} onDisable={(rule) => void tableRules.disable(rule)} />
        </details>
      )}
    </div>
  );
}
