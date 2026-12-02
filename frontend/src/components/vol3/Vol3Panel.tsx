import { createPortal } from "react-dom";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { readableFailure } from "@/api/client";
import {
  describeVol3Plugin, listVol3Plugins, listVol3Sources, type RegisteredVol3Target, type Vol3SourceMeta, type Vol3Plugin, type Vol3PluginDescription, type Vol3QueryResult,
  type Vol3PluginSource, type Vol3Requirement, type Vol3RunRequest, type Vol3RunResult,
} from "@/api/vol3";
import { caseDirOfView, pidArgsOf } from "@/components/image/image-only";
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
import { Vol3ExecViewForm } from "./Vol3ExecViewForm";
import { useViewContext } from "./useViewContext";
import { buildArgs, initialDraft, type ArgDraft, type ArgErrors } from "./vol3-args";
import {
  QUERY_HIGHLIGHT_PLUGIN, addressRef, paintPluginHighlights, planColumnHighlights, planQueryHighlights, rowPid,
} from "./vol3-highlights";
import { asSubprocessPlugins, execViewTarget, isSubprocessPlugin } from "./vol3-exec-view";
import { resolveOffset, type NavResolution } from "./vol3-navigation";

const inputClass =
  "w-full px-2 py-1 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]";
const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

const MODES = ["run", "editor", "processes", "query"] as const;
type Mode = (typeof MODES)[number];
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
export function Vol3Panel({ resultsTarget, onRunStarted, requestedPlugin = "", requestedSource, requestId = 0 }: {
  resultsTarget?: HTMLElement | null;
  onRunStarted?: () => void;
  requestedPlugin?: string;
  requestedSource?: RegisteredVol3Target;
  requestId?: number;
} = {}) {
  const { t } = useTranslation("vol3");
  const activeDump = useActiveDump();
  const activePath = activeDump?.path ?? "";
  // The kernel view when a process sub-view is active (a process view is no in-process target).
  const { vol3ViewPath: viewPath, subView, imageOnly } = useWorkspaceMemoryContext();
  /** The open process view: a subprocess plugin with a pid argument runs on it so the backend adds `--pid`. */
  const processViewPath = subView ? activePath : "";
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
  const { state, run, cancel } = useVol3Run();
  const [submitted, setSubmitted] = useState<Vol3RunRequest | null>(null);
  const [history, setHistory] = useState<{ result: Vol3RunResult; request: Vol3RunRequest | null }[]>([]);
  const [openedRun, setOpenedRun] = useState<Vol3RunResult | null>(null);
  const result = onRunStarted ? openedRun : state.result;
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
      if (onRunStarted) {
        setHistory([...history.slice(-11), { result: state.result, request: submitted }]);
        setOpenedRun(state.result);
      }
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
    if (mslPath) return;
    // A newer view / case aborts the superseded catalogue request (the cleanup), not just ignores it.
    const controller = new AbortController();
    listVol3Plugins("linux", { viewPath, caseDir: activeCaseDir }, controller.signal)
      // An image view has no in-process context: every plugin, stock ones too, runs under `vol`.
      .then((l) => { if (!controller.signal.aborted) { setPlugins(imageOnly ? asSubprocessPlugins(l.plugins) : l.plugins); setLoadError(null); } })
      .catch((e) => { if (!controller.signal.aborted) setLoadError(readableFailure(e)); });
    return () => controller.abort();
  }, [mslPath, viewPath, activeCaseDir, imageOnly]);

  useEffect(() => {
    if (!activeCaseDir || mslPath || mode !== "run") return;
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
  }, [activeCaseDir, mode, mslPath, requestId]);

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
        setDraft(initialDraft(d.requirements));
      })
      .catch((e) => { if (request === describeRequest.current) setLoadError(readableFailure(e)); });
  }, []);
  const choose = useCallback((name: string, from?: Vol3PluginSource) => {
    resetSelection(name, from);
    // A subprocess plugin has no in-process requirements to describe: it runs by name under `vol`.
    if (!isSubprocessPlugin(plugins.find((p) => matchesPlugin(p, name, from)))) describe(name);
  }, [describe, resetSelection, plugins]);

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
  const requestKey = (requestedSource || requestedPlugin) && !mslPath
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
    if (!requestedSource) { if (!imageOnly) describe(requestedPlugin); }
    else if (requestedSource.destination === "run")
      describe(requestedSource.name, requestedSource.caseDir, requestedSource.sha256);
  }, [describe, requestKey, requestedPlugin, requestedSource, imageOnly]);

  const submit = (request: Vol3RunRequest) => {
    setSubmitted(request);
    onRunStarted?.();
    void run(request);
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

  const rowClick = async (row: number) => {
    if (!result) return;
    const refs = result.columns.map((c) => addressRef(result, row, c.name)).filter((r) => r !== null);
    const intervals = ctx.mode === "vas" ? await loadIntervals() : null;
    const tried = refs.map((ref) => resolveOffset(ref, ctx, intervals));
    const hit = tried.find((r) => r.ok);
    if (hit?.ok) {
      setHint(null);
      useHexStore.getState().scrollToOffset(hit.offset);
    } else {
      setHint(tried[0] ?? { ok: false, hint: "nav.noAddress" });
    }
  };

  const highlight = async (column: string) => {
    if (!result) return;
    const intervals = ctx.mode === "vas" ? await loadIntervals() : null;
    const plan = planColumnHighlights(result, column, ctx, intervals, { dumpPath: viewPath });
    paintPluginHighlights(result.plugin, plan.regions);
    setHint(plan.placed === 0 ? (plan.firstRefusal ?? { ok: false, hint: "nav.noAddress" }) : null);
  };

  const running = state.status === "running";
  const selectedPlugin = selectedSource ? undefined : plugins.find((p) => matchesPlugin(p, selected, selectedFrom));
  const subprocessPlugin = isSubprocessPlugin(selectedPlugin) ? selectedPlugin : undefined;
  const execTarget = execViewTarget(subprocessPlugin, { kernelViewPath: viewPath, processViewPath });
  const imageExecArgs = imageOnly && subprocessPlugin ? pidArgsOf(subprocessPlugin.pid_argument ?? undefined, selectedPid) : "";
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
  const rerunRequest = onRunStarted ? history.find((item) => item.result === result)?.request : submitted;
  // A saved source may have been replaced since this result. Its current version
  // must be chosen from Your plugins before starting another run.
  const canRerun = rerunRequest && !rerunRequest.source_name && rerunRequest.view_path === viewPath;
  const results = (
    <>
      {history.length > 0 && <div className="flex gap-2 overflow-x-auto" role="group" aria-label={t("result.runHistory")}>
        {history.map(({ result: item }, index) => (
          <button type="button" key={index} className={`${buttonClass} shrink-0 ${item === openedRun ? "bg-[var(--md-bg-selected)]" : ""}`}
            aria-pressed={item === openedRun} onClick={() => { setOpenedRun(item); setHint(null); setRowFilter(""); }}>
            {item.plugin} · {item.rows_returned}
          </button>
        ))}
      </div>}
      {running && (
        <p role="status" data-testid="vol3-progress">
          {state.msg ?? t("run.running")}{pct !== null && ` ${t("run.progress", { pct })}`}</p>
      )}
      {state.status === "cancelling" && <p role="status" data-testid="vol3-cancelling">{t("run.cancelling")}</p>}
      {state.status === "cancelled" && <p role="status" data-testid="vol3-cancelled">{t("run.cancelled")}</p>}
      {state.status === "error" && <p role="alert" data-testid="vol3-error" style={{ color: "var(--md-accent-red)" }}>{state.error}</p>}
      {result && (
        <>
          {history.length > 0 && <h4 className="font-mono font-semibold">{result.plugin}</h4>}
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 py-1">
            <RunSummary result={result} />
            <div className="flex flex-wrap items-center gap-2">
              <input type="search" aria-label={t("result.filterRows")} placeholder={t("result.filterRows")}
                className={`${inputClass} max-w-40`} value={rowFilter} onChange={(event) => setRowFilter(event.target.value)} />
              <button type="button" className={buttonClass} disabled={!canRerun || running || state.status === "cancelling"}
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
            indices={visibleRowIndices} onRowClick={(r) => void rowClick(r)}
            onOverride={(column, space) => setOverrides((o) => {
              const next = { ...o };
              if (space === undefined) delete next[column]; else next[column] = space;
              return next;
            })} />
          {hint && !hint.ok && (
            <p role="status" data-testid="vol3-nav-hint" className="md-text-muted">{t(hint.hint, hint.params)}</p>
          )}
          <ResultActions result={result} caseDir={caseDir} onHighlight={(c) => void highlight(c)} />
        </>
      )}

    </>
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
        <PluginEditor viewPath={viewPath} caseDir={caseDir} running={state.status === "running"}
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
            loading={running} onLoad={loadProcessTree} />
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
          <PluginPicker plugins={plugins} selected={selectedSource ? "" : selected} selectedFrom={selectedFrom} onSelect={choose}
            sources={sources} selectedSource={selectedSource?.name} onSelectSource={chooseSource} />
          {subprocessPlugin && viewPath && (
            // An image view pre-fills `--pid <selected>`: another selected pid is a new form, never a stale --pid.
            <Vol3ExecViewForm key={`${subprocessPlugin.name}\u0000${execTarget}\u0000${imageExecArgs}`} plugin={subprocessPlugin}
              viewPath={execTarget} pidScoped={execTarget === processViewPath && processViewPath !== ""} caseDir={activeCaseDir}
              defaultArgs={imageExecArgs} />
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
              disabled={!viewPath || !selected || !description || !sourceSelectionValid || running || state.status === "cancelling"} onClick={start}>{t("run.button")}</button>
            {running && state.taskId && <button type="button" className={buttonClass} data-testid="vol3-cancel"
              onClick={() => void cancel()}>{t("run.cancel")}</button>}
          </div></>}
        </>
      )}
      {mode === "run" && !viewPath && !mslPath && <p className="md-text-muted" data-testid="needs-view">{t("run.needView")}</p>}
      {mode === "run" && mslPath && <Vol3ExecForm imagePath={mslPath} caseDir={caseDir} mslOnly />}
      {resultsTarget ? createPortal(results, resultsTarget) : results}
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
