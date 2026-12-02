import { OpenFindingReference } from "@/components/finding-reference/FindingReferenceControls";
import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { copySession, deleteSession, getPathInfo, readableFailure, revealSession } from "@/api/client";
import type { PathInfo, SessionInfo } from "@/api/types";
import { MODE_ACCENT } from "@/components/analysis/mode-accent";
import type { AppMode } from "@/stores/app-store";
import { SessionIcon } from "@/components/common/SessionIcon";
import { ThemeToggle } from "@/components/ThemeToggle";
import { FileBrowser } from "@/components/wizard/FileBrowser";
import { useSessionLoader } from "@/hooks/useSessionLoader";
import { useAppStore } from "@/stores/app-store";
import { useImageStore } from "@/stores/image-store";
import { baseName } from "@/utils/path";
import { isRecoverySession } from "@/utils/session-names";

const kinds = ["process-dump", "memory-image", "directory"] as const;
type InputKind = typeof kinds[number] | "empty";
const button = "rounded-lg border border-[var(--md-border)] px-3 py-2 text-sm hover:bg-[var(--md-bg-hover)]";
const primary = "rounded-lg bg-[var(--md-accent-blue)] px-5 py-2 text-sm font-semibold md-text-on-accent";

/** A drop may carry a path the server can open. Browser File names alone cannot. */
function droppedServerPath(data: DataTransfer): string | null {
  const entries = (data.getData("text/uri-list") || data.getData("text/plain"))
    .split(/\r?\n/).map((entry) => entry.trim()).filter((entry) => entry && !entry.startsWith("#"));
  if (entries.length !== 1) return null;
  const [entry] = entries;
  if (entry.startsWith("/") || /^[A-Za-z]:[\\/]/.test(entry)) return entry;
  try {
    const url = new URL(entry);
    if (url.protocol !== "file:" || (url.hostname && url.hostname !== "localhost") || url.search || url.hash) return null;
    const path = decodeURIComponent(url.pathname);
    return path.replace(/^\/([A-Za-z]:[\\/])/, "$1") || null;
  } catch {
    return null;
  }
}

function kindOf(session: SessionInfo): InputKind {
  if (!session.input_path) return "empty";
  if (session.input_mode === "dataset" || session.input_mode === "run_directory") return "directory";
  if (/\.(lime|mdview|avml)$/i.test(session.input_path)) return "memory-image";
  return "process-dump";
}

const lastOpened = (session: SessionInfo) => session.last_opened_at || session.created_at;

function dateLabel(iso: string) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const today = date.toDateString() === new Date().toDateString();
  const yesterday = new Date();
  yesterday.setDate(yesterday.getDate() - 1);
  const day = today ? "Today" : date.toDateString() === yesterday.toDateString()
    ? "Yesterday" : date.toLocaleDateString(undefined, { day: "numeric", month: "short" });
  return `${day}, ${date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" })}`;
}

function SessionRow({ session, busy, onOpen, onDelete, onLocate, onCopy, onReveal }: {
  session: SessionInfo;
  busy: boolean;
  onOpen: () => void;
  onDelete: () => void;
  onLocate: () => void;
  onCopy: (rename: boolean) => void;
  onReveal: () => void;
}) {
  const { t } = useTranslation("landing");
  const [checkedPath, setCheckedPath] = useState<{ path: string; info: PathInfo }>();
  const [menu, setMenu] = useState(false);
  const path = session.input_path;
  useEffect(() => {
    if (!path) return;
    let current = true;
    void getPathInfo(path, true).then((info) => { if (current) setCheckedPath({ path, info }); }).catch(() => {});
    return () => { current = false; };
  }, [path]);
  const pathInfo = checkedPath?.path === path ? checkedPath.info : undefined;
  const missing = pathInfo?.exists === false;
  const canReveal = pathInfo?.exists === true && /Mac/.test(navigator.platform)
    && ["localhost", "127.0.0.1", "[::1]"].includes(window.location.hostname);
  const inputName = path ? baseName(path) : "";
  const name = session.display_name || session.name || inputName;
  const trimmedPath = path.replace(/[\\/]+$/, "");
  const folder = trimmedPath.slice(0, Math.max(0, trimmedPath.length - inputName.length));
  const displayFolder = folder.length > 58 ? `${folder.slice(0, 25)}…${folder.slice(-30)}` : folder;
  const temporary = /^\/(?:private\/)?(?:tmp\/|var\/folders\/)/.test(path);
  const kind = kindOf(session);
  const dumpCount = session.dump_count || (kind === "directory" ? pathInfo?.dump_count : undefined);
  const context = !missing ? [
    pathInfo?.memory_format === "msl" ? t("context.memSlice") : null,
    dumpCount ? t("context.dumps", { count: dumpCount }) : null,
    pathInfo?.has_keylog ? t("context.keylog") : null,
  ].filter(Boolean) : [];

  return (
    <div data-testid={`session-row-${session.name}`} className="relative flex items-center gap-3.5 border-b border-[var(--md-border)] py-3 pl-3.5 pr-2.5 last:border-b-0">
      <span className={`session-kind-tile session-kind-${kind}`}><SessionIcon name={`kind-${kind}`} /></span>
      <div className="min-w-0 flex-1 space-y-[3px]">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button data-testid="open-session" title={session.display_name} className="max-w-full truncate text-sm font-semibold hover:underline" disabled={busy || missing} onClick={onOpen}>
            {name}
          </button>
          <span className={`rounded-full px-2 py-0.5 session-kind-${kind}`}>{t(`kind.${kind}`)}</span>
          {session.mode && <span className="inline-flex items-center gap-1 capitalize md-text-muted"><span aria-hidden="true" className="h-2 w-2 rounded-full" style={{ backgroundColor: MODE_ACCENT[session.mode as AppMode] ?? "var(--md-text-muted)" }} />{session.mode}</span>}
        </div>
        {inputName && <p className="flex min-w-0 gap-1.5 text-xs font-mono" title={path}>
          <span className="truncate">{inputName}</span>
          <span className="min-w-0 truncate md-text-muted">{displayFolder}</span>
        </p>}
        {kind === "empty" && <span className="session-empty-hint">{t("emptyHint")}</span>}
        {context.length > 0 && <div className="flex flex-wrap gap-1">
          {context.map((label) => <span key={label} className="session-empty-hint">{label}</span>)}
        </div>}
        {missing ? <p className="text-xs text-[var(--md-accent-red)]"><SessionIcon name="status-error" /> {t("missing")}</p>
          : temporary && <p className="text-xs md-text-muted"><SessionIcon name="status-warning" /> {t("temporary")}</p>}
      </div>
      {missing && <button className={button} onClick={onLocate}>{t("locate")}</button>}
      <time className="hidden shrink-0 text-xs md-text-muted sm:block" dateTime={lastOpened(session)}>{dateLabel(lastOpened(session))}</time>
      <button className="rounded p-1 hover:bg-[var(--md-bg-hover)]" aria-label={t("actions", { name })} aria-expanded={menu}
        onKeyDown={(event) => { if (event.key === "Escape") setMenu(false); }}
        onClick={() => setMenu(!menu)}><SessionIcon name="more" /></button>
      {menu && <div className="md-panel absolute right-2 top-9 z-10 grid min-w-36 rounded-lg p-1 shadow-lg"
        onKeyDown={(event) => { if (event.key === "Escape") setMenu(false); }}>
        {[
          { label: t("open"), action: onOpen, disabled: busy || missing },
          { label: t("rename"), action: () => onCopy(true), disabled: busy },
          { label: t("duplicate"), action: () => onCopy(false), disabled: busy },
          { label: t("reveal"), action: onReveal, disabled: busy || !canReveal },
          { label: t("common:delete"), action: onDelete, disabled: busy },
        ].map(({ label, action, disabled }) => <button type="button" key={label} disabled={disabled}
          className="rounded px-2 py-1.5 text-left text-sm hover:bg-[var(--md-bg-hover)] disabled:opacity-50"
          onClick={() => { setMenu(false); action(); }}>{label}</button>)}
      </div>}
    </div>
  );
}

export function SessionLanding({ background = false }: { background?: boolean }) {
  const { t } = useTranslation("landing");
  const { sessions, loading, refresh, loadAndRestore } = useSessionLoader();
  const [loadingSession, setLoadingSession] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [path, setPath] = useState("");
  const [dropNotice, setDropNotice] = useState("");
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<InputKind | "all">("all");
  const [sort, setSort] = useState("recent");
  const [browsing, setBrowsing] = useState<"new" | "hunt" | SessionInfo | null>(null);
  const [hideRecovery, setHideRecovery] = useState(false);
  const refreshSessions = useCallback(async () => {
    setError("");
    try {
      await refresh();
    } catch (error) {
      setError(error instanceof Error ? error.message : t("loadSessionsError"));
    }
  }, [refresh, t]);
  useEffect(() => { if (!background) void refreshSessions(); }, [background, refreshSessions]);

  const [actionError, setActionError] = useState("");

  async function copy(session: SessionInfo, rename: boolean) {
    const suggestion = rename ? session.name : t("copyName", { name: session.name });
    const name = window.prompt(t(rename ? "renamePrompt" : "duplicatePrompt"), suggestion)?.trim();
    if (!name || (rename && name === session.name)) return;
    setActionError("");
    setLoadingSession(session.name);
    try {
      await copySession(session.name, name, rename);
      await refreshSessions();
    } catch (failure) {
      setActionError(readableFailure(failure));
    } finally {
      setLoadingSession(null);
    }
  }

  async function reveal(session: SessionInfo) {
    setActionError("");
    try {
      await revealSession(session.name);
    } catch (failure) {
      setActionError(readableFailure(failure));
    }
  }

  function start(input: string, kind?: InputKind, hunt = false) {
    useImageStore.getState().setWizardImageMode(kind === "memory-image");
    useAppStore.setState({ inputPath: input, wizardStep: 0, pathInfo: null, captureFolder: null, captureIssues: {}, pendingWorkspaceTool: hunt ? "key-hunt" : null, appView: "wizard" });
  }

  async function load(name: string, relocation?: { from: string; to: string }) {
    setLoadingSession(name);
    setError("");
    try {
      await loadAndRestore(name, { onError: setError, relocation });
    } finally {
      setLoadingSession(null);
    }
  }

  async function remove(name: string) {
    if (!window.confirm(isRecoverySession(name) ? t("recovery.deleteConfirm") : t("deleteConfirm", { name }))) return;
    try {
      await deleteSession(name);
      await refreshSessions();
    } catch {
      setError(t("deleteFailed"));
    }
  }

  const recovery = sessions.find((session) => isRecoverySession(session.name));
  const normal = sessions.filter((session) => !isRecoverySession(session.name));
  const needle = search.trim().toLowerCase();
  const filtered = normal.filter((session) => (filter === "all" || kindOf(session) === filter)
    && `${session.display_name} ${session.name} ${session.input_path}`.toLowerCase().includes(needle));
  filtered.sort((a, b) => sort === "name"
    ? (a.display_name || a.name).localeCompare(b.display_name || b.name)
    : (Date.parse(sort === "created" ? b.created_at : lastOpened(b)) || 0) - (Date.parse(sort === "created" ? a.created_at : lastOpened(a)) || 0));
  const weekStart = new Date();
  weekStart.setHours(0, 0, 0, 0);
  weekStart.setDate(weekStart.getDate() - (weekStart.getDay() + 6) % 7);

  // The testid marks the landing screen the user is ON: the wizard's inert backdrop copy
  // (`background`) carries none, so a test can tell "back on landing" from "wizard open".
  return (
    <div className="md-session-redesign min-h-screen bg-[var(--md-bg-primary)]"
      data-testid={background ? undefined : "session-landing"}>
      <header className="flex h-14 items-center justify-between border-b border-[var(--md-border)] bg-[var(--md-bg-secondary)] px-6">
        <div className="flex items-center gap-2"><img src="/memdiver-logo.svg" alt="" className="h-6 w-6" />
          <span className="font-bold md-text-accent">MemDiver</span></div>
        {!background && <OpenFindingReference onOpen={() => useAppStore.getState().completeWizard()} />}
        <ThemeToggle segmented />
      </header>
      <main className="mx-auto grid max-w-[1240px] gap-7 px-6 pt-8 pb-12 md:grid-cols-[minmax(17rem,29fr)_minmax(0,71fr)]">
        <section className="space-y-3.5">
          <div>
            <h1 className="text-[22px] font-semibold">{t("start")}</h1>
            <p className="mt-1.5 text-sm md-text-secondary">{t("startDescription")}</p>
          </div>
          <form className="space-y-3 rounded-[14px] border border-dashed border-[var(--md-accent-blue)] bg-[color-mix(in_srgb,var(--md-accent-blue)_6%,var(--md-bg-primary))] p-[18px]"
            onDragOver={(event) => {
              event.preventDefault();
              event.dataTransfer.dropEffect = "copy";
            }}
            onDrop={(event) => {
              event.preventDefault();
              const chosen = droppedServerPath(event.dataTransfer);
              if (chosen) setPath(chosen);
              setDropNotice(chosen ? "" : t("dropNeedsPath"));
            }}
            onSubmit={(event) => { event.preventDefault(); if (path.trim()) start(path.trim()); }}>
            <label className="grid gap-2 text-sm">
              <span className="flex items-center gap-2.5 md-text-secondary"><span className="md-text-accent"><SessionIcon name="upload" size={20} /></span>{t("inputLabel")}</span>
              <input className="h-[42px] min-w-0 rounded-lg border border-[var(--md-border)] bg-[var(--md-bg-secondary)] px-3 font-mono text-xs" value={path}
                placeholder={t("pathPlaceholder")} onChange={(event) => { setPath(event.target.value); setDropNotice(""); }} />
            </label>
            <div className="flex gap-2">
              <button type="button" className={path.trim() ? button : primary} onClick={() => setBrowsing("new")}>{t("browse")}</button>
              <button className={`${path.trim() ? primary : "md-control-button cursor-not-allowed"} flex-1`} disabled={!path.trim()}>{t("open")}</button>
            </div>
            {dropNotice && <p role="status" className="text-xs md-text-secondary">{dropNotice}</p>}
          </form>
          <button className="md-bg-secondary flex w-full items-center gap-3 rounded-xl border border-[var(--md-accent-blue)] p-3 text-left hover:bg-[var(--md-bg-hover)]!"
            onClick={() => setBrowsing("hunt")}>
            <span className="session-kind-tile session-kind-memory-image"><SessionIcon name="hunt" size={20} /></span>
            <span className="flex-1"><strong className="block text-sm">{t("hunt.title")}</strong>
              <span className="block text-sm leading-5 md-text-secondary">{t("hunt.description")}</span></span>
            <span className="md-text-accent"><SessionIcon name="chevron-right" /></span>
          </button>
          <h2 className="text-xs font-semibold uppercase md-text-muted">{t("whatCanOpen")}</h2>
          {kinds.map((kind) => <button key={kind} className="md-panel flex w-full items-start gap-3 rounded-xl p-3 text-left hover:bg-[var(--md-bg-hover)]!"
            onClick={() => start(path.trim(), kind)}>
            <span className={`session-kind-tile session-kind-${kind}`}><SessionIcon name={`kind-${kind}`} /></span>
            <span><strong className="block text-sm">{t(`kind.${kind}`)}</strong>
              <span className="block text-xs md-text-secondary">{t(`description.${kind}`)}</span>
              <span className="mt-1 block text-xs font-mono md-text-muted">{t(`flow.${kind}`)}</span></span>
          </button>)}
          <p className="text-xs md-text-muted">{t("referenceNote")}</p>
          <button className="text-sm md-text-accent hover:underline" data-testid="new-session" onClick={() => start("")}>{t("newSession")}</button>
        </section>
        <section className="min-w-0 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[22px] font-semibold">{t("continue")}</h2>
            <div className="flex flex-wrap gap-2 text-xs">
              <label className="flex items-center gap-1.5 rounded-lg border border-[var(--md-border)] md-bg-secondary px-2.5 h-9"><SessionIcon name="search" />
                <input type="search" className="w-[11.5rem] max-w-full bg-transparent text-sm" aria-label={t("search")} placeholder={t("search")} value={search} onChange={(event) => setSearch(event.target.value)} /></label>
              <label className="flex items-center gap-1.5 md-text-secondary">
              {t("sortLabel")}
              <select className="h-9 rounded-lg border border-[var(--md-border)] md-bg-secondary px-2 text-sm" aria-label={t("sort")} value={sort} onChange={(event) => setSort(event.target.value)}>
                <option value="recent">{t("lastOpened")}</option><option value="name">{t("name")}</option>
                <option value="created">{t("created")}</option>
              </select>
              </label>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {(["all", "memory-image", "process-dump", "directory"] as const).map((kind) => <button key={kind} aria-pressed={filter === kind}
              className={`rounded-full px-3 py-1 text-xs border border-[var(--md-border)] ${filter === kind ? "bg-[var(--md-accent-blue)] md-text-on-accent" : ""}`}
              onClick={() => setFilter(kind)}>{t(`filters.${kind}`)} {kind === "all" ? normal.length : normal.filter((s) => kindOf(s) === kind).length}</button>)}
          </div>
          {filter === "all" && recovery && !hideRecovery && <div data-testid="recovery-session" className="session-recovery-banner flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm">
            <span className="session-recovery-icon"><SessionIcon name="restore" size={18} /></span><div className="flex-1"><strong>{t("recovery.title")} · {dateLabel(recovery.created_at)}</strong>
              <p className="text-xs md-text-muted">{t("recovery.hint")}</p></div>
            <button className={button} onClick={() => void load(recovery.name)}>{t("restore")}</button>
            <button className="rounded px-3 py-2 text-sm hover:bg-[var(--md-bg-hover)]" onClick={() => void remove(recovery.name)}>{t("common:delete")}</button>
            <button aria-label={t("common:close")} onClick={() => setHideRecovery(true)}><SessionIcon name="close" /></button>
          </div>}
          {actionError && <p role="alert">{actionError}</p>}
          {background || loading ? <p role="status">{t("loadingSessions")}</p> : error ?
            <div role="alert">{error} <button className={button} onClick={() => void refreshSessions()}>{t("common:retry")}</button></div>
            : !filtered.length ? <p className="md-text-muted">{t(normal.length ? "noMatches" : "noSessions")}</p>
              : [true, false].map((recent) => {
                const group = filtered.filter((session) => (new Date(lastOpened(session)) >= weekStart) === recent);
                return group.length > 0 && <div key={String(recent)} className="space-y-1">
                  <h3 className="text-xs font-semibold uppercase md-text-muted">{t(recent ? "thisWeek" : "earlier")}</h3>
                  <div className="md-panel rounded-xl">{group.map((session) => <SessionRow key={session.path} session={session}
                    busy={loadingSession !== null} onOpen={() => void load(session.name)} onDelete={() => void remove(session.name)}
                    onCopy={(rename) => void copy(session, rename)} onReveal={() => void reveal(session)}
                    onLocate={() => setBrowsing(session)} />)}</div>
                </div>;
              })}
        </section>
      </main>
      {browsing && <FileBrowser memoryFiles allFiles={typeof browsing !== "string"} onClose={() => setBrowsing(null)}
        allowDirectorySelection={typeof browsing === "string" || kindOf(browsing) === "directory"}
        directoriesOnly={browsing === "hunt"}
        onSelect={(chosen) => {
          setBrowsing(null);
          if (browsing === "new") {
            setPath(chosen);
            setDropNotice("");
          } else if (browsing === "hunt") start(chosen, undefined, true);
          else void load(browsing.name, { from: browsing.input_path, to: chosen });
        }} />}
    </div>
  );
}
