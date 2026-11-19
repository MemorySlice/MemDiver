import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { deleteSession, getPathInfo } from "@/api/client";
import type { SessionInfo } from "@/api/types";
import { SessionIcon } from "@/components/common/SessionIcon";
import { ThemeToggle } from "@/components/ThemeToggle";
import { FileBrowser } from "@/components/wizard/FileBrowser";
import { useSessionLoader } from "@/hooks/useSessionLoader";
import { useAppStore } from "@/stores/app-store";
import { useImageStore } from "@/stores/image-store";
import { isRecoverySession } from "@/utils/session-names";

const kinds = ["process-dump", "memory-image", "directory"] as const;
type InputKind = typeof kinds[number] | "empty";
const button = "rounded-lg border border-[var(--md-border)] px-3 py-2 text-sm hover:bg-[var(--md-bg-hover)]";
const primary = "rounded-lg bg-[var(--md-accent-blue)] px-5 py-2 text-sm font-semibold md-text-on-accent";

function filename(path: string) {
  return path.split(/[\\/]/).at(-1) || path;
}

function kindOf(session: SessionInfo): InputKind {
  if (!session.input_path) return "empty";
  if (session.input_mode === "dataset" || session.input_mode === "run_directory") return "directory";
  if (/\.(lime|mdview|avml)$/i.test(session.input_path)) return "memory-image";
  return "process-dump";
}

function dateLabel(iso: string) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const today = date.toDateString() === new Date().toDateString();
  const day = today ? "Today" : date.toLocaleDateString(undefined, { day: "numeric", month: "short" });
  return `${day}, ${date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" })}`;
}

function SessionRow({ session, busy, onOpen, onDelete, onLocate }: {
  session: SessionInfo;
  busy: boolean;
  onOpen: () => void;
  onDelete: () => void;
  onLocate: () => void;
}) {
  const { t } = useTranslation("landing");
  const [checkedPath, setCheckedPath] = useState<{ path: string; exists: boolean }>();
  const [menu, setMenu] = useState(false);
  const path = session.input_path;
  useEffect(() => {
    if (!path) return;
    let current = true;
    void getPathInfo(path).then((info) => { if (current) setCheckedPath({ path, exists: info.exists }); }).catch(() => {});
    return () => { current = false; };
  }, [path]);
  const missing = checkedPath?.path === path && !checkedPath.exists;
  const name = path ? filename(path) : session.display_name || session.name;
  const folder = path.slice(0, Math.max(0, path.length - name.length));
  const displayFolder = folder.length > 58 ? `${folder.slice(0, 25)}…${folder.slice(-30)}` : folder;
  const temporary = /^\/(?:private\/)?(?:tmp\/|var\/folders\/)/.test(path);
  const kind = kindOf(session);

  return (
    <div data-testid={`session-row-${session.name}`} className="relative flex items-start gap-3 border-b border-[var(--md-border)] p-3 last:border-b-0">
      <span className={`rounded-lg p-2 session-kind-${kind}`}><SessionIcon name={`kind-${kind}`} /></span>
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button data-testid="open-session" className="max-w-full truncate text-sm font-semibold hover:underline" disabled={busy || missing} onClick={onOpen}>
            {name}
          </button>
          <span className={`rounded-full px-2 py-0.5 session-kind-${kind}`}>{t(`kind.${kind}`)}</span>
          {session.mode && <span className="capitalize md-text-muted">• {session.mode}</span>}
        </div>
        {folder && <p className="truncate text-xs font-mono md-text-muted" title={path}>{displayFolder}</p>}
        {missing ? <p className="text-xs text-[var(--md-accent-red)]"><SessionIcon name="status-error" /> {t("missing")}</p>
          : temporary && <p className="text-xs md-text-muted"><SessionIcon name="status-warning" /> {t("temporary")}</p>}
      </div>
      {missing && <button className={button} onClick={onLocate}>{t("locate")}</button>}
      <time className="hidden shrink-0 pt-1 text-xs md-text-muted sm:block" dateTime={session.created_at}>{dateLabel(session.created_at)}</time>
      <button className="rounded p-1 hover:bg-[var(--md-bg-hover)]" aria-label={t("actions", { name })} aria-expanded={menu}
        onKeyDown={(event) => { if (event.key === "Escape") setMenu(false); }}
        onClick={() => setMenu(!menu)}><SessionIcon name="more" /></button>
      {menu && <div className="md-panel absolute right-2 top-9 z-10 rounded-lg p-1 shadow-lg">
        <button className={button} onClick={() => { setMenu(false); onDelete(); }}>{t("common:delete")}</button>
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
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<InputKind | "all">("all");
  const [sort, setSort] = useState("recent");
  const [browsing, setBrowsing] = useState<"new" | SessionInfo | null>(null);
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

  function start(input: string, kind?: InputKind) {
    useImageStore.getState().setWizardImageMode(kind === "memory-image");
    useAppStore.setState({ inputPath: input, wizardStep: 0, pathInfo: null, appView: "wizard" });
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
    ? filename(a.input_path || a.name).localeCompare(filename(b.input_path || b.name))
    : b.created_at.localeCompare(a.created_at));
  const weekStart = new Date();
  weekStart.setHours(0, 0, 0, 0);
  weekStart.setDate(weekStart.getDate() - (weekStart.getDay() + 6) % 7);

  return (
    <div className="md-session-redesign min-h-screen bg-[var(--md-bg-primary)]">
      <header className="flex items-center justify-between border-b border-[var(--md-border)] px-5 py-3">
        <div className="flex items-center gap-2"><img src="/memdiver-logo.svg" alt="" className="h-6 w-6" />
          <span className="font-bold md-text-accent">MemDiver</span></div>
        <ThemeToggle segmented />
      </header>
      <main className="mx-auto grid max-w-7xl gap-8 px-5 py-8 md:grid-cols-[minmax(240px,1fr)_minmax(0,2.35fr)]">
        <section className="space-y-3">
          <h1 className="text-xl font-semibold">{t("start")}</h1>
          <p className="text-sm md-text-secondary">{t("startDescription")}</p>
          <form className="space-y-3 rounded-xl border border-dashed border-[var(--md-accent-blue)] p-3"
            onSubmit={(event) => { event.preventDefault(); if (path.trim()) start(path.trim()); }}>
            <label className="grid gap-2 text-sm">
              <span><SessionIcon name="upload" /> {t("inputLabel")}</span>
              <input className="rounded border border-[var(--md-border)] p-2 font-mono text-xs" value={path}
                placeholder="/path/to/dump.msl" onChange={(event) => setPath(event.target.value)} />
            </label>
            <div className="flex gap-2">
              <button type="button" className={button} onClick={() => setBrowsing("new")}>{t("browse")}</button>
              <button className={`${primary} flex-1`} disabled={!path.trim()}>{t("open")}</button>
            </div>
          </form>
          <h2 className="text-xs font-semibold uppercase md-text-muted">{t("whatCanOpen")}</h2>
          {kinds.map((kind) => <button key={kind} className="md-panel flex w-full items-start gap-3 rounded-xl p-3 text-left hover:bg-[var(--md-bg-hover)]"
            onClick={() => start(path.trim(), kind)}>
            <span className={`rounded p-2 session-kind-${kind}`}><SessionIcon name={`kind-${kind}`} /></span>
            <span><strong className="block text-sm">{t(`kind.${kind}`)}</strong>
              <span className="block text-xs md-text-secondary">{t(`description.${kind}`)}</span></span>
          </button>)}
          <button className="text-sm md-text-accent hover:underline" data-testid="new-session" onClick={() => start("")}>{t("newSession")}</button>
        </section>
        <section className="min-w-0 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-xl font-semibold">{t("continue")}</h2>
            <div className="flex flex-wrap gap-2 text-xs">
              <label className="flex items-center gap-1 rounded border border-[var(--md-border)] px-2"><SessionIcon name="search" />
                <input aria-label={t("search")} placeholder={t("search")} value={search} onChange={(event) => setSearch(event.target.value)} /></label>
              <select className="rounded border border-[var(--md-border)] p-1" aria-label={t("sort")} value={sort} onChange={(event) => setSort(event.target.value)}>
                <option value="recent">{t("lastOpened")}</option><option value="name">{t("name")}</option>
              </select>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {(["all", ...kinds] as const).map((kind) => <button key={kind} aria-pressed={filter === kind}
              className={`rounded-full px-3 py-1 text-xs border border-[var(--md-border)] ${filter === kind ? "bg-[var(--md-accent-blue)] md-text-on-accent" : ""}`}
              onClick={() => setFilter(kind)}>{t(`filters.${kind}`)} {kind === "all" ? normal.length : normal.filter((s) => kindOf(s) === kind).length}</button>)}
          </div>
          {recovery && !hideRecovery && <div data-testid="recovery-session" className="flex flex-wrap items-center gap-2 rounded-lg border border-[var(--md-accent-orange)] p-3 text-sm">
            <SessionIcon name="restore" /><div className="flex-1"><strong>{t("recovery.title")} · {dateLabel(recovery.created_at)}</strong>
              <p className="text-xs md-text-muted">{t("recovery.hint")}</p></div>
            <button className={button} onClick={() => void load(recovery.name)}>{t("restore")}</button>
            <button className={button} onClick={() => void remove(recovery.name)}>{t("common:delete")}</button>
            <button aria-label={t("common:close")} onClick={() => setHideRecovery(true)}><SessionIcon name="close" /></button>
          </div>}
          {background || loading ? <p role="status">{t("loadingSessions")}</p> : error ?
            <div role="alert">{error} <button className={button} onClick={() => void refreshSessions()}>{t("common:retry")}</button></div>
            : !filtered.length ? <p className="md-text-muted">{t(normal.length ? "noMatches" : "noSessions")}</p>
              : [true, false].map((recent) => {
                const group = filtered.filter((session) => (new Date(session.created_at) >= weekStart) === recent);
                return group.length > 0 && <div key={String(recent)} className="space-y-1">
                  <h3 className="text-xs font-semibold uppercase md-text-muted">{t(recent ? "thisWeek" : "earlier")}</h3>
                  <div className="md-panel rounded-xl">{group.map((session) => <SessionRow key={session.path} session={session}
                    busy={loadingSession !== null} onOpen={() => void load(session.name)} onDelete={() => void remove(session.name)}
                    onLocate={() => setBrowsing(session)} />)}</div>
                </div>;
              })}
        </section>
      </main>
      {browsing && <FileBrowser memoryFiles allFiles={browsing !== "new"} onClose={() => setBrowsing(null)}
        allowDirectorySelection={browsing === "new" || kindOf(browsing) === "directory"}
        onSelect={(chosen) => {
          setBrowsing(null);
          if (browsing === "new") start(chosen);
          else void load(browsing.name, { from: browsing.input_path, to: chosen });
        }} />}
    </div>
  );
}
