import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useVirtualizer } from "@tanstack/react-virtual";

import type { ProcessRow } from "@/api/image";
import { filterAndSort, type ProcessSortKey } from "./process-sort";

const ROW_HEIGHT = 29;

const GRID = "grid grid-cols-[minmax(2.5rem,auto)_minmax(2rem,auto)_minmax(3rem,1fr)_minmax(2rem,auto)_auto] gap-1 items-center px-1";
const ACTION_BUTTON = "inline-flex size-6 items-center justify-center rounded md-text-accent hover:bg-[var(--md-bg-hover)] disabled:opacity-40";
type DisplayRow = { group: string; count: number } | { process: ProcessRow; depth: number };
type Arrangement = "flat" | "byBinary" | "tree";

function arrangeProcesses(rows: readonly ProcessRow[], arrangement: Arrangement, collapsed: ReadonlySet<string>): DisplayRow[] {
  if (arrangement === "flat") return rows.map((process) => ({ process, depth: 0 }));
  if (arrangement === "byBinary") {
    const groups = new Map<string, ProcessRow[]>();
    for (const row of rows) {
      if (!groups.has(row.comm)) groups.set(row.comm, []);
      groups.get(row.comm)?.push(row);
    }
    return [...groups].flatMap(([group, members]) => [
      { group, count: members.length },
      ...(!collapsed.has(group) ? members.map((process) => ({ process, depth: 1 })) : []),
    ]);
  }

  const parents = new Map(rows.map((row) => [row.pid, row]));
  const children = new Map<number, ProcessRow[]>();
  const roots: ProcessRow[] = [];
  for (const row of rows) {
    if (row.ppid === null || row.pid === row.ppid || !parents.has(row.ppid)) roots.push(row);
    else {
      if (!children.has(row.ppid)) children.set(row.ppid, []);
      children.get(row.ppid)?.push(row);
    }
  }
  const output: DisplayRow[] = [];
  const visited = new Set<number>();
  // Corrupted task lists can contain parent cycles. Walk known roots first
  // and show any remaining entries once, even when no root can be found.
  for (const root of [...roots, ...rows]) {
    const pending = [{ process: root, depth: 0 }];
    while (pending.length) {
      const item = pending.pop()!;
      if (visited.has(item.process.pid)) continue;
      visited.add(item.process.pid);
      output.push(item);
      for (const child of [...children.get(item.process.pid) ?? []].reverse()) {
        pending.push({ process: child, depth: item.depth + 1 });
      }
    }
  }
  return output;
}

/** Virtualized pslist table with filter box, pid/name sorting and row actions. */
export function ProcessTable({ rows, onOpen, onExtract, busy, selectedPid = null, onSelect, onProcessPlugin, defaultArrangement = "flat" }: {
  rows: readonly ProcessRow[];
  onOpen: (row: ProcessRow) => void;
  onExtract: (row: ProcessRow) => void;
  busy: boolean;
  /** The pid selected across panels (D14), marked in the table. */
  selectedPid?: number | null;
  onSelect?: (row: ProcessRow) => void;
  onProcessPlugin?: (row: ProcessRow) => void;
  defaultArrangement?: Arrangement;
}) {
  const { t } = useTranslation("image");
  const [filter, setFilter] = useState("");
  const [sortKey, setSortKey] = useState<ProcessSortKey>("pid");
  const [desc, setDesc] = useState(false);
  const [arrangement, setArrangement] = useState<Arrangement>(defaultArrangement);
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set());
  const shown = useMemo(
    () => filterAndSort(rows, filter, sortKey, desc), [rows, filter, sortKey, desc]);
  const entries = useMemo(
    () => arrangeProcesses(shown, arrangement, collapsed), [shown, arrangement, collapsed]);
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: entries.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 8,
  });

  const sortBy = (key: ProcessSortKey) => {
    if (key === sortKey) setDesc(!desc);
    else { setSortKey(key); setDesc(false); }
  };
  const arrow = (key: ProcessSortKey) => (key === sortKey ? (desc ? " ▾" : " ▴") : "");

  return (
    <div data-testid="process-table" className="space-y-2">
      <div className="relative">
        <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"
          strokeLinecap="round" className="pointer-events-none absolute left-2.5 top-2.5 size-4 md-text-muted">
          <circle cx="10.5" cy="10.5" r="6" />
          <path d="m15 15 5 5" />
        </svg>
        <input type="search" value={filter} onChange={(e) => setFilter(e.target.value)}
          aria-label={t("processes.filter")} placeholder={t("processes.filter")}
          className="h-9 w-full rounded-lg border border-[var(--md-border)] md-bg-secondary pl-8 pr-2 text-[13px]" />
      </div>
      <div role="group" aria-label={t("processes.arrangement")} className="flex gap-1 rounded-lg md-bg-tertiary p-[3px]">
        {(["tree", "byBinary", "flat"] as const).map((choice) => (
          <button type="button" key={choice} aria-pressed={choice === arrangement}
            className={`min-h-7 flex-1 rounded-md px-1 text-xs ${choice === arrangement ? "md-bg-secondary font-semibold shadow-xs" : "md-text-secondary hover:bg-[var(--md-bg-hover)]"}`}
            onClick={() => { setArrangement(choice); if (scrollRef.current) scrollRef.current.scrollTop = 0; }}>
            {t(`processes.${choice}`)}
          </button>
        ))}
      </div>
      <div className="text-xs md-text-muted">
        {t("processes.count", { shown: shown.length, total: rows.length })}
      </div>
      <div className={`${GRID} text-xs font-medium md-text-secondary`}>
        <button onClick={() => sortBy("pid")} data-testid="sort-pid" className="text-left">
          {t("processes.col.pid")}{arrow("pid")}</button>
        <span>{t("processes.col.ppid")}</span>
        <button onClick={() => sortBy("comm")} data-testid="sort-comm" className="text-left">
          {t("processes.col.comm")}{arrow("comm")}</button>
        <span>{t("processes.col.uid")}</span>
        <span>{t("processes.col.actions")}</span>
      </div>
      <div ref={scrollRef} className="overflow-auto max-h-64" data-testid="process-scroll">
        <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
          {virtualizer.getVirtualItems().map((item) => {
            const entry = entries[item.index];
            if ("group" in entry) return (
              <button type="button" key={`group-${entry.group}`} aria-expanded={!collapsed.has(entry.group)}
                className="absolute left-0 flex w-full items-center justify-between gap-1 rounded bg-[var(--md-bg-hover)] px-2 text-xs"
                style={{ top: item.start, height: ROW_HEIGHT }}
                onClick={() => setCollapsed((current) => {
                  const next = new Set(current);
                  if (next.has(entry.group)) next.delete(entry.group);
                  else next.add(entry.group);
                  return next;
                })}>
                <span className="flex min-w-0 items-center gap-1.5">
                  <svg aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5"
                    strokeLinecap="round" strokeLinejoin="round" className="size-3 shrink-0">
                    <path d={collapsed.has(entry.group) ? "m6 3 5 5-5 5" : "m3 6 5 5 5-5"} />
                  </svg>
                  <span className="truncate font-mono font-semibold">{entry.group}</span>
                </span>
                <span className="shrink-0 rounded-full md-bg-tertiary px-1.5 md-text-secondary">{t("processes.groupCount", { count: entry.count })}</span>
              </button>
            );
            const { process: row, depth } = entry;
            return (
              <div key={row.pid} data-testid="process-row"
                onClick={onSelect ? () => onSelect(row) : undefined}
                onContextMenu={onProcessPlugin ? (event) => {
                  event.preventDefault();
                  onProcessPlugin(row);
                } : undefined}
                className={`${GRID} text-xs font-mono absolute left-0 w-full ${onSelect ? "cursor-pointer" : ""} ${selectedPid === row.pid ? "bg-[var(--md-bg-selected)]" : "hover:bg-[var(--md-bg-hover)]"}`}
                style={{ top: item.start, height: ROW_HEIGHT }}>
                {onSelect ? (
                  <button type="button" onClick={(event) => { event.stopPropagation(); onSelect(row); }} data-testid="process-select"
                    aria-pressed={selectedPid === row.pid} title={t("processes.select")}
                    aria-label={`${t("processes.select")} ${row.pid}`}
                    className={`text-left ${selectedPid === row.pid ? "font-bold underline" : ""}`}>
                    {selectedPid === row.pid ? "● " : ""}{row.pid}</button>
                ) : <span>{row.pid}</span>}
                <span>{row.ppid}</span>
                <span className="truncate" style={{ paddingInlineStart: Math.min(depth, 4) * 8 }} title={row.comm}>{row.comm}</span>
                <span>{row.uid ?? ""}</span>
                <span className="flex shrink-0 gap-0.5 font-sans">
                  {onProcessPlugin && <button type="button"
                    onClick={(event) => { event.stopPropagation(); onProcessPlugin(row); }}
                    title={t("processes.openVol3")} aria-label={t("processes.vol3ForPid", { pid: row.pid })}
                    className={ACTION_BUTTON} data-testid="process-run-plugin">
                    <svg aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5"
                      strokeLinecap="round" strokeLinejoin="round" className="size-3.5">
                      <path d="m6 3 7 5-7 5z" />
                    </svg>
                  </button>}
                  <button type="button" disabled={busy} onClick={(event) => { event.stopPropagation(); onOpen(row); }}
                    title={t("processes.openProcess")} aria-label={`${t("processes.openProcess")} ${row.pid}`}
                    className={ACTION_BUTTON}>
                    <svg aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5"
                      strokeLinecap="round" strokeLinejoin="round" className="size-3.5">
                      <path d="M6 3H3v10h10v-3M9 3h4v4M13 3 7 9" />
                    </svg>
                  </button>
                  <button type="button" disabled={busy} onClick={(event) => { event.stopPropagation(); onExtract(row); }}
                    title={t("processes.extract")} aria-label={`${t("processes.extract")} ${row.pid}`}
                    className={ACTION_BUTTON}>
                    <svg aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5"
                      strokeLinecap="round" strokeLinejoin="round" className="size-3.5">
                      <path d="M8 2v8M5 7l3 3 3-3M3 13h10" />
                    </svg>
                  </button>
                </span>
              </div>
            );
          })}
        </div>
      </div>
      {shown.length === 0 && <p className="text-xs md-text-muted">{t("processes.empty")}</p>}
    </div>
  );
}
