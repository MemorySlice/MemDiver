import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useVirtualizer } from "@tanstack/react-virtual";

import type { ProcessRow } from "@/api/image";
import { filterAndSort, type ProcessSortKey } from "./process-sort";

const ROW_HEIGHT = 24;

const GRID = "grid grid-cols-[minmax(2.5rem,auto)_minmax(2rem,auto)_minmax(3rem,1fr)_minmax(2rem,auto)_auto] gap-1 items-center px-1";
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
    if (row.pid === row.ppid || !parents.has(row.ppid)) roots.push(row);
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
export function ProcessTable({ rows, onOpen, onExtract, busy, selectedPid = null, onSelect }: {
  rows: readonly ProcessRow[];
  onOpen: (row: ProcessRow) => void;
  onExtract: (row: ProcessRow) => void;
  busy: boolean;
  /** The pid selected across panels (D14), marked in the table. */
  selectedPid?: number | null;
  onSelect?: (row: ProcessRow) => void;
}) {
  const { t } = useTranslation("image");
  const [filter, setFilter] = useState("");
  const [sortKey, setSortKey] = useState<ProcessSortKey>("pid");
  const [desc, setDesc] = useState(false);
  const [arrangement, setArrangement] = useState<Arrangement>("flat");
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
    <div data-testid="process-table" className="space-y-1">
      <input type="text" value={filter} onChange={(e) => setFilter(e.target.value)}
        aria-label={t("processes.filter")} placeholder={t("processes.filter")}
        className="w-full px-2 py-1 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]" />
      <div role="group" aria-label={t("processes.arrangement")} className="flex flex-wrap gap-1">
        {(["tree", "byBinary", "flat"] as const).map((choice) => (
          <button type="button" key={choice} aria-pressed={choice === arrangement}
            className={`rounded border border-[var(--md-border)] px-2 py-1 text-xs ${choice === arrangement ? "bg-[var(--md-bg-selected)]" : ""}`}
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
                <span className="truncate font-semibold">{entry.group}</span>
                <span className="shrink-0 md-text-secondary">{t("processes.groupCount", { count: entry.count })}</span>
              </button>
            );
            const { process: row, depth } = entry;
            return (
              <div key={row.pid} data-testid="process-row"
                className={`${GRID} text-xs font-mono absolute left-0 w-full ${selectedPid === row.pid ? "bg-[var(--md-bg-selected)]" : "hover:bg-[var(--md-bg-hover)]"}`}
                style={{ top: item.start, height: ROW_HEIGHT }}>
                {onSelect ? (
                  <button type="button" onClick={() => onSelect(row)} data-testid="process-select"
                    aria-pressed={selectedPid === row.pid} title={t("processes.select")}
                    aria-label={`${t("processes.select")} ${row.pid}`}
                    className={`text-left ${selectedPid === row.pid ? "font-bold underline" : ""}`}>
                    {selectedPid === row.pid ? "● " : ""}{row.pid}</button>
                ) : <span>{row.pid}</span>}
                <span>{row.ppid}</span>
                <span className="truncate" style={{ paddingInlineStart: Math.min(depth, 4) * 8 }} title={row.comm}>{row.comm}</span>
                <span>{row.uid ?? ""}</span>
                <span className="flex gap-1 font-sans">
                  <button disabled={busy} onClick={() => onOpen(row)}
                    title={t("processes.openProcess")} aria-label={`${t("processes.openProcess")} ${row.pid}`}
                    className="underline md-text-accent disabled:opacity-40">
                    {t("processes.openProcess")}</button>
                  <button disabled={busy} onClick={() => onExtract(row)}
                    aria-label={`${t("processes.extract")} ${row.pid}`}
                    className="underline md-text-accent disabled:opacity-40">
                    {t("processes.extract")}</button>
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
