import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { Vol3ExecResult } from "@/api/vol3";
import { ColumnResize, DEFAULT_COLUMN_WIDTH } from "./ColumnResize";
import { execRowPid } from "./exec-row-location";
import { cellText, execColumns, isProvenCell, isSecretColumn } from "./synth-utils";

const PROVEN_COLUMN = "Proven";

/**
 * Rows of a plugin run under stock `vol` (`POST /api/vol3/exec`). The `Proven`
 * column is the claim that matters, so it comes first and is counted; columns
 * carrying key material are masked.
 */
export function SynthExecResult({ result, onRowClick, onProcessPlugin, selectedPid, selectedRow, fillHeight }: {
  result: Vol3ExecResult;
  onRowClick?: (row: number) => void;
  onProcessPlugin?: (row: number) => void;
  selectedPid?: number | null;
  selectedRow?: number | null;
  fillHeight?: boolean;
}) {
  const { t } = useTranslation("vol3");
  const all = execColumns(result.rows);
  const columns = all.includes(PROVEN_COLUMN) ? [PROVEN_COLUMN, ...all.filter((c) => c !== PROVEN_COLUMN)] : all;
  const [colWidths, setColWidths] = useState<Record<string, number>>({});
  const widths = columns.map((column) => colWidths[column] ?? DEFAULT_COLUMN_WIDTH);
  const minWidth = widths.reduce((total, width) => total + width, 0);
  const proven = result.rows.filter((r) => isProvenCell(r[PROVEN_COLUMN])).length;
  return (
    <div className={fillHeight ? "flex min-h-28 flex-1 flex-col gap-1" : "space-y-1"} data-testid="synth-exec-result">
      <p role="status" data-testid="synth-exec-summary"
        style={{ color: result.ok ? undefined : "var(--md-accent-red)" }}>
        {result.ok
          ? t("exec.summary", { rows: result.row_count, proven, elapsed: result.elapsed_s.toFixed(1) })
          : t("exec.failed", { code: result.returncode ?? "?" })}
        {result.truncated && ` ${t("exec.truncated")}`}
      </p>
      {result.framework && <p className="md-text-muted" data-testid="synth-exec-framework">{result.framework}</p>}
      {result.rows.length > 0 && (
        <div className={`overflow-auto ${fillHeight ? "min-h-14 flex-1" : "max-h-64"}`}>
          <table className={`w-full text-left font-mono text-[10px] ${fillHeight ? "table-fixed" : ""}`}
            style={fillHeight ? { minWidth } : undefined} data-testid="synth-exec-table">
            <caption className="sr-only">{t("exec.caption", { plugin: result.plugin })}</caption>
            {fillHeight && <colgroup>{columns.map((column, index) =>
              <col key={column} style={{ width: widths[index] }} />)}</colgroup>}
            <thead className={fillHeight ? "sticky top-0 md-bg-secondary md-text-secondary" : "md-text-secondary"}>
              <tr>{columns.map((c, index) => (
                <th key={c} scope="col" className="relative px-1 py-0.5 font-normal whitespace-nowrap">
                  {c}{isSecretColumn(c) && <span className="md-text-muted"> ({t("exec.masked")})</span>}
                  {fillHeight && <ColumnResize column={c} width={widths[index]}
                    onResize={(width) => setColWidths((current) => ({ ...current, [c]: width }))} />}
                </th>
              ))}</tr>
            </thead>
            <tbody>
              {result.rows.map((row, i) => {
                const pid = execRowPid(row);
                const pluginAction = pid != null && onProcessPlugin;
                const selected = selectedRow === i || (pid != null && selectedPid === pid);
                return <tr key={i} data-testid="synth-exec-row"
                  aria-selected={onRowClick ? selected : undefined}
                  title={pluginAction ? t("table.runOnPid", { pid }) : undefined}
                  tabIndex={onRowClick ? 0 : undefined}
                  className={selected ? "bg-[var(--md-bg-selected)]" : onRowClick ? "cursor-pointer hover:bg-[var(--md-bg-hover)]" : undefined}
                  onClick={onRowClick ? () => onRowClick(i) : undefined}
                  onContextMenu={pluginAction ? (event) => { event.preventDefault(); pluginAction(i); } : undefined}
                  onKeyDown={(event) => {
                    if (event.key === "Enter") onRowClick?.(i);
                    if (pluginAction && (event.key === "ContextMenu" || (event.shiftKey && event.key === "F10"))) {
                      event.preventDefault();
                      pluginAction(i);
                    }
                  }}>
                  {columns.map((c) => (
                    <td key={c} className={`px-1 py-0.5 whitespace-nowrap ${fillHeight ? "truncate" : ""}`}
                      title={fillHeight ? cellText(c, row[c]) : undefined}
                      data-testid={c === PROVEN_COLUMN ? "synth-exec-proven" : undefined}
                      style={c === PROVEN_COLUMN && isProvenCell(row[c])
                        ? { color: "var(--md-accent-green)", fontWeight: 600 } : undefined}>
                      {cellText(c, row[c])}
                    </td>
                  ))}
                </tr>;
              })}
            </tbody>
          </table>
        </div>
      )}
      {!result.ok && result.stderr_tail && (
        <pre className="text-[10px] p-1 rounded border border-[var(--md-border)] overflow-auto max-h-32"
          data-testid="synth-exec-stderr">{result.stderr_tail}</pre>
      )}
    </div>
  );
}
