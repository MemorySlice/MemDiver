/**
 * Wall-clock stage timings, shown on the run dashboard and on the results view.
 *
 * Displays consensus / reduce / brute_force wall times from the pipeline
 * store's ``timings`` field plus a total row. While a stage runs, its row shows
 * the elapsed time so far (``timingElapsed``), marked as running. A stage that
 * has not run, or whose end was never recorded, shows a dash. See
 * ``formatDuration`` for the units.
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";

import { selectRunHeapMethod, usePipelineStore } from "@/stores/pipeline-store";
import type { StageTimings } from "@/stores/pipeline-store";
import { splitDuration } from "@/utils/duration";

interface TimingRow {
  key: keyof StageTimings;
  labelKey: string;
}

const ROWS: TimingRow[] = [
  { key: "consensus_ms", labelKey: "run.timings.consensus" },
  { key: "reduce_ms", labelKey: "run.timings.searchReduce" },
  { key: "brute_force_ms", labelKey: "run.timings.bruteForce" },
];

const UNKNOWN = "—";

/**
 * ``850 ms``, ``12.34 s``, ``4 min 05 s``, ``1 h 02 min 05 s``.
 *
 * Milliseconds only below a second; beyond a minute the decimals carry no
 * information any more, so the value switches to minutes and whole seconds.
 */
function formatDuration(ms: number): string {
  if (ms < 1000) {
    return `${Math.round(ms)} ms`;
  }
  const seconds = ms / 1000;
  if (seconds < 60) {
    return `${seconds.toFixed(2)} s`;
  }
  const { h, m, s } = splitDuration(Math.round(seconds));
  const ss = String(s).padStart(2, "0");
  return h > 0 ? `${h} h ${String(m).padStart(2, "0")} min ${ss} s` : `${m} min ${ss} s`;
}

type Cell = { ms: number; running: boolean } | null;

function TimingValue({ cell, runningLabel }: { cell: Cell; runningLabel: string }) {
  if (cell === null) {
    return <>{UNKNOWN}</>;
  }
  return (
    <>
      {formatDuration(cell.ms)}
      {cell.running && <span className="md-text-muted"> ({runningLabel})</span>}
    </>
  );
}

export function StageTimingTable(): JSX.Element {
  const { t } = useTranslation("pipeline");
  const timings = usePipelineStore((s) => s.timings);
  const elapsed = usePipelineStore((s) => s.timingElapsed);
  const status = usePipelineStore((s) => s.status);
  // A heap-method run (Scudo, Windows heap, Go heap) builds its consensus
  // inside search-reduce, so a separate row would only ever read "0 ms".
  const heapMethodRun = usePipelineStore((s) => selectRunHeapMethod(s) !== null);
  const rows = heapMethodRun ? ROWS.filter((row) => row.key !== "consensus_ms") : ROWS;
  const live = status === "running" || status === "pending";
  const runningLabel = t("run.timings.running");

  const cellOf = (key: keyof StageTimings): Cell => {
    if (timings[key] > 0) return { ms: timings[key], running: false };
    const sofar = elapsed[key];
    return live && sofar !== undefined ? { ms: sofar, running: true } : null;
  };
  const cells = rows.map((row) => cellOf(row.key));
  const known = cells.filter((c): c is NonNullable<Cell> => c !== null);
  const total: Cell =
    known.length === 0
      ? null
      : { ms: known.reduce((sum, c) => sum + c.ms, 0), running: known.some((c) => c.running) };

  return (
    <div className="md-panel p-3 space-y-2 text-xs md-text-secondary">
      <div className="md-text-accent font-semibold">{t("run.timings.title")}</div>
      <table className="w-full border-collapse">
        <tbody>
          {rows.map((row, i) => (
            <tr key={row.key} className="border-b border-[var(--md-border)]">
              <td className="py-1 md-text-muted">{t(row.labelKey)}</td>
              <td className="py-1 text-right font-mono" data-testid={`timing-${row.key}`}>
                <TimingValue cell={cells[i]} runningLabel={runningLabel} />
              </td>
            </tr>
          ))}
          <tr>
            <td className="pt-1.5 md-text-accent font-semibold">{t("run.timings.total")}</td>
            <td
              className="pt-1.5 text-right font-mono md-text-accent font-semibold"
              data-testid="timing-total"
            >
              <TimingValue cell={total} runningLabel={runningLabel} />
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  );
}
