import { useTranslation } from "react-i18next";

import { useConsensusRun } from "@/stores/consensus-store";
import { useDumpStore } from "@/stores/dump-store";
import { useMultiHexStore } from "@/stores/multi-hex-store";
// The identity behind this denominator is subtle enough that `DumpRail` and
// this chip must not each own a copy — see `./alignment-stats`.
import { discardedFraction } from "./alignment-stats";
import { warningsNotCoveredBy } from "@/api/diagnostics";
import { ClassificationBasisBanner } from "@/components/analysis/ClassificationBasisBanner";
import { DiagnosticWarnings } from "@/components/analysis/DiagnosticWarnings";

/**
 * Says, permanently and in words, WHAT put these bytes side by side.
 *
 * Silent misalignment is the worst failure mode of a multi-dump viewer: the
 * panes still line up, the bytes still look plausible, and the analyst draws a
 * conclusion about two addresses that were never the same address. A chip that
 * is only shown "when something is wrong" does not help, because the wrong case
 * is exactly the one that looks fine - so this renders on every window and
 * names the method every time.
 *
 * `file_offset` over `.msl` dumps is the case worth acting on: those dumps carry
 * a virtual-address map, so falling back to raw file offsets means no consensus
 * has aligned them yet. The chip offers to run one rather than leaving the user
 * to guess which button produces an alignment.
 */
export interface HexAlignmentChipProps {
  /** The dumps the window was built over, for the re-run action. */
  paths: string[];
  /** Whether any of them is an `.msl` (so a real alignment is possible). */
  hasMsl: boolean;
}

const METHOD_KEY = {
  virtual_address: "alignment.virtual_address",
  module_offset: "alignment.module_offset",
  module_relative: "alignment.module_relative",
  file_offset: "alignment.file_offset",
} as const;


export function HexAlignmentChip({ paths, hasMsl }: HexAlignmentChipProps) {
  const { t } = useTranslation("hex");
  const alignment = useMultiHexStore((s) => s.alignment);
  const truncated = useMultiHexStore((s) => s.truncated);
  const aslrNormalize = useDumpStore((s) => s.aslrNormalize);
  // Shared with the align switch and the raw-offset banner, both of which
  // render alongside this chip — see `useConsensusRun`.
  const { running, run } = useConsensusRun();

  const method = alignment?.method;
  const label = method ? t(METHOD_KEY[method]) : t("alignment.pending");
  // A warning a diagnostic already says (localized, below) is not repeated raw.
  const warnings = warningsNotCoveredBy(alignment?.warnings ?? [], alignment?.diagnostics);
  const offerRerun = method === "file_offset" && hasMsl && paths.length > 1;
  // Absence is the NORMAL case here, not an incident — so the note is offered
  // whenever anything at all was dropped, and folded away by default.
  const discarded = alignment?.bytes_discarded ?? 0;
  const discardedPercent = alignment ? discardedFraction(alignment) * 100 : 0;

  return (
    <div
      data-testid="hex-alignment-chip"
      role="status"
      aria-label={t("alignment.label")}
      className="flex items-center flex-wrap gap-2 px-3 py-1 text-xs border-b border-[var(--md-border)] md-bg-secondary"
    >
      <span
        data-testid="hex-alignment-method"
        data-method={method ?? "pending"}
        className="font-medium"
        title={
          alignment
            ? t("alignment.comparedTitle", {
                compared: alignment.bytes_compared,
                discarded: alignment.bytes_discarded,
                sources: alignment.n_sources,
              })
            : undefined
        }
      >
        {label}
      </span>

      {method === "file_offset" && (
        <span data-testid="hex-alignment-file-offset-warning" className="md-text-warning">
          {t("alignment.fileOffsetWarning")}
        </span>
      )}

      {warnings.map((warning) => (
        <span key={warning} data-testid="hex-alignment-warning" className="md-text-warning">
          {warning}
        </span>
      ))}

      {alignment?.diagnostics && (
        <div className="w-full">
          <ClassificationBasisBanner
            diagnostics={alignment.diagnostics}
            scope="aligned-window"
          />
          <DiagnosticWarnings diagnostics={alignment.diagnostics} scope="aligned-window" />
        </div>
      )}

      {truncated && (
        <span
          data-testid="hex-alignment-truncated"
          className="md-text-warning"
          title={t("alignment.truncatedTitle")}
        >
          {t("alignment.truncated")}
        </span>
      )}

      {alignment && discarded > 0 && (
        /*
          Why bytes are missing, where the analyst already asks the question.
          A `<details>` rather than a panel or a tooltip: it is keyboard
          operable and screen-reader legible with no JS, it starts closed so
          the chip stays a chip, and it sits next to the numbers it explains.
          Follows `CandidatePanel`'s `CandidateLegend`.
        */
        <details data-testid="hex-alignment-discard-note" className="w-full">
          <summary className="cursor-pointer md-text-muted">
            {t("alignment.discardSummary", {
              discarded,
              percent: discardedPercent.toFixed(1),
            })}
          </summary>
          <div className="mt-1 space-y-1 md-text-muted">
            <p>{t("alignment.discardIntersection")}</p>
            <p>{t("alignment.discardAnonymousOrdinal")}</p>
            <p>{t("alignment.discardNotMismatch")}</p>
          </div>
        </details>
      )}

      {offerRerun && (
        <button
          type="button"
          data-testid="hex-alignment-run-consensus"
          disabled={running}
          className="ml-auto px-2 py-0.5 rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-50"
          // The ASLR-normalize toggle is what turns raw file offsets into a
          // virtual-address alignment, so the re-run honours whatever the user
          // has set rather than silently choosing for them.
          onClick={() => run(paths, aslrNormalize)}
        >
          {running ? t("alignment.running") : t("alignment.runConsensus")}
        </button>
      )}
    </div>
  );
}
