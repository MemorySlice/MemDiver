import { useTranslation } from "react-i18next";

import { useConsensusRun, useConsensusStore } from "@/stores/consensus-store";
import { useDumpStore } from "@/stores/dump-store";

/**
 * Which fence the analyst has hit.
 *
 * `"missing"` — nothing has been built yet.
 * `"stale"`   — something HAS been built, but over a different set of dumps.
 *
 * They are two different facts and they need two different sentences: "run a
 * consensus" is confusing advice for someone who already ran one, and the
 * reason their result is being withheld ("it covers other dumps") is the only
 * thing that makes the re-run make sense.
 */
export type NoConsensusVariant = "missing" | "stale";

interface Props {
  /** The dumps a re-run must cover — the CURRENT selection, not the build's. */
  paths: string[];
  variant?: NoConsensusVariant;
}

/**
 * Show why the current selection has no usable consensus.
 *
 * Distinguish a missing build from a build for another selection.
 * Show the most recent error separately and offer a retry.
 */
export function NoConsensusPrompt({ paths, variant = "missing" }: Props) {
  const { t } = useTranslation("hex");
  const aslrNormalize = useDumpStore((s) => s.aslrNormalize);
  // The app's ONE in-flight flag, so this prompt is disabled while a build
  // started from the chip, the banner or the align switch is still running.
  const { running, run } = useConsensusRun();
  const error = useConsensusStore((s) => s.error);

  const titleKey =
    variant === "stale" ? "overlayPane.staleConsensusTitle" : "overlayPane.noConsensusTitle";
  const bodyKey =
    variant === "stale" ? "overlayPane.staleConsensusBody" : "overlayPane.noConsensusBody";

  return (
    <div
      data-testid="hex-overlay-no-consensus"
      data-variant={variant}
      className="h-full flex items-center justify-center p-6"
    >
      <div className="text-center max-w-md space-y-2">
        <p className="text-sm font-medium">{t(titleKey)}</p>
        <p className="text-xs md-text-secondary">{t(bodyKey)}</p>
        {error && (
          <p
            data-testid="hex-overlay-consensus-failed"
            role="status"
            className="text-xs md-text-error"
          >
            {t("overlayPane.buildFailed", { error })}
          </p>
        )}
        <button
          type="button"
          data-testid="hex-overlay-run-consensus"
          disabled={running}
          className="px-3 py-1 rounded md-bg-accent md-text-on-accent text-xs disabled:opacity-50"
          onClick={() => run(paths, aslrNormalize)}
        >
          {running ? t("overlayPane.running") : t("overlayPane.runConsensus")}
        </button>
      </div>
    </div>
  );
}
