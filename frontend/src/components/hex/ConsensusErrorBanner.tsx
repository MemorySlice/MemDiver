import { useTranslation } from "react-i18next";

import { useConsensusRun, useConsensusStore } from "@/stores/consensus-store";
import { useDumpStore } from "@/stores/dump-store";

/**
 * Describe a rebuild failure when a previous consensus is still usable.
 *
 * The viewer checks that the previous build covers the current dump
 * selection before showing the old result and offering a retry.
 */
export interface ConsensusErrorBannerProps {
  /** `hex-overlay` or `multi-hex` — the viewer whose specs key on this. */
  testIdPrefix: string;
  /** The dumps a re-run must cover — the CURRENT selection, not the build's. */
  paths: string[];
}

export function ConsensusErrorBanner({ testIdPrefix, paths }: ConsensusErrorBannerProps) {
  const { t } = useTranslation("hex");
  const error = useConsensusStore((s) => s.error);
  const aslrNormalize = useDumpStore((s) => s.aslrNormalize);
  // The app's ONE in-flight flag, so this retry is disabled while a build
  // started from the chip, the align switch or the dump list is still running.
  const { running, run } = useConsensusRun();

  if (!error) return null;

  return (
    <div
      data-testid={`${testIdPrefix}-consensus-error`}
      role="status"
      className="px-3 py-1.5 text-xs md-bg-warning-subtle space-y-1"
    >
      <p className="font-medium">{t("consensusError.title")}</p>
      <p>{t("consensusError.body", { error })}</p>
      <button
        type="button"
        data-testid={`${testIdPrefix}-consensus-retry`}
        disabled={running}
        className="px-2 py-0.5 rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-50"
        // The coordinate the LAST build was asked for, so a retry repeats the
        // request that failed rather than silently changing the question.
        onClick={() => run(paths, aslrNormalize)}
      >
        {running ? t("consensusError.retrying") : t("consensusError.retry")}
      </button>
    </div>
  );
}
