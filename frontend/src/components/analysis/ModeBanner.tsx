import { useState } from "react";
import { useTranslation } from "react-i18next";
import { APP_MODES, useAppStore, type AppMode } from "@/stores/app-store";
import { Modal } from "@/components/common/Modal";
import { SessionIcon } from "@/components/common/SessionIcon";
import { MODE_ACCENT } from "./mode-accent";

export function ModeLevels({ mode }: { mode: AppMode }) {
  return <SessionIcon name={`mode-${mode}`} />;
}

export function ModeBanner({ idPrefix = "mode", showHeap = true }: { idPrefix?: string; showHeap?: boolean }) {
  const { t } = useTranslation("analysis");
  const mode = useAppStore((s) => s.mode);
  const previous = useAppStore((s) => s.previousModeSelection);
  const options = showHeap ? APP_MODES : APP_MODES.filter((choice) => choice !== "heap");
  const [showInfo, setShowInfo] = useState(false);

  return (
    <div className="flex min-w-0 flex-col gap-1 text-xs">
      <div className="flex flex-wrap items-center gap-1" role="group" aria-label={t("modeBanner.modeLabel")}>
        {options.map((choice) => (
          <button key={choice} onClick={() => useAppStore.getState().setMode(choice)} data-testid={`${idPrefix}-${choice}`}
            aria-pressed={mode === choice}
            className={`flex items-center gap-1.5 rounded-md border px-2 py-1 font-medium ${mode === choice ? "md-text-on-accent border-transparent" : "border-[var(--md-border)] hover:bg-[var(--md-bg-hover)]"}`}
            style={mode === choice ? { background: MODE_ACCENT[choice] } : undefined}>
            <ModeLevels mode={choice} />
            {t(`modeBanner.${choice}Name`)}
          </button>
        ))}
        <button type="button" className="rounded-md border border-[var(--md-border)] px-2 py-1" onClick={() => setShowInfo(true)}
          aria-label={t("modeBanner.infoTitle")}>i</button>
      </div>
      {previous && <div role="status" className="md-panel fixed bottom-4 right-4 z-40 flex max-w-[min(26rem,calc(100vw-2rem))] flex-wrap items-center gap-2 rounded-lg px-3 py-2 shadow-lg">
        <span>{t("modeBanner.changed", { name: t(`modeBanner.${mode}Name`) })} {t(`modeBanner.${mode}`)}</span>
        <button type="button" className="underline md-text-accent" onClick={() => useAppStore.getState().undoModeChange()}>{t("modeBanner.undo")}</button>
        <button type="button" className="rounded px-1" aria-label={t("common:close")} onClick={() => useAppStore.getState().dismissModeChange()}>×</button>
      </div>}
      {showInfo && <Modal title={t("modeBanner.infoTitle")} onClose={() => setShowInfo(false)} wide>
        <div className="grid gap-3 sm:grid-cols-3">
          {options.map((choice) => <section key={choice} className="md-panel space-y-1 rounded-lg p-3">
            <h3 className="flex items-center gap-2 font-semibold" style={{ color: MODE_ACCENT[choice] }}>
              <ModeLevels mode={choice} />{t(`modeBanner.${choice}Name`)}
            </h3>
            <p className="md-text-secondary">{t(`modeBanner.${choice}`)}</p>
            <p>{t(`modeBanner.features.${choice}`)}</p>
          </section>)}
        </div>
      </Modal>}
    </div>
  );
}
