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
      <div className="flex flex-wrap items-center gap-0.5 rounded-lg bg-[var(--md-bg-tertiary)] p-[3px]" role="group" aria-label={t("modeBanner.modeLabel")}>
        {options.map((choice) => (
          <button key={choice} onClick={() => useAppStore.getState().setMode(choice)} data-testid={`${idPrefix}-${choice}`}
            aria-pressed={mode === choice}
            className={`flex items-center gap-1.5 min-h-[30px] rounded-md px-2 font-medium ${mode === choice ? "md-text-on-accent" : "hover:bg-[var(--md-bg-hover)]"}`}
            style={mode === choice ? { background: MODE_ACCENT[choice] } : undefined}>
            <ModeLevels mode={choice} />
            {t(`modeBanner.${choice}Name`)}
          </button>
        ))}
        <button type="button" className="ml-1 size-7 rounded-full border border-[var(--md-border)]" onClick={() => setShowInfo(true)}
          aria-label={t("modeBanner.infoTitle")}>i</button>
      </div>
      {previous && <div role="status" className="md-panel fixed bottom-4 right-4 z-40 flex max-w-[min(26rem,calc(100vw-2rem))] flex-wrap items-center gap-2 rounded-lg px-3 py-2 shadow-lg">
        <span>{t("modeBanner.changed", { name: t(`modeBanner.${mode}Name`) })} {t(`modeBanner.${mode}`)}</span>
        <button type="button" className="underline md-text-accent" onClick={() => useAppStore.getState().undoModeChange()}>{t("modeBanner.undo")}</button>
        <button type="button" className="rounded px-1" aria-label={t("common:close")} onClick={() => useAppStore.getState().dismissModeChange()}>×</button>
      </div>}
      {showInfo && <Modal title={t("modeBanner.infoTitle")} onClose={() => setShowInfo(false)} wide topAligned>
        <div className="overflow-x-auto">
          <table className="min-w-[420px] w-full table-fixed border-collapse text-left text-xs">
            <thead>
              <tr>
                <td />
                {options.map((choice) => <th key={choice} scope="col" className="border border-[var(--md-border)] p-2 align-top">
                  <span className="flex items-center gap-1.5 break-words">
                    <span style={{ color: MODE_ACCENT[choice] }}><ModeLevels mode={choice} /></span>
                    {t(`modeBanner.${choice}Name`)}
                  </span>
                </th>)}
              </tr>
            </thead>
            <tbody>
              {["panels", "algorithms", "dumps", "hex"].map((row) => <tr key={row}>
                <th scope="row" className="border border-[var(--md-border)] p-2 align-top">{t(`modeBanner.comparison.${row}.label`)}</th>
                {options.map((choice) => <td key={choice}
                  className={`border border-[var(--md-border)] p-2 align-top ${choice === mode ? "md-bg-tertiary" : ""}`}>
                  {t(`modeBanner.comparison.${row}.${choice}`)}
                </td>)}
              </tr>)}
            </tbody>
          </table>
        </div>
      </Modal>}
    </div>
  );
}
