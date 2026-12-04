import { useTranslation } from "react-i18next";

import type { DiscoverSynthesis } from "@/api/vol3-discover";
import { synthesizedPluginName } from "./image-only";

const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

/**
 * The plugin a discovery synthesized (`synthesize: true`): its learned labels, whether the
 * held-out member proved it, where it was written and, when `onRunPlugin` is given, "Run it on
 * the held-out pid". `testIdPrefix` names `-synthesis`, `-synthesis-labels`, `-synthesis-path`
 * and `-run-held-out`.
 */
export function DiscoverSynthesisSummary({ synthesis, testIdPrefix, onRunPlugin }: {
  synthesis: DiscoverSynthesis;
  testIdPrefix: string;
  onRunPlugin?: (plugin: string, pid: number) => void;
}) {
  const { t } = useTranslation("image");
  const plugin = synthesizedPluginName(synthesis);
  const proven = synthesis.result?.held_out_proven;
  const verified = synthesis.result?.proven;
  if (synthesis.status !== "done") {
    return <p role="alert" data-testid={`${testIdPrefix}-synthesis`} data-status={synthesis.status}>
      {t("imageOnly.synthRefused", { reason: synthesis.reason ?? synthesis.code ?? "" })}</p>;
  }
  const labels = (synthesis.labels ?? []).map((l) => l.label);
  return (
    <div className="space-y-1" data-testid={`${testIdPrefix}-synthesis`} data-status="done"
      data-plugin={plugin} data-held-out={synthesis.held_out} data-held-out-proven={String(proven ?? null)}>
      <p className="md-text-secondary">
        {verified === true
          ? t("imageOnly.pluginVerified", { defaultValue: "Plugin verification passed" })
          : verified === false
            ? t("imageOnly.pluginFailed", { defaultValue: "Plugin verification failed" })
            : t("imageOnly.proofUnavailable", { defaultValue: "Plugin verification unavailable" })}
      </p>
      <p className={proven ? "md-text-accent" : "md-text-secondary"}>
        {t(proven ? "imageOnly.heldOutProven" : "imageOnly.heldOutNotProven", {
          plugin, pid: synthesis.held_out, learners: (synthesis.learners ?? []).join(", ") })}</p>
      {labels.length > 0 && <p className="md-text-secondary" data-testid={`${testIdPrefix}-synthesis-labels`}
        data-count={labels.length}>{t("imageOnly.synthLabels", { count: labels.length, labels: labels.join(", ") })}</p>}
      {synthesis.plugin_path && <p className="font-mono break-all md-text-muted" data-testid={`${testIdPrefix}-synthesis-path`}>
        {t("imageOnly.pluginWritten", { defaultValue: "Plugin written" })}{" "}
        {synthesis.plugin_path}</p>}
      {onRunPlugin && plugin && synthesis.held_out !== undefined && (
        <button type="button" className={buttonClass} data-testid={`${testIdPrefix}-run-held-out`}
          onClick={() => onRunPlugin(plugin, Number(synthesis.held_out))}>
          {t("imageOnly.runOnHeldOut", { pid: synthesis.held_out })}</button>
      )}
    </div>
  );
}
