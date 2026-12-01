/**
 * Additional oracle samples: one per further dump, for a built-in format oracle.
 *
 * Each run of a program holds its own session key, and a format oracle proves a
 * key only against ITS capture's sample. The armed oracle's own sample covers the
 * first dump; these give the others theirs, so the emit stage proves their keys by
 * the format oracle (``oracle_samples`` on the wire, one path or ``null`` per dump:
 * the CLI's repeated ``pipeline run --oracle-sample``).
 */

import { useTranslation } from "react-i18next";

import type { OracleEntry } from "@/api/oracles";
import { usePipelineStore } from "@/stores/pipeline-store";

const FIELD_CLASS = "w-full px-2 py-1 text-xs bg-[var(--md-bg-primary)] border border-[var(--md-border)] rounded font-mono";

function baseName(path: string): string {
  return path.split(/[\\/]/).pop() || path;
}

export function OracleSamplesField({ oracle }: { oracle: OracleEntry | null }) {
  const { t } = useTranslation("pipeline");
  const sourcePaths = usePipelineStore((s) => s.form.sourcePaths);
  const samples = usePipelineStore((s) => s.form.oracleSamples);
  const updateForm = usePipelineStore((s) => s.updateForm);
  if (!oracle?.format_kind || sourcePaths.length < 2) return null;

  const setSample = (index: number, value: string) => {
    updateForm({
      oracleSamples: sourcePaths.map((_, i) => (i === index ? value : samples?.[i] ?? null)),
    });
  };

  return (
    <div className="md-panel p-3 space-y-2" data-testid="oracle-samples-field">
      <div className="text-xs md-text-muted font-semibold">{t("stages.oracle.samples.heading")}</div>
      <p className="text-[10px] md-text-muted">
        {t("stages.oracle.samples.hint", { name: baseName(sourcePaths[0]) })}
      </p>
      {sourcePaths.slice(1).map((path, offset) => {
        const index = offset + 1;
        return (
          <label key={`${index}:${path}`} className="block text-xs md-text-muted space-y-0.5">
            <span>{t("stages.oracle.samples.label", { name: baseName(path) })}</span>
            <input type="text" className={FIELD_CLASS} value={samples?.[index] ?? ""}
              placeholder={t("stages.oracle.samples.placeholder")}
              onChange={(e) => setSample(index, e.target.value)}
              data-testid={`oracle-sample-${index}`} />
          </label>
        );
      })}
    </div>
  );
}
