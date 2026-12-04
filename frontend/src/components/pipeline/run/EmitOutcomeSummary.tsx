/**
 * What `summary["emit"]` says about the written plugin besides a refusal
 * (app/pipeline/emit_proven.py): the template that ran (and the one asked
 * for), the coded `auto` fallback to the anchor plugin with its cause, the
 * key of every capture with the kind of proof it got. Codes are worded here; an
 * unknown code shows the backend's own message. The emit warnings are not
 * repeated here: they are part of the run's warnings (`RunVerdictSummary`).
 * A Scudo plugin adds its sites and its test on every dump (`ScudoPluginTest`).
 * Self-hides without an outcome (the store keeps one only with a fallback, keys,
 * Scudo sites or a Scudo test).
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";

import type { EmitFallback, EmitKeyRecord, EmitSummary } from "@/api/pipeline";
import { codedWarningText } from "@/components/common/coded-warning-text";
import { ScudoPluginTest } from "@/components/pipeline/run/ScudoPluginTest";
import { usePipelineStore } from "@/stores/pipeline-store";
import { baseName } from "@/utils/path";

const KEY_ID_DIGITS = 8;
const cellClass = "py-0.5 pr-3 align-top";

function templateLine(outcome: EmitSummary, t: TFunction<"pipeline">): string | null {
  if (!outcome.template) return null;
  const name = (value: string) => t(`run.emitOutcome.templates.${value}`, { defaultValue: value });
  const requested = outcome.template_requested;
  return requested && requested !== outcome.template
    ? t("run.emitOutcome.templateRequested", { template: name(outcome.template), requested: name(requested) })
    : t("run.emitOutcome.template", { template: name(outcome.template) });
}

function FallbackNotice({ fallback }: { fallback: EmitFallback }): JSX.Element {
  const { t } = useTranslation("pipeline");
  const message = codedWarningText(t, "run.emitOutcome.fallback.codes.", fallback);
  const cause = fallback.cause
    ? t(`run.emitOutcome.fallback.causes.${fallback.cause}`, {
      defaultValue: t("run.emitOutcome.fallback.causeUnknown", { cause: fallback.cause }),
    })
    : null;
  const warning = fallback.severity === "warning";
  return (
    <div data-testid="pipeline-emit-fallback" data-code={fallback.code} data-cause={fallback.cause ?? ""}
      data-severity={fallback.severity ?? ""} title={fallback.message}>
      <p className={`text-xs ${warning ? "md-text-warning" : "md-text-secondary"}`}>{message}</p>
      {cause && <p className="text-xs md-text-muted" data-testid="pipeline-emit-fallback-cause">{cause}</p>}
      {fallback.cause_detail && (
        <p className="text-[10px] md-text-muted font-mono">
          {t("run.emitOutcome.fallback.causeDetail", { detail: fallback.cause_detail })}
        </p>
      )}
    </div>
  );
}

function KeyTable({ keys }: { keys: readonly EmitKeyRecord[] }): JSX.Element {
  const { t } = useTranslation("pipeline");
  return (
    <div className="overflow-x-auto">
      <div className="text-xs font-semibold md-text-secondary">{t("run.emitOutcome.keys.title")}</div>
      <table className="w-full text-[11px] border-collapse" data-testid="pipeline-emit-keys">
        <caption className="sr-only">{t("run.emitOutcome.keys.caption")}</caption>
        <thead>
          <tr className="md-text-muted text-left">
            <th scope="col" className={cellClass}>{t("run.emitOutcome.keys.colDump")}</th>
            <th scope="col" className={cellClass}>{t("run.emitOutcome.keys.colProof")}</th>
            <th scope="col" className={cellClass}>{t("run.emitOutcome.keys.colKeyId")}</th>
          </tr>
        </thead>
        <tbody>
          {keys.map((key) => (
            <tr key={`${key.index}:${key.dump_path}`} data-testid="pipeline-emit-key" data-proof={key.proof}>
              <td className={`${cellClass} font-mono`} title={key.dump_path}>{baseName(key.dump_path)}</td>
              <td className={cellClass} title={key.detail ?? undefined}>
                {t(`run.emitOutcome.keys.proofs.${key.proof}`, { defaultValue: key.detail || key.proof })}
              </td>
              <td className={`${cellClass} font-mono`}>
                {key.key_id ? key.key_id.slice(0, KEY_ID_DIGITS) : t("run.emitOutcome.keys.noKeyId")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function EmitOutcomeSummary(): JSX.Element | null {
  const { t } = useTranslation("pipeline");
  const outcome = usePipelineStore((s) => s.emitOutcome);
  if (!outcome) return null;
  const keys = outcome.keys ?? [];
  const line = templateLine(outcome, t);
  return (
    <div className="md-panel p-3 space-y-2" data-testid="pipeline-emit-outcome"
      data-template={outcome.template ?? ""}>
      <div className="text-xs font-semibold">{t("run.emitOutcome.title")}</div>
      {line && <p className="text-xs md-text-secondary" data-testid="pipeline-emit-template">{line}</p>}
      {outcome.fallback && <FallbackNotice fallback={outcome.fallback} />}
      {keys.length > 0 && <KeyTable keys={keys} />}
      <ScudoPluginTest outcome={outcome} />
    </div>
  );
}
