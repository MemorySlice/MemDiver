/**
 * Choose a blank setup, the published gocryptfs recipe, Android Scudo, or
 * the Windows heap method.
 *
 * The gocryptfs recipe keeps the reduction, verification, and N-sweep
 * settings from the paper. The two heap recipes enable chunk/block reduction
 * and clear incompatible stages. Choose the dump paths separately.
 */

import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { WizardStage } from "@/stores/pipeline-store";
import { usePipelineStore } from "@/stores/pipeline-store";

import { recipeFormPatch, type PipelineRecipe } from "./recipes";

interface Props {
  onAdvance: (next: WizardStage) => void;
}

export function StageRecipe({ onAdvance }: Props) {
  const { t } = useTranslation("pipeline");
  const updateForm = usePipelineStore((s) => s.updateForm);
  const bruteForce = usePipelineStore((s) => s.form.bruteForce);
  const [selected, setSelected] = useState<PipelineRecipe>();
  const recipeClass = "md-panel rounded-lg p-3 text-left hover:bg-[var(--md-bg-hover)]! aria-pressed:border-[var(--md-accent-blue)]!";

  function start(recipe: PipelineRecipe): void {
    setSelected(recipe);
    updateForm(recipeFormPatch(recipe, bruteForce));
    onAdvance("dumps");
  }

  return (
    <div className="p-4 space-y-3">
      <div>
        <h3 className="text-sm font-semibold md-text-accent">
          {t("stages.recipe.title")}
        </h3>
        <p className="text-xs md-text-muted">
          {t("stages.recipe.subtitle")}
        </p>
      </div>

      <div
        className="grid gap-2 @min-[620px]:grid-cols-2 @min-[960px]:grid-cols-4"
        data-tour-id="pipeline-recipe-card"
      >
        <button
          type="button"
          onClick={() => start("blank")}
          aria-pressed={selected === "blank"} className={recipeClass}
        >
          <div className="md-text-accent font-semibold text-sm mb-1">
            {t("stages.recipe.blankTitle")}
          </div>
          <div className="text-xs md-text-muted">
            {t("stages.recipe.blankBody")}
          </div>
        </button>

        <button
          type="button"
          data-tour-id="pipeline-recipe-gocryptfs"
          onClick={() => start("gocryptfs")}
          aria-pressed={selected === "gocryptfs"} className={recipeClass}
        >
          <div className="md-text-accent font-semibold text-sm mb-1">
            {t("stages.recipe.gocryptfsTitle")}
          </div>
          <div className="text-xs md-text-muted">
            {t("setup.gocryptfsSummary")}
          </div>
        </button>

        <button
          type="button"
          data-testid="pipeline-recipe-scudo"
          onClick={() => start("scudo")}
          aria-pressed={selected === "scudo"} className={recipeClass}
        >
          <div className="md-text-accent font-semibold text-sm mb-1">
            {t("stages.recipe.scudoTitle")}
          </div>
          <div className="text-xs md-text-muted">
            {t("stages.recipe.scudoBody")}
          </div>
        </button>

        <button
          type="button"
          data-testid="pipeline-recipe-windows-heap"
          onClick={() => start("windowsHeap")}
          aria-pressed={selected === "windowsHeap"} className={recipeClass}
        >
          <div className="md-text-accent font-semibold text-sm mb-1">
            {t("stages.recipe.windowsHeapTitle")}
          </div>
          <div className="text-xs md-text-muted">
            {t("stages.recipe.windowsHeapBody")}
          </div>
        </button>
      </div>

      <details className="text-xs md-text-secondary">
        <summary className="cursor-pointer">{t("setup.recipeDetails")}</summary>
        <p className="mt-1">{t("stages.recipe.gocryptfsBody")} <code>dataset_gocryptfs/run_*</code> {t("stages.recipe.gocryptfsBodyTail")}</p>
      </details>
    </div>
  );
}
