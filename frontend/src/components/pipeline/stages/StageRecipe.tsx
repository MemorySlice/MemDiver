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
import { DEFAULT_KEY_SIZES, DEFAULT_SCUDO, DEFAULT_WINDOWS_HEAP, usePipelineStore } from "@/stores/pipeline-store";

/** Every heap method off; the recipe that selects one sets it after this. */
const NO_HEAP_METHOD = { scudo: null, windowsHeap: null, goHeap: null } as const;

import { GOCRYPTFS_RECIPE } from "./recipes";

interface Props {
  onAdvance: (next: WizardStage) => void;
}

export function StageRecipe({ onAdvance }: Props) {
  const { t } = useTranslation("pipeline");
  const updateForm = usePipelineStore((s) => s.updateForm);
  const bruteForce = usePipelineStore((s) => s.form.bruteForce);
  const [selected, setSelected] = useState<"blank" | "gocryptfs" | "scudo" | "windowsHeap">();
  const recipeClass = "md-panel rounded-lg p-3 text-left hover:bg-[var(--md-bg-hover)]! aria-pressed:border-[var(--md-accent-blue)]!";

  function startBlank(): void {
    setSelected("blank");
    // A blank start leaves the method to the server (``auto``).
    updateForm({ ...NO_HEAP_METHOD, autoMethod: true, expectedKeys: null,
      bruteForce: { ...bruteForce, key_sizes: DEFAULT_KEY_SIZES } });
    onAdvance("dumps");
  }

  function startGocryptfs(): void {
    setSelected("gocryptfs");
    updateForm({
      reduce: GOCRYPTFS_RECIPE.reduce,
      bruteForce: GOCRYPTFS_RECIPE.bruteForce,
      nsweep: GOCRYPTFS_RECIPE.nsweep,
      expectedKeys: GOCRYPTFS_RECIPE.expectedKeys,
      autoMethod: GOCRYPTFS_RECIPE.autoMethod,
      ...NO_HEAP_METHOD,
    });
    onAdvance("dumps");
  }

  function startScudo(): void {
    setSelected("scudo");
    updateForm({
      ...NO_HEAP_METHOD,
      scudo: DEFAULT_SCUDO,
      nsweep: null,
      emit: null,
      // A secret can sit anywhere in a chunk, and the gocryptfs recipe would
      // otherwise leave its stride of 8 behind.
      bruteForce: { ...bruteForce, stride: 1, exhaustive: true },
    });
    onAdvance("dumps");
  }

  function startWindowsHeap(): void {
    setSelected("windowsHeap");
    updateForm({
      ...NO_HEAP_METHOD,
      windowsHeap: DEFAULT_WINDOWS_HEAP,
      nsweep: null,
      emit: null,
      // Same reason as Scudo: a secret can sit anywhere in a heap block.
      bruteForce: { ...bruteForce, stride: 1, exhaustive: true },
    });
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
          onClick={startBlank}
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
          onClick={startGocryptfs}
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
          onClick={startScudo}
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
          onClick={startWindowsHeap}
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
