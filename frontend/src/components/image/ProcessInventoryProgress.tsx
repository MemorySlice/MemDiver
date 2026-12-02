import { useContext, useRef } from "react";
import { useTranslation } from "react-i18next";

import { Modal } from "@/components/common/Modal";
import { ProcessInventoryContext } from "./useProcessInventory";

export function ProcessInventoryProgress() {
  const { t } = useTranslation("image");
  const inventory = useContext(ProcessInventoryContext);
  const backgroundButton = useRef<HTMLButtonElement>(null);
  if (!inventory?.progress) return null;
  const { message, fraction } = inventory.progress;
  const continueInBackground = inventory.continueInBackground;
  return (
    <Modal title={t("processes.loadTitle")} onClose={continueInBackground}
      initialFocusRef={backgroundButton} testId="process-inventory-progress"
      footer={<button ref={backgroundButton} type="button" onClick={continueInBackground}
        className="rounded border border-[var(--md-border)] px-3 py-1.5 hover:bg-[var(--md-bg-hover)]">
        {t("processes.continueInBackground")}
      </button>}>
      <p className="mb-2 md-text-secondary" role="status">{message || t("processes.loading")}</p>
      <progress className="w-full" aria-label={t("processes.loadTitle")} max={1} value={fraction ?? undefined} />
    </Modal>
  );
}
