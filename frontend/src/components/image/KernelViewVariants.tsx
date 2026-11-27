import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { OpenViewArgs } from "@/api/image";

import { inputClass, useManualPaging } from "./useManualPaging";

const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

type Extra = Pick<OpenViewArgs, "no_profile" | "paging" | "draft" | "draft_version">;

/** Kernel-view variants beyond the profile-based one: no profile (+ manual paging) and an ISF draft. */
export function KernelViewVariants({ disabled, caseDir, onOpen }: {
  disabled: boolean;
  caseDir: string;
  onOpen: (extra: Extra) => void;
}) {
  const { t } = useTranslation("image");
  const { readPaging, pagingFields } = useManualPaging(disabled);
  const [draft, setDraft] = useState("");
  const [version, setVersion] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);

  const openNoProfile = () => {
    const paging = readPaging();
    if (paging === null) { setLocalError(t("views.badPgd")); return; }
    setLocalError(null);
    onOpen({ no_profile: true, ...(paging ? { paging } : {}) });
  };
  const draftReady = draft.trim() !== "" && caseDir.trim() !== "";
  const openDraft = () => {
    setLocalError(null);
    onOpen({ draft: draft.trim(), ...(version.trim() ? { draft_version: version.trim() } : {}) });
  };

  return (
    <div className="space-y-2" data-testid="kernel-variants">
      <div className="space-y-1">
        <button disabled={disabled} className={buttonClass} data-testid="open-noprofile"
          onClick={openNoProfile}>{t("views.openNoProfile")}</button>
        <p className="md-text-muted">{t("views.noProfileHint")}</p>
        {pagingFields}
      </div>
      <div className="space-y-1">
        <span className="md-text-secondary">{t("views.draftTitle")}</span>
        <div className="grid grid-cols-2 gap-1">
          <input type="text" value={draft} className={inputClass} data-testid="draft-name"
            aria-label={t("views.draftName")} placeholder={t("views.draftName")}
            onChange={(e) => setDraft(e.target.value)} />
          <input type="text" value={version} className={inputClass} data-testid="draft-version"
            aria-label={t("views.draftVersion")} placeholder={t("views.draftVersion")}
            onChange={(e) => setVersion(e.target.value)} />
        </div>
        <button disabled={disabled || !draftReady} className={buttonClass} data-testid="open-draft"
          title={draftReady ? undefined : t("views.draftNeedsCase")} onClick={openDraft}>{t("views.openDraft")}</button>
      </div>
      {localError && <p role="alert" data-testid="variants-error" style={{ color: "var(--md-accent-red)" }}>{localError}</p>}
    </div>
  );
}
