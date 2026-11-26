import { useState } from "react";
import { useTranslation } from "react-i18next";

import { readableFailure } from "@/api/client";
import { getIsfDraft, ISF_SECTIONS, type DraftMaterialized } from "@/api/isf";
import { Modal } from "@/components/common/Modal";
import type { CaseDraft } from "@/stores/agent-reducer";

export function CaseDraftCard({ draft }: { draft: CaseDraft }) {
  const { t } = useTranslation("agent");
  const [open, setOpen] = useState(false);
  const [load, setLoad] = useState<{ value?: DraftMaterialized; error?: string }>({});

  function review() {
    setOpen(true);
    setLoad({});
    void getIsfDraft({ caseDir: draft.case_dir, captureId: draft.capture_id }, draft.name, {
      version: draft.version,
      only: { user_types: [] },
      limit: 20,
    }).then((value) => setLoad({ value }), (error: unknown) => setLoad({ error: readableFailure(error) }));
  }

  return (
    <section aria-label={t("draft.saved")} className="space-y-2 rounded border border-[var(--md-border)] p-2">
      <p className="font-semibold md-text-success">{t("draft.saved")}</p>
      <p className="break-all font-mono">{draft.name}</p>
      <button type="button" onClick={review} className="rounded border border-[var(--md-border)] px-2 py-1">
        {t("draft.open")}
      </button>
      {open && <Modal title={t("draft.title")} onClose={() => setOpen(false)}>
        <div className="space-y-2 text-sm">
          <p className="break-all font-semibold">{draft.name}</p>
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1">
            <dt>{t("draft.case")}</dt><dd className="break-all font-mono">{draft.case_dir}</dd>
            <dt>{t("draft.capture")}</dt><dd className="break-all font-mono">{draft.capture_id}</dd>
            <dt>{t("draft.version")}</dt><dd className="break-all font-mono">{draft.version}</dd>
            {load.value && ISF_SECTIONS.map((section) => (
              <div key={section} className="contents">
                <dt>{t(`draft.${section}`)}</dt><dd>{load.value?.counts[section]}</dd>
              </div>
            ))}
          </dl>
          {load.value?.sections?.user_types && <ul className="space-y-1">
            {Object.keys(load.value.sections.user_types.items).map((name) => (
              <li key={name} className="break-all font-mono">{name}</li>
            ))}
          </ul>}
          {load.error ? <p role="alert">{load.error}</p> : !load.value && <p role="status">{t("draft.loading")}</p>}
        </div>
      </Modal>}
    </section>
  );
}
