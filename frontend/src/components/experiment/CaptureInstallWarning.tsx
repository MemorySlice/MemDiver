import { useTranslation } from "react-i18next";
import { Modal } from "@/components/common/Modal";

const command = "python -m pip install 'memdiver[capture]'";

export function CaptureInstallWarning({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation("misc");
  return (
    <Modal title={t("capture.installTitle")} onClose={onClose}
      testId="capture-install-warning"
      footer={<button type="button" onClick={onClose} className="px-3 py-1.5 underline">
        {t("common:close")}
      </button>}>
      <div className="space-y-3">
        <p className="font-medium text-[var(--md-accent-orange)]">{t("capture.installIntro")}</p>
        <code className="block select-all">{command}</code>
        <p>{t("capture.installEnvironment")}</p>
        <p>{t("capture.installFridump")}</p>
      </div>
    </Modal>
  );
}
