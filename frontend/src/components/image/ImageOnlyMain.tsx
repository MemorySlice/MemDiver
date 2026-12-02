import { useTranslation } from "react-i18next";

/**
 * The main area of an "image" view: MemDiver does not page this image itself, so there are
 * no bytes to show. It points to the Processes and Vol3 tabs, which run `vol` subprocesses.
 */
export function ImageOnlyMain() {
  const { t } = useTranslation("image");
  return (
    <div className="h-full p-4 overflow-auto flex items-center justify-center md-text-muted" data-testid="image-only-main">
      <div className="text-center max-w-xl space-y-2">
        <p className="text-lg">{t("imageOnly.mainTitle")}</p>
        <p className="text-sm">{t("imageOnly.mainBody")}</p>
      </div>
    </div>
  );
}
