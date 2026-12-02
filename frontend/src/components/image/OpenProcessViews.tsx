import { useTranslation } from "react-i18next";

import { useActiveDump } from "@/hooks/useActiveDump";
import { useImageStore } from "@/stores/image-store";
import { closeImageSubView, navigateToImageView, openSubViewEntries, subViewLabel } from "./image-navigation";

const buttonClass =
  "px-2 py-0.5 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

/** The process views opened from this image: switch to one, or close it. */
export function OpenProcessViews() {
  const { t } = useTranslation("image");
  const subViews = useImageStore((s) => s.imageSubViews);
  const activePath = useActiveDump()?.path ?? "";
  const entries = openSubViewEntries(subViews);
  if (entries.length === 0) return null;
  return (
    <section aria-label={t("subView.openViews")} data-testid="open-process-views"
      className="rounded-md border border-[var(--md-border)] p-2 space-y-1">
      <h5 className="text-xs font-semibold">{t("subView.openViews")}</h5>
      <ul className="space-y-1">
        {entries.map(([path, subView]) => {
          const label = subViewLabel(t, subView);
          const current = path === activePath;
          return (
            <li key={path} className="flex items-center gap-2" data-testid="open-process-view"
              aria-current={current ? "page" : undefined}>
              <span className={`flex-1 truncate ${current ? "font-semibold" : ""}`} title={path}>{label}</span>
              <button type="button" className={buttonClass} disabled={current}
                aria-label={t("subView.switchTo", { label })}
                onClick={() => void navigateToImageView(path)}>{t("subView.switchAction")}</button>
              <button type="button" className={buttonClass}
                aria-label={t("subView.close", { label })}
                onClick={() => void closeImageSubView(path)}>{t("subView.closeAction")}</button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
