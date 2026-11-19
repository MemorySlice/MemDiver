import { useTranslation } from "react-i18next";
import { SessionIcon } from "@/components/common/SessionIcon";
import { useTheme } from "@/hooks/useTheme";

const LABEL_KEYS: Record<string, string> = {
  light: "app.themeLabelLight",
  dark: "app.themeLabelDark",
};

const ICONS: Record<string, string> = {
  light: "\u2600",   // sun
  dark: "\u263E",     // moon
};

export function ThemeToggle({ segmented = false }: { segmented?: boolean }) {
  const { t } = useTranslation("misc");
  const { theme, setTheme, highContrast, toggleHighContrast } = useTheme();
  const next = theme === "light" ? "dark" : "light";

  if (segmented) return (
    <div className="flex items-center gap-1 rounded-lg bg-[var(--md-bg-secondary)] p-1 text-xs">
      {(["light", "dark"] as const).map((choice) => (
        <button key={choice} aria-pressed={theme === choice && !highContrast}
          className={`rounded px-2 py-1 ${theme === choice && !highContrast ? "bg-[var(--md-bg-primary)] shadow-sm" : ""}`}
          onClick={() => { setTheme(choice); if (highContrast) toggleHighContrast(); }}>
          <SessionIcon name={`theme-${choice}`} /> {t(LABEL_KEYS[choice])}
        </button>
      ))}
      <button aria-pressed={highContrast} className="rounded px-2 py-1" onClick={toggleHighContrast}>
        <SessionIcon name="theme-high-contrast" /> {t("app.highContrastLabel", { defaultValue: "High contrast" })}
      </button>
    </div>
  );

  return (
    <div className="flex items-center gap-1">
      <button
        onClick={() => setTheme(next)}
        className="px-2 py-1 rounded text-sm hover:bg-[var(--md-bg-hover)] transition-colors"
        title={t("app.themeToggleTitle", {
          current: t(LABEL_KEYS[theme]),
          next: t(LABEL_KEYS[next]),
        })}
      >
        {ICONS[theme]} {t(LABEL_KEYS[theme])}
      </button>
      <button
        onClick={toggleHighContrast}
        className={`px-1.5 py-1 rounded text-xs font-bold transition-colors ${
          highContrast
            ? "bg-[var(--md-accent-blue)] md-text-on-accent"
            : "hover:bg-[var(--md-bg-hover)] text-[var(--md-text-secondary)]"
        }`}
        title={t("app.highContrastTitle", {
          state: highContrast ? t("app.highContrastOn") : t("app.highContrastOff"),
        })}
      >
        {t("app.highContrastAbbr")}
      </button>
    </div>
  );
}
