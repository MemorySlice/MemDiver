import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import type { Vol3Plugin, Vol3SourceMeta } from "@/api/vol3";

/** Searchable list of the bundled plugins (name + one-line description). */
export function PluginPicker({ plugins, selected, onSelect, sources = [], selectedSource, onSelectSource }: {
  plugins: readonly Vol3Plugin[];
  selected: string;
  onSelect: (name: string) => void;
  sources?: readonly Vol3SourceMeta[];
  selectedSource?: string;
  onSelectSource?: (name: string) => void;
}) {
  const { t } = useTranslation("vol3");
  const [query, setQuery] = useState("");
  const [pidOnly, setPidOnly] = useState(false);
  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return plugins.filter((p) => (!pidOnly || p.pid_argument) &&
      (p.name.toLowerCase().includes(needle) || p.description.toLowerCase().includes(needle)));
  }, [plugins, query, pidOnly]);

  const needle = query.trim().toLowerCase();
  const shownSources = sources.filter((source) =>
    !pidOnly && [source.name, source.description ?? ""].some((value) => value.toLowerCase().includes(needle)));

  return (
    <div className="space-y-1" data-testid="plugin-picker">
      <input type="text" value={query} onChange={(e) => setQuery(e.target.value)}
        aria-label={t("plugin.search")} placeholder={t("plugin.search")}
        className="w-full px-2 py-1 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]" />
      {(sources.length > 0 || plugins.some((plugin) => plugin.pid_argument)) && <label className="flex items-center gap-2 py-1 text-xs">
        <input type="checkbox" checked={pidOnly} onChange={(event) => setPidOnly(event.target.checked)} />
        {t("plugin.pidOnly")}
      </label>}
      <div className="text-xs md-text-muted">
        {t("plugin.count", { shown: shown.length + shownSources.length, total: plugins.length + sources.length })}
      </div>
      {shownSources.length > 0 && <section aria-label={t("plugin.yours")}>
        <h3 className="px-2 py-1 text-xs font-semibold">{t("plugin.yours")}</h3>
        <ul className="max-h-48 divide-y divide-[var(--md-border)] overflow-auto rounded border border-[var(--md-border)]">
          {shownSources.map((source) => <li key={source.name}>
            <button type="button" aria-pressed={selectedSource === source.name} onClick={() => onSelectSource?.(source.name)}
              className="w-full px-2 py-1 text-left text-xs hover:bg-[var(--md-bg-hover)] aria-pressed:bg-[var(--md-bg-hover)]">
              <span className="block break-all font-mono">{source.name}</span>
              {source.version !== null && <span className="md-text-secondary">{t("sourceHistory.version", { version: source.version })}</span>}
              {source.proof && <span className="block md-text-secondary">{t("sourceHistory.run", { id: source.proof.source_run })}</span>}
            </button>
          </li>)}
        </ul>
      </section>}
      <ul className="max-h-64 overflow-auto rounded border border-[var(--md-border)]">
        {shown.map((p) => (
          <li key={p.name}>
            <button type="button" onClick={() => onSelect(p.name)} data-testid="plugin-option"
              aria-pressed={p.name === selected} title={p.description}
              className={`w-full text-left px-2 py-1 text-xs hover:bg-[var(--md-bg-hover)] ${
                p.name === selected ? "bg-[var(--md-bg-hover)] md-text-accent" : ""}`}>
              <span className="break-all font-mono">{p.name}</span>
              {p.pid_argument && <span className="ml-1 rounded border border-[var(--md-border)] px-1 text-[10px]">PID</span>}
              {p.description && <span className="block md-text-muted">{p.description}</span>}
            </button>
          </li>
        ))}
        {shown.length === 0 && shownSources.length === 0 && <li className="px-2 py-1 text-xs md-text-muted">{t("plugin.none")}</li>}
      </ul>
    </div>
  );
}
