import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import type { Vol3Plugin, Vol3PluginSource, Vol3SourceMeta } from "@/api/vol3";
import { groupPlugins } from "./vol3-exec-view";

const badgeClass = "ml-1 rounded border border-[var(--md-border)] px-1 text-[10px]";

/** Searchable list of the bundled plugins (name + one-line description). */
export function PluginPicker({ plugins, selected, selectedFrom, onSelect, sources = [], selectedSource, onSelectSource }: {
  plugins: readonly Vol3Plugin[];
  selected: string;
  /** The group of the selected plugin: a case or MemDiver plugin may share a stock plugin's name. */
  selectedFrom?: Vol3PluginSource;
  onSelect: (name: string, from?: Vol3PluginSource) => void;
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

  const groups = groupPlugins(shown);
  const isSelected = (p: Vol3Plugin) =>
    p.name === selected && (!selectedFrom || (p.source ?? "volatility3") === selectedFrom);
  const renderOption = (p: Vol3Plugin) => (
    <li key={p.name}>
      <button type="button" onClick={() => onSelect(p.name, p.source)} data-testid="plugin-option"
        aria-pressed={isSelected(p)} title={p.description}
        className={`w-full text-left px-2 py-1 text-xs hover:bg-[var(--md-bg-hover)] ${
          isSelected(p) ? "bg-[var(--md-bg-hover)] md-text-accent" : ""}`}>
        <span className="break-all font-mono">{p.name}</span>
        {p.pid_argument && <span className={badgeClass}>PID</span>}
        {p.runner && <span className={badgeClass} data-testid="plugin-runner-badge" data-runner={p.runner}>{t(`plugin.runner.${p.runner}`)}</span>}
        {p.description && <span className="block md-text-muted">{p.description}</span>}
      </button>
    </li>
  );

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
      <div className="max-h-64 overflow-auto rounded border border-[var(--md-border)]">
        {groups ? groups.map((group) => (
          <section key={group.source} aria-label={t(`plugin.group.${group.source}`)} data-testid={`plugin-group-${group.source}`}>
            <h4 className="px-2 py-1 text-[10px] font-semibold uppercase md-text-secondary">{t(`plugin.group.${group.source}`)}</h4>
            <ul>{group.plugins.map(renderOption)}</ul>
          </section>
        )) : <ul>{shown.map(renderOption)}</ul>}
        {shown.length === 0 && shownSources.length === 0 && <p className="px-2 py-1 text-xs md-text-muted">{t("plugin.none")}</p>}
      </div>
    </div>
  );
}
