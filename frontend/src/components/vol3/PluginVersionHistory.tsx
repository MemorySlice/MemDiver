import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { listVol3SourceVersions, type Vol3SourceVersion } from "@/api/vol3";

export function PluginVersionHistory({ caseDir, name, version }: {
  caseDir: string;
  name: string;
  version?: number | null;
}) {
  const { t } = useTranslation("vol3");
  const key = JSON.stringify([caseDir, name, version]);
  const [result, setResult] = useState<{ key: string; versions?: Vol3SourceVersion[] }>();
  useEffect(() => {
    let current = true;
    void listVol3SourceVersions(caseDir, name).then(({ versions }) => {
      if (current) setResult({ key, versions });
    }).catch(() => {
      if (current) setResult({ key });
    });
    return () => { current = false; };
  }, [caseDir, name, key]);

  const versions = result?.key === key ? result.versions : undefined;
  return <section className="space-y-2 text-xs" aria-label={t("sourceHistory.title")}>
    <h4 className="font-semibold">{t("sourceHistory.title")}</h4>
    {result?.key !== key ? <p role="status">{t("sourceHistory.loading")}</p>
      : !versions ? <p role="status">{t("sourceHistory.unavailable")}</p>
      : versions.length === 0 ? <p className="md-text-secondary">{t("sourceHistory.empty")}</p>
      : <ul className="divide-y divide-[var(--md-border)] rounded border border-[var(--md-border)]">
        {versions.map((entry) => <li key={entry.version} className="grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-1 p-2">
          <strong>{t("sourceHistory.version", { version: entry.version })}</strong>
          <span className={entry.active ? "md-text-success" : "md-text-secondary"}>
            {t(entry.active ? "sourceHistory.current" : "sourceHistory.archived")}
          </span>
          <time className="md-text-secondary" dateTime={entry.updated}>{new Date(entry.updated).toLocaleString()}</time>
          <span className="font-mono" title={entry.sha256}>{entry.sha256.slice(0, 12)}</span>
          {entry.source_run && <span className="col-span-2 md-text-secondary">
            {t("sourceHistory.run", { id: entry.source_run })}
          </span>}
        </li>)}
      </ul>}
  </section>;
}
