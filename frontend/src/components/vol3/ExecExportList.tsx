import { useState } from "react";
import { useTranslation } from "react-i18next";

import { readableFailure, requestBlob } from "@/api/client";
import type { Vol3ExecExport } from "@/api/vol3";
import { downloadBlobFile } from "@/utils/download";
import { formatBytes } from "@/utils/format-bytes";
import { buttonClass } from "./styles";

/**
 * The files a `--export` run wrote on the server (a key log, `dmsetup` lines, `wireguard.json`...),
 * each with its size and a Download button. The file is fetched through the API client (not a
 * plain link) so it is authenticated like every other call. Nothing is rendered for a run that
 * wrote none.
 */
export function ExecExportList({ exports }: { exports: readonly Vol3ExecExport[] | undefined }) {
  const { t } = useTranslation("vol3");
  const [failure, setFailure] = useState<string | null>(null);
  if (!exports || exports.length === 0) return null;
  const download = async (file: Vol3ExecExport) => {
    setFailure(null);
    try {
      downloadBlobFile(await requestBlob(file.download_url), file.name);
    } catch (err) {
      setFailure(readableFailure(err));
    }
  };
  return (
    <section className="space-y-1" data-testid="vol3-exec-view-exports" aria-label={t("execView.exports.title")}>
      <p className="font-medium">{t("execView.exports.title")}</p>
      <ul className="space-y-1">
        {exports.map((file) => (
          <li key={file.name} className="flex items-center gap-2" data-testid="vol3-exec-view-export">
            <span className="font-mono break-all" data-testid="vol3-exec-view-export-name">{file.name}</span>
            <span className="md-text-muted" data-testid="vol3-exec-view-export-size">{formatBytes(file.size)}</span>
            <button type="button" className={buttonClass} onClick={() => void download(file)}
              aria-label={t("execView.exports.downloadFile", { name: file.name })}
              data-testid="vol3-exec-view-export-download">{t("execView.exports.download")}</button>
          </li>
        ))}
      </ul>
      {failure && <p role="alert" data-testid="vol3-exec-view-export-error">{failure}</p>}
    </section>
  );
}
