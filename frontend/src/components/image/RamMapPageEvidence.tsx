import { useState } from "react";
import { useTranslation } from "react-i18next";
import { readableFailure, request } from "@/api/client";
import { RAM_MAP_CONTROL_CLASS } from "./ram-map-navigation";

interface Evidence {
  entropy: { sample_bytes: number; bits_per_byte: number | null };
  slab: boolean;
  cache: { inode: string; inode_number: string | null; file_offset: string; source: string } | null;
  free: { start: string; length: number; order: number; source: string } | null;
  metadata_available: boolean;
  conflict: boolean;
}

export function RamMapPageEvidence({ viewPath, pfn }: { viewPath: string; pfn: number }) {
  const { t } = useTranslation("image");
  const [result, setResult] = useState<Evidence>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function load() {
    setBusy(true);
    setError("");
    const query = new URLSearchParams({ view_path: viewPath, pfn: String(pfn) });
    try {
      setResult(await request<Evidence>(`/api/image/ram-map/evidence?${query}`));
    } catch (failure) {
      setError(readableFailure(failure));
    } finally {
      setBusy(false);
    }
  }

  return <section aria-label={t("ramMap.evidence.region")} className="space-y-1">
    {!result && <button type="button" disabled={busy} onClick={() => void load()}
      className={RAM_MAP_CONTROL_CLASS}>
      {busy ? t("ramMap.evidence.checking") : t("ramMap.evidence.check")}
    </button>}
    {error && <p role="alert">{error}</p>}
    {result && <>
      <p>{t("ramMap.evidence.entropy", {
        value: result.entropy.bits_per_byte?.toFixed(2) ?? t("ramMap.evidence.entropyUnavailable"),
      })}
        {result.entropy.sample_bytes > 0
          && ` · ${t("ramMap.evidence.sampled", { count: result.entropy.sample_bytes })}`}</p>
      {result.slab && <p>{t("ramMap.evidence.slab")}</p>}
      {result.free && <p>{t("ramMap.evidence.buddy", {
        start: result.free.start, order: result.free.order,
        count: result.free.length, bytes: result.free.length.toLocaleString(),
      })}</p>}
      {result.cache && <p>{t("ramMap.evidence.pageCache", {
        inode: result.cache.inode_number ?? result.cache.inode,
        offset: result.cache.file_offset, source: result.cache.source,
      })}</p>}
      {!result.free && !result.slab && !result.cache && <p>{result.metadata_available
        ? t("ramMap.evidence.none")
        : t("ramMap.evidence.noMetadata")}</p>}
      {result.conflict && <p role="status">{t("ramMap.evidence.conflict")}</p>}
    </>}
  </section>;
}
