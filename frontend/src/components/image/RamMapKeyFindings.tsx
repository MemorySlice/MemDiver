import { useState } from "react";
import { useTranslation } from "react-i18next";

import { readableFailure, request } from "@/api/client";
import { keyMapVerification, type KeyMapScan } from "@/components/keyfinders/key-map-scan";
import { useKeyFinderStore } from "@/stores/keyfinder-store";
import { useVerificationStore } from "@/stores/verification-store";
import { openViewInWorkspace } from "./open-view-in-workspace";
import { addressToPfn, RAM_MAP_CONTROL_CLASS as button } from "./ram-map-navigation";

type Fragment = { physical: string; virtual?: string; length: number };
type Projection = {
  fragments: Fragment[];
  covered_bytes: number;
  requested_bytes: number;
};


/** Translation key for an oracle outcome: true verified, false failed, null inconclusive, undefined no result. */
function outcomeKey(outcome: boolean | null | undefined) {
  if (outcome === true) return "ramMap.keyFindings.outcome.verified";
  if (outcome === false) return "ramMap.keyFindings.outcome.failed";
  if (outcome === null) return "ramMap.keyFindings.outcome.inconclusive";
  return "ramMap.keyFindings.outcome.none";
}

export function RamMapKeyFindings({ viewPath, onShowPhysical }: {
  viewPath: string;
  onShowPhysical: (pfn: number, fragment: Fragment) => void;
}) {
  const scan = useKeyFinderStore((state) => state.latestImageScan);
  return scan && scan.hits.length > 0
    ? <KeyFindingProjection scan={scan} viewPath={viewPath} onShowPhysical={onShowPhysical} />
    : null;
}

function KeyFindingProjection({ scan, viewPath, onShowPhysical }: {
  scan: KeyMapScan;
  viewPath: string;
  onShowPhysical: (pfn: number, fragment: Fragment) => void;
}) {
  const { t } = useTranslation("image");
  const context = useVerificationStore((state) => state.context);
  const verified = useVerificationStore((state) => state.result?.verified);
  const [number, setNumber] = useState("1");
  const index = Number(number) - 1;
  const [answer, setAnswer] = useState<{ scan: KeyMapScan; index: number; projection?: Projection; error?: string }>();
  const [busy, setBusy] = useState(false);
  const hit = scan.hits[index];
  const outcome = hit ? keyMapVerification(scan, hit, context, verified) : undefined;
  const selected = answer?.scan === scan && answer.index === index ? answer : undefined;

  async function locate() {
    if (!hit?.address) return;
    setBusy(true);
    setAnswer(undefined);
    try {
      const params = new URLSearchParams({
        view_path: viewPath, source_view_path: scan.path, address: hit.address, length: String(hit.length),
      });
      const projection = await request<Projection>(`/api/image/ram-map/finding?${params}`);
      setAnswer({ scan, index, projection });
    } catch (error) {
      setAnswer({ scan, index, error: readableFailure(error) });
    } finally {
      setBusy(false);
    }
  }

  return <details className="space-y-2 rounded border border-[var(--md-border)] p-2">
    <summary className="cursor-pointer font-medium">{t("ramMap.keyFindings.summary")}</summary>
    {scan.limited && <p>{t("ramMap.keyFindings.incomplete")}</p>}
    <div className="flex flex-wrap gap-2">
      <label>{t("ramMap.findings.finding")} <input type="number" min={1} max={scan.hits.length} value={number}
        onChange={(event) => setNumber(event.target.value)} className={`${button} w-20`} /></label>
      <button type="button" className={button} disabled={!hit?.address || busy} onClick={() => void locate()}>
        {t("ramMap.findings.locate")}
      </button>
      <button type="button" className={button} onClick={() => {
        void openViewInWorkspace(scan.path).catch((error) => setAnswer({ scan, index, error: readableFailure(error) }));
      }}>{t("ramMap.findings.openSource")}</button>
    </div>
    {hit && <div className="space-y-1">
      <p>{t("ramMap.keyFindings.hit", { finder: hit.finder, count: hit.length, bytes: hit.length.toLocaleString() })}</p>
      <p>{t(outcomeKey(outcome))}</p>
      {hit.address === null && <p>{t("ramMap.keyFindings.noAddress")}</p>}
    </div>}
    {selected?.error && <p role="alert">{selected.error}</p>}
    {selected?.projection && <>
      <p>{t("ramMap.findings.resolved", {
        covered: selected.projection.covered_bytes.toLocaleString(),
        requested: selected.projection.requested_bytes.toLocaleString(),
      })}</p>
      <div className="flex flex-wrap gap-1">
        {selected.projection.fragments.map((fragment) => (
          <button type="button" className={button} key={fragment.physical + (fragment.virtual ?? "")}
            onClick={() => onShowPhysical(addressToPfn(fragment.physical), fragment)}>
            {t("ramMap.findings.fragment", {
              physical: fragment.physical, count: fragment.length, bytes: fragment.length.toLocaleString(),
            })}
          </button>
        ))}
      </div>
    </>}
  </details>;
}
