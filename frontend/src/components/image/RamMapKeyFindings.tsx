import { useState } from "react";

import { readableFailure, request } from "@/api/client";
import { keyMapVerification, type KeyMapScan } from "@/components/keyfinders/key-map-scan";
import { useKeyFinderStore } from "@/stores/keyfinder-store";
import { useVerificationStore } from "@/stores/verification-store";
import { openViewInWorkspace } from "./open-view-in-workspace";

type Fragment = { physical: string; virtual?: string; length: number };
type Projection = {
  fragments: Fragment[];
  covered_bytes: number;
  requested_bytes: number;
};

const button = "px-2 py-1 border rounded border-[var(--md-border)]";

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
    <summary className="cursor-pointer font-medium">Key Hunt findings</summary>
    {scan.limited && <p>The detector reported incomplete results.</p>}
    <div className="flex flex-wrap gap-2">
      <label>Finding <input type="number" min={1} max={scan.hits.length} value={number}
        onChange={(event) => setNumber(event.target.value)} className={`${button} w-20`} /></label>
      <button type="button" className={button} disabled={!hit?.address || busy} onClick={() => void locate()}>
        Locate finding
      </button>
      <button type="button" className={button} onClick={() => {
        void openViewInWorkspace(scan.path).catch((error) => setAnswer({ scan, index, error: readableFailure(error) }));
      }}>Open source view</button>
    </div>
    {hit && <div className="space-y-1">
      <p>{hit.finder} · detector match · {hit.length.toLocaleString()} bytes</p>
      <p>{outcome === true ? "Candidate key span verified by the oracle."
        : outcome === false ? "Oracle test failed for the candidate key span."
          : outcome === null ? "Oracle test was inconclusive for the candidate key span."
            : "No matching oracle result for this candidate."}</p>
      {hit.address === null && <p>The detector did not supply an exact address for this match.</p>}
    </div>}
    {selected?.error && <p role="alert">{selected.error}</p>}
    {selected?.projection && <>
      <p>{selected.projection.covered_bytes.toLocaleString()} of
        {" "}{selected.projection.requested_bytes.toLocaleString()} finding bytes resolved.</p>
      <div className="flex flex-wrap gap-1">
        {selected.projection.fragments.map((fragment) => (
          <button type="button" className={button} key={fragment.physical + (fragment.virtual ?? "")}
            onClick={() => onShowPhysical(Number(BigInt(fragment.physical) / 4096n), fragment)}>
            {fragment.physical} · {fragment.length.toLocaleString()} bytes
          </button>
        ))}
      </div>
    </>}
  </details>;
}
