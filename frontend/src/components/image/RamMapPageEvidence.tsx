import { useState } from "react";
import { readableFailure, request } from "@/api/client";

interface Evidence {
  entropy: { sample_bytes: number; bits_per_byte: number | null };
  slab: boolean;
  cache: { inode: string; inode_number: string | null; file_offset: string; source: string } | null;
  free: { start: string; length: number; order: number; source: string } | null;
  metadata_available: boolean;
  conflict: boolean;
}

export function RamMapPageEvidence({ viewPath, pfn }: { viewPath: string; pfn: number }) {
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

  return <section aria-label="Frame evidence" className="space-y-1">
    {!result && <button type="button" disabled={busy} onClick={() => void load()}
      className="px-2 py-1 border rounded border-[var(--md-border)]">
      {busy ? "Checking frame evidence…" : "Check allocator, cache and entropy"}
    </button>}
    {error && <p role="alert">{error}</p>}
    {result && <>
      <p>Entropy {result.entropy.bits_per_byte?.toFixed(2) ?? "unavailable"} bits per byte
        {result.entropy.sample_bytes > 0 && ` · ${result.entropy.sample_bytes} captured bytes`}</p>
      {result.slab && <p>Slab allocation indicated by the kernel page flag.</p>}
      {result.free && <p>Buddy free-list member · block {result.free.start} · order {result.free.order}
        {" "}· {result.free.length.toLocaleString()} bytes</p>}
      {result.cache && <p>Page cache · inode {result.cache.inode_number ?? result.cache.inode}
        {" "}· file offset {result.cache.file_offset} · {result.cache.source}</p>}
      {!result.free && !result.slab && !result.cache && <p>{result.metadata_available
        ? "No allocator or page-cache evidence recovered for this frame."
        : "Kernel page metadata was unavailable or insufficient for attribution."}</p>}
      {result.conflict && <p role="status">Inconsistent evidence. A process mapping and the buddy free list both
        reference this frame. Review the capture and profile before attributing its contents.</p>}
    </>}
  </section>;
}
