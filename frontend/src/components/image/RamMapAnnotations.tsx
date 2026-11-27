import { useState } from "react";

import { readableFailure, request } from "@/api/client";

import { openRamMapHex } from "./ram-map-navigation";

interface Annotation {
  id: string;
  kind: string;
  label: string;
  physical: string;
  length: number;
  pid: number | null;
  virtual: string | null;
}

interface AnnotationPage {
  entries: Annotation[];
  more: boolean;
}

const PAGE_SIZE = 30;
const button = "px-2 py-1 border rounded border-[var(--md-border)]";

export function RamMapAnnotations({ viewPath, start, end }: {
  viewPath: string;
  start: string;
  end: string;
}) {
  const [page, setPage] = useState<AnnotationPage>();
  const [offset, setOffset] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function load(nextOffset: number) {
    setBusy(true);
    setError("");
    try {
      const query = new URLSearchParams({ view_path: viewPath, start, end, offset: String(nextOffset) });
      setPage(await request<AnnotationPage>(`/api/image/ram-map/annotations?${query}`));
      setOffset(nextOffset);
    } catch (failure) {
      setError(readableFailure(failure));
    } finally {
      setBusy(false);
    }
  }

  async function open(entry: Annotation) {
    setError("");
    try {
      await openRamMapHex(viewPath, entry.virtual ?? entry.physical, entry.length, entry.pid ?? undefined);
    } catch (failure) {
      setError(readableFailure(failure));
    }
  }

  return <section aria-label="Case annotations" className="space-y-1">
    {!page && <button type="button" className={button} disabled={busy} onClick={() => void load(0)}>
      {busy ? "Loading annotations…" : "Show case annotations"}
    </button>}
    {error && <p role="alert">{error}</p>}
    {page && <>
      <h4 className="font-semibold">Case annotations</h4>
      {page.entries.length === 0 && <p>No matching annotations for this range.</p>}
      <ul className="space-y-1">
        {page.entries.map((entry) => <li key={entry.id} className="flex flex-wrap gap-2 items-center">
          <span>{entry.label || entry.kind} · {entry.physical}
            {entry.virtual && ` · PID ${entry.pid} at ${entry.virtual}`}</span>
          <button type="button" className={button} onClick={() => void open(entry)}>
            Open {entry.label || entry.kind} in hex
          </button>
        </li>)}
      </ul>
      {offset > 0 && <button type="button" className={button} disabled={busy}
        onClick={() => void load(offset - PAGE_SIZE)}>Previous annotations</button>}
      {page.more && <button type="button" className={button} disabled={busy}
        onClick={() => void load(offset + PAGE_SIZE)}>More annotations</button>}
    </>}
  </section>;
}
