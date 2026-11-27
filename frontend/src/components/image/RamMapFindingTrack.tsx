import { useEffect, useMemo, useState } from "react";
import { postJson, readableFailure } from "@/api/client";
import { wireIntToBigInt } from "@/api/lossless-json";
import { useKeyFinderStore } from "@/stores/keyfinder-store";
import { useYaraStore } from "@/stores/yara-store";

export type TrackFragment = { physical: string; virtual?: string; length: number; mapped?: boolean };
type Projection = { fragments: TrackFragment[]; covered_bytes: number; requested_bytes: number };
type Entry = { label: string; address: string; length: number };
const PAGE = 4096n;
const BATCH = 16;

export function RamMapFindingTrack({ viewPath, start, width, cells, selectedCell, pid, onSelect }: {
  viewPath: string;
  start: number;
  width: number;
  cells: number;
  selectedCell?: number;
  pid?: number;
  onSelect: (cell: number, fragment?: TrackFragment) => void;
}) {
  const yara = useYaraStore((state) => state.latestScan);
  const keyScan = useKeyFinderStore((state) => state.latestImageScan);
  const [source, setSource] = useState("yara");
  const [batch, setBatch] = useState(0);
  const [active, setActive] = useState(false);
  const yaraPath = yara && /\.mdview$/i.test(yara.dump_path) ? yara.dump_path : undefined;
  const actualSource = !yaraPath || (source === "key" && keyScan) ? "key" : "yara";
  const path = actualSource === "yara" ? yaraPath : keyScan?.path;
  const total = actualSource === "yara" ? yara?.rows.length ?? 0 : keyScan?.hits.length ?? 0;
  const first = Math.min(batch, Math.max(0, Math.ceil(total / BATCH) - 1)) * BATCH;
  const entries = useMemo((): Entry[] => {
    const ranged = (label: string, address: string | null, length: number) =>
      address && length > 0 && length <= 1024 * 1024 ? [{ label, address, length }] : [];
    if (actualSource === "yara") {
      return (yara?.rows.slice(first, first + BATCH) ?? []).flatMap((row) => {
        const value = wireIntToBigInt(yara?.space === "physical" ? row.addr : row.va);
        return ranged(`YARA · ${row.rule} · ${row.string_id}`, value?.toString(16) ?? null, row.length);
      });
    }
    return (keyScan?.hits.slice(first, first + BATCH) ?? []).flatMap((hit) =>
      ranged(`Key Hunt · ${hit.finder}`, hit.address, hit.length));
  }, [actualSource, first, keyScan, yara]);
  const [answer, setAnswer] = useState<{ entries: Entry[]; pid?: number; locations?: Projection[]; error?: string }>();
  const current = answer?.entries === entries && answer.pid === pid ? answer : undefined;

  useEffect(() => {
    if (!active || !path || !entries.length) return;
    let live = true;
    void postJson<Projection[]>("/api/image/ram-map/findings", {
      view_path: viewPath, source_view_path: path, pid,
      findings: entries.map(({ address, length }) => ({ address, length })),
    }).then((locations) => {
      if (live) setAnswer({ entries, pid, locations });
    }).catch((error) => {
      if (live) setAnswer({ entries, pid, error: readableFailure(error) });
    });
    return () => { live = false; };
  }, [active, entries, path, pid, viewPath]);

  if (!path || !total) return null;
  const row: { index: number; fragment: TrackFragment }[][] = Array.from({ length: cells }, () => []);
  current?.locations?.forEach((location, index) => {
    const seen = new Set<number>();
    for (const fragment of location.fragments) {
      if (pid !== undefined && !fragment.mapped) continue;
      const frame = Number(BigInt(fragment.physical) / PAGE);
      const cell = Math.floor((frame - start) / width);
      if (cell < 0 || cell >= cells || seen.has(cell)) continue;
      seen.add(cell);
      row[cell].push({ index, fragment });
    }
  });
  const matches = selectedCell === undefined ? [] : row[selectedCell] ?? [];

  return <section aria-label="Findings track" className="space-y-1">
    <div className="flex flex-wrap items-center gap-2">
      <span className="font-medium">Findings</span>
      {yaraPath && keyScan && <select aria-label="Finding source" value={actualSource}
        onChange={(event) => { setSource(event.target.value); setBatch(0); }}>
        <option value="yara">Latest YARA scan</option><option value="key">Latest Key Hunt scan</option>
      </select>}
      {!active && <button type="button" className="underline" onClick={() => setActive(true)}>Show findings on map</button>}
      {active && <>
        <span>{first + 1}–{Math.min(first + BATCH, total)} of {total}{pid === undefined ? "" : ` · observed in PID ${pid}`}</span>
        <button type="button" disabled={first === 0} onClick={() => setBatch(first / BATCH - 1)}>Previous findings</button>
        <button type="button" disabled={first + BATCH >= total} onClick={() => setBatch(first / BATCH + 1)}>Next findings</button>
      </>}
    </div>
    {active && !current && entries.length > 0 && <p role="status">Locating findings…</p>}
    {active && !entries.length && <p>No addressable matches in this batch.</p>}
    {current?.error && <p role="alert">{current.error}</p>}
    {current?.locations && <>
      <div className="flex items-center gap-2">
        <span className="w-36 shrink-0">Finding locations</span>
        <div className="grid flex-1 gap-px" style={{ gridTemplateColumns: `repeat(${cells}, minmax(0, 1fr))` }}>
          {row.map((items, cell) => items.length ? <button key={cell} type="button"
            className="h-5 border border-current md-text-accent" aria-label={`${items.length} ${items.length === 1 ? "finding" : "findings"} in cell ${cell + 1}`}
            onClick={() => onSelect(cell)}>{items.length}</button> : <span key={cell} />)}
        </div>
      </div>
      {selectedCell !== undefined && (matches.length ? <ul>
        {matches.map(({ index, fragment }) => <li key={index}>
          <button type="button" className="underline" onClick={() => onSelect(selectedCell, fragment)}>
            {entries[index].label} · {fragment.physical}
          </button>
          <span> · {current.locations?.[index].covered_bytes} of {entries[index].length} bytes resolved</span>
        </li>)}
      </ul> : <p>No observed findings in the selected range from this batch.</p>)}
    </>}
  </section>;
}
