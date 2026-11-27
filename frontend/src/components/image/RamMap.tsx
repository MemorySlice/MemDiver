import { useEffect, useRef, useState } from "react";

import { postJson, readableFailure, request } from "@/api/client";
import { useYaraStore } from "@/stores/yara-store";
import type { ImageJobTicket } from "@/api/image";
import { openViewInWorkspace } from "./open-view-in-workspace";
import { JobStatus } from "./JobStatus";
import { RamMapCompare } from "./RamMapCompare";
import { RamMapPageEvidence } from "./RamMapPageEvidence";
import { RamMapKeyFindings } from "./RamMapKeyFindings";
import { RamMapFindingTrack } from "./RamMapFindingTrack";
import { RamMapRelationships, type Projection } from "./RamMapRelationships";
import { RamMapAnnotations } from "./RamMapAnnotations";
import { RamMapBookmarks } from "./RamMapBookmarks";
import { openRamMapHex } from "./ram-map-navigation";
import { useImageJob } from "./useImageJob";

type FindingFragment = { physical: string; virtual?: string; length: number };
type FindingLocation = {
  fragments: FindingFragment[];
  covered_bytes: number;
  requested_bytes: number;
};

type Status = { capture_id: string; profiled: boolean; ready: boolean; runs: [string, string][] };
type Space = [number, string, string, number, number, number];
type Tiles = {
  spaces: Space[];
  captured: number[];
  counts: [number, number, number][];
  union: [number, number][];
  partial_spaces: number;
  walk_notes: [number, string][];
};
type Page = {
  physical: string;
  more: boolean;
  mappings: [number, string, string, string, number][];
};
const PAGE = 4096n;
const CELLS = 64;
const address = (pfn: number) => `0x${(BigInt(pfn) * PAGE).toString(16)}`;
const button = "px-2 py-1 border rounded border-[var(--md-border)]";
const WALK_NOTES: Record<string, string> = {
  incomplete_page_table_walk: "Some page-table translations were unavailable.",
  process_layer_unavailable: "No process translation layer could be loaded.",
  unreadable_process_metadata: "Some process or VMA metadata was unreadable.",
};

export function RamMap({ viewPath, onClose, onResolveProfile }: {
  viewPath: string;
  onClose: () => void;
  onResolveProfile?: () => void;
}) {
  const [physicalInput, setPhysicalInput] = useState("");
  const [physicalError, setPhysicalError] = useState("");
  const [pinned, setPinned] = useState<Projection>();
  const scan = useYaraStore((state) => state.latestScan);
  const [findingIndex, setFindingIndex] = useState(0);
  const [locatedFinding, setLocatedFinding] = useState<{
    scan: NonNullable<typeof scan>; index: number; location: FindingLocation;
  }>();
  const findingRequest = useRef(0);
  const finding = locatedFinding?.scan === scan && locatedFinding.index === findingIndex
    ? locatedFinding.location : undefined;
  const [status, setStatus] = useState<Status>();
  const [tiles, setTiles] = useState<Tiles>();
  const [bytes, setBytes] = useState<{ pfn: number; segments: { address: string; bytes: string }[] }>();
  const [pageResult, setPageResult] = useState<{ pfn: number; offset: number; page: Page }>();
  const [error, setError] = useState("");
  const [openingHex, setOpeningHex] = useState(false);
  const [window, setWindow] = useState<{ start: number; width: number }>();
  const [selected, setSelected] = useState<{ cell: number; pid?: number; fragment?: FindingFragment }>();
  const [offset, setOffset] = useState(0);
  const [aliasOffset, setAliasOffset] = useState(0);
  const [search, setSearch] = useState("");
  const [sharing, setSharing] = useState("all");
  const job = useImageJob<{ ready: boolean }>();
  const query = new URLSearchParams({ view_path: viewPath }).toString();

  useEffect(() => {
    const controller = new AbortController();
    void request<Status>(`/api/image/ram-map?${query}`, { signal: controller.signal })
      .then(setStatus).catch((err) => {
        if (!controller.signal.aborted) setError(readableFailure(err));
      });
    return () => controller.abort();
  }, [query, job.state.result]);

  const lastPfn = status?.runs.reduce((end, [, hi]) => Math.max(end, Number((BigInt(hi) + PAGE - 1n) / PAGE)), 0) ?? 0;
  const start = window?.start ?? 0;
  const width = window?.width ?? Math.max(1, Math.ceil(lastPfn / CELLS));
  const selectedPfn = selected === undefined ? undefined : start + selected.cell * width;
  const selectedByte = selected?.fragment ? BigInt(selected.fragment.physical) : undefined;
  const selectedByteCaptured = selectedByte === undefined || status?.runs.some(([lo, hi]) =>
    BigInt(lo) <= selectedByte && selectedByte < BigInt(hi));
  const page = pageResult && pageResult.pfn === selectedPfn && pageResult.offset === aliasOffset
    ? pageResult.page : undefined;

  useEffect(() => {
    if (!status?.ready) return;
    const controller = new AbortController();
    const params = new URLSearchParams({ start: String(start), width: String(width),
      buckets: String(CELLS), offset: String(offset), search, sharing });
    void request<Tiles>(`/api/image/ram-map/tiles?${query}&${params}`, { signal: controller.signal })
      .then(setTiles).catch((err) => {
        if (!controller.signal.aborted) setError(readableFailure(err));
      });
    return () => controller.abort();
  }, [status?.ready, query, start, width, offset, search, sharing]);

  useEffect(() => {
    if (width !== 1 || selectedPfn === undefined || !status?.ready) return;
    const controller = new AbortController();
    void request<Page>(`/api/image/ram-map/page?${query}&pfn=${selectedPfn}&offset=${aliasOffset}`,
      { signal: controller.signal }).then((result) => {
      setPageResult({ pfn: selectedPfn, offset: aliasOffset, page: result });
    }).catch((err) => {
      if (!controller.signal.aborted) setError(readableFailure(err));
    });
    return () => controller.abort();
  }, [query, width, selectedPfn, aliasOffset, status?.ready]);

  const captured = tiles?.captured ?? Array.from({ length: CELLS }, (_, cell) => {
    const low = BigInt(start + cell * width) * PAGE;
    const high = low + BigInt(width) * PAGE;
    return status?.runs.reduce((sum, [from, to]) => {
      const a = BigInt(from) > low ? BigInt(from) : low;
      const b = BigInt(to) < high ? BigInt(to) : high;
      return sum + (b > a ? Number((b - a) / PAGE) : 0);
    }, 0) ?? 0;
  });
  const counts = new Map(tiles?.counts.map(([pid, cell, count]) => [`${pid}:${cell}`, count]));
  const union = new Map(tiles?.union);
  const walkNotes = new Map(tiles?.walk_notes);

  function select(cell: number, pid?: number, fragment?: FindingFragment) {
    setAliasOffset(0);
    setSelected({ cell, pid, fragment });
  }

  function showPhysical(pfn: number, fragment?: FindingFragment) {
    setWindow({ start: pfn, width: 1 });
    setTiles(undefined);
    select(0, undefined, fragment);
  }

  function goToPhysicalAddress() {
    const input = physicalInput.trim();
    if (!/^(?:0x)?[0-9a-f]{1,16}$/i.test(input)) {
      setPhysicalError("Enter a hexadecimal physical address with up to 16 digits.");
      return;
    }
    const byte = BigInt(`0x${input.replace(/^0x/i, "")}`);
    const pfn = Number(byte / PAGE);
    const viewportStart = Math.floor(pfn / CELLS) * CELLS;
    setPhysicalError("");
    setWindow({ start: viewportStart, width: 1 });
    if (start !== viewportStart || width !== 1) setTiles(undefined);
    select(pfn - viewportStart, undefined, { physical: `0x${byte.toString(16)}`, length: 1 });
  }

  async function openHex(start: string, pid?: number, length = Number(PAGE)) {
    setOpeningHex(true);
    setError("");
    try {
      await openRamMapHex(viewPath, start, length, pid);
    } catch (err) {
      setError(readableFailure(err));
    } finally {
      setOpeningHex(false);
    }
  }

  async function inspectBytes(pfn: number) {
    try {
      const segments = await request<{ address: string; bytes: string }[]>(
        `/api/image/ram-map/bytes?${query}&pfn=${pfn}`);
      setBytes({ pfn, segments });
    } catch (err) {
      setError(readableFailure(err));
    }
  }

  async function locateFinding() {
    const hit = scan?.rows[findingIndex];
    if (!scan || !hit) return;
    const value = scan.space === "physical" ? hit.addr : hit.va;
    if (value === null) {
      setError("This finding has no process virtual address.");
      return;
    }
    const params = new URLSearchParams({ source_view_path: scan.dump_path,
      address: BigInt(value).toString(16), length: String(hit.length) });
    setError("");
    setLocatedFinding(undefined);
    const requestId = ++findingRequest.current;
    try {
      const location = await request<FindingLocation>(`/api/image/ram-map/finding?${query}&${params}`);
      if (findingRequest.current === requestId && useYaraStore.getState().latestScan === scan) {
        setLocatedFinding({ scan, index: findingIndex, location });
      }
    } catch (err) {
      if (findingRequest.current === requestId && useYaraStore.getState().latestScan === scan) {
        setError(readableFailure(err));
      }
    }
  }

  function row(label: string, pid?: number, coverage = false) {
    return <div className="flex items-center gap-2">
      <span className="w-36 shrink-0 truncate" title={label}>{label}</span>
      <div className="grid flex-1 gap-px" style={{ gridTemplateColumns: `repeat(${CELLS}, minmax(0, 1fr))` }}>
        {captured.map((available, cell) => {
          const count = coverage ? available : pid === undefined ? union.get(cell) ?? 0 : counts.get(`${pid}:${cell}`) ?? 0;
          const intensity = count / Math.max(1, coverage ? width : available);
          const title = `${label} · ${address(start + cell * width)} · ${count} / ${coverage ? width : available} frames`;
          return <button key={cell} type="button" aria-label={title} title={title}
            aria-pressed={selected?.cell === cell && selected.pid === pid && !coverage}
            className="relative h-5 overflow-hidden border border-[var(--md-border)] aria-pressed:outline"
            style={{ background: available < width
              ? "repeating-linear-gradient(135deg, transparent 0 3px, var(--md-border) 3px 4px)"
              : "var(--md-bg-secondary)" }}
            onClick={() => select(cell, pid)}>
            <span className="absolute inset-0 md-text-accent" style={{ background: "currentColor",
              opacity: intensity * (coverage ? 1 : available / width) }} />
          </button>;
        })}
      </div>
    </div>;
  }

  return <section className="space-y-3" aria-label="RAM map">
    <div className="flex justify-between"><h3 className="font-semibold">RAM map</h3>
      <button className={button} onClick={onClose}>Back to image</button>
    </div>
    {error && <p role="alert">{error}</p>}
    {status && <>
      <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => {
        event.preventDefault();
        goToPhysicalAddress();
      }}>
        <label className="flex flex-col gap-1">Physical address (hex)
          <input type="text" className={button} value={physicalInput} placeholder="0x1000"
            spellCheck={false} aria-invalid={Boolean(physicalError)}
            onChange={(event) => { setPhysicalInput(event.target.value); setPhysicalError(""); }} />
        </label>
        <button className={button} type="submit">Go to physical address</button>
        {physicalError && <span role="alert">{physicalError}</span>}
      </form>
      <p className="md-text-secondary">{width.toLocaleString()} base frames per cell · {address(start)}–{address(start + width * CELLS)} (exclusive)</p>
      <div className="flex flex-wrap gap-2">
        <button className={button} disabled={!window} onClick={() => {
          setWindow(undefined); setTiles(undefined); setSelected(undefined);
        }}>Whole image</button>
        <button className={button} disabled={selectedPfn === undefined || width === 1} onClick={() => {
          if (selectedPfn === undefined) return;
          setWindow({ start: selectedPfn, width: Math.max(1, Math.ceil(width / CELLS)) });
          setTiles(undefined); setSelected(undefined);
        }}>Zoom into selection</button>
        {window && <>
          <button className={button} disabled={start === 0} onClick={() => {
            setWindow({ start: Math.max(0, start - width * CELLS), width });
            setTiles(undefined); setSelected(undefined);
          }}>Previous addresses</button>
          <button className={button} disabled={start + width * CELLS >= lastPfn} onClick={() => {
            setWindow({ start: start + width * CELLS, width });
            setTiles(undefined); setSelected(undefined);
          }}>Next addresses</button>
        </>}
        {status.profiled && !status.ready && <button className={button} disabled={job.state.status === "running"}
          onClick={() => void job.start(() => postJson<ImageJobTicket>("/api/image/ram-map/build", { view_path: viewPath }))}>
          Build mapping index
        </button>}
      </div>
      {!status.profiled && <div className="flex flex-wrap items-center gap-2">
        <p>Process attribution requires a Linux kernel profile.</p>
        {onResolveProfile && <button type="button" className={button} onClick={onResolveProfile}>Resolve kernel profile</button>}
      </div>}
      <JobStatus state={job.state} label="Building mapping index" testId="ram-map-build" onCancel={() => void job.cancel()} />
      {status.ready && scan && /\.mdview$/i.test(scan.dump_path) && scan.rows.length > 0 && (
        <section className="space-y-1" aria-label="YARA findings">
          <label>Latest YARA scan · Finding <input type="number" min={1} max={scan.rows.length}
            value={findingIndex + 1} className={button} onChange={(event) => {
              findingRequest.current += 1;
              setFindingIndex(Number(event.target.value) - 1); setLocatedFinding(undefined); setError("");
            }} /></label>
          <button className={button} disabled={!scan.rows[findingIndex]}
            onClick={() => void locateFinding()}>Locate finding</button>
          <button className={button} onClick={() => {
            void openViewInWorkspace(scan.dump_path).catch((err) => setError(readableFailure(err)));
          }}>Open source view</button>
          {scan.rows[findingIndex] && <p>{scan.rows[findingIndex].rule} · {scan.rows[findingIndex].string_id}</p>}
          {finding && <>
            <p>{finding.covered_bytes} of {finding.requested_bytes} finding bytes resolved.</p>
            {finding.fragments.map((fragment) => (
              <button key={fragment.physical + (fragment.virtual ?? "")} className={button}
                onClick={() => showPhysical(Number(BigInt(fragment.physical) / PAGE), fragment)}>{fragment.physical} · {fragment.length} bytes</button>
            ))}
          </>}
        </section>
      )}
      <div className="space-y-1">
        <div className="flex justify-between pl-38 text-xs md-text-secondary font-mono" aria-label="Physical address axis">
          {[0, 16, 32, 48, 64].map((cell) => <span key={cell}>{address(start + cell * width)}</span>)}
        </div>
        {row("Capture coverage", undefined, true)}
        {tiles && row("Observed user mappings")}
        {status.ready && <RamMapFindingTrack viewPath={viewPath} start={start} width={width} cells={CELLS}
          selectedCell={selected?.cell} pid={selected?.pid} onSelect={(cell, fragment) => {
            if (fragment) showPhysical(Number(BigInt(fragment.physical) / PAGE), fragment);
            else select(cell, selected?.pid);
          }} />}
        {pinned && <div className="space-y-1">
          <p>Pinned virtual range · {pinned.covered_bytes} of {pinned.requested_bytes} bytes located
            {" "}<button type="button" className="underline" onClick={() => setPinned(undefined)}>Clear pin</button>
          </p>
          <div className="flex items-center gap-2">
            <span className="w-36 shrink-0">Pinned fragments</span>
            <div className="grid flex-1 gap-px" style={{ gridTemplateColumns: `repeat(${CELLS}, minmax(0, 1fr))` }}>
              {captured.map((_, cell) => {
                const fragment = pinned.fragments.find((part) => {
                  const frame = Number(BigInt(part.physical) / PAGE);
                  return Math.floor((frame - start) / width) === cell;
                });
                return fragment ? <button key={cell} type="button" className="h-5 border border-current md-text-accent"
                  aria-label={`Pinned fragment in cell ${cell + 1}`}
                  onClick={() => showPhysical(Number(BigInt(fragment.physical) / PAGE), fragment)}>●</button> : <span key={cell} />;
              })}
            </div>
          </div>
        </div>}
        {status.ready && <div className="flex flex-wrap items-center gap-2">
          <input aria-label="Filter processes" placeholder="Filter by process or PID" value={search}
            className={button} onChange={(event) => { setSearch(event.target.value); setOffset(0); }} />
          <label className="flex items-center gap-2">Frames in process rows
            <select className={button} value={sharing} onChange={(event) => {
              setSharing(event.target.value);
              setTiles(undefined);
            }}>
              <option value="all">All observed</option>
              <option value="single">One observed address space</option>
              <option value="multiple">Multiple observed address spaces</option>
            </select>
          </label>
        </div>}
        {tiles?.spaces.map(([pid, name, state, resident, single, proportional]) => (
          <div key={pid} title={`${resident} captured frames, ${single} with one observed mapper, ${proportional.toFixed(1)} proportional frames`}>
            {row(`${name} · ${pid}${state === "partial" ? " · partial" : ""}`, pid)}
          </div>
        ))}
        <p className="text-xs md-text-secondary">Darker cells contain a higher share of mapped frames.
          Hatched cells have incomplete capture coverage. Process rows can overlap.</p>
      </div>
      <RamMapBookmarks key={status.capture_id} captureId={status.capture_id}
        current={selectedPfn === undefined ? undefined : { pfn: selectedPfn, frames: width }}
        onRestore={({ pfn, frames }) => {
          setWindow({ start: pfn, width: frames });
          setTiles(undefined);
          select(0);
        }} />
      {!!tiles?.partial_spaces && <p>Partial attribution in {tiles.partial_spaces} indexed address spaces.</p>}
      {tiles && <div className="flex gap-2">
        <button className={button} disabled={!offset} onClick={() => setOffset(offset - 40)}>Previous processes</button>
        <button className={button} disabled={tiles.spaces.length < 40} onClick={() => setOffset(offset + 40)}>Next processes</button>
      </div>}
      {selected && selectedPfn !== undefined && <div aria-live="polite" className="space-y-1">
        <p>{address(selectedPfn)}–{address(selectedPfn + width)} (exclusive)</p>
        {selected.fragment && <p>Selected physical address <code>{selected.fragment.physical}</code>
          {!selectedByteCaptured && " · Byte unavailable in this capture"}</p>}
        <p>{captured[selected.cell]} of {width} fully captured frames. Hatched areas have unavailable coverage.</p>
        {selected.pid !== undefined && walkNotes.has(selected.pid) &&
          <p>{WALK_NOTES[walkNotes.get(selected.pid) ?? ""] ?? "Attribution for this process is partial."}</p>}
        {tiles && <p>{selected.pid === undefined ? union.get(selected.cell) ?? 0 : counts.get(`${selected.pid}:${selected.cell}`) ?? 0} frames with observed mappings in the selected row.</p>}
        {width === 1 && <div className="flex flex-wrap gap-2">
          <button type="button" className={button} onClick={() => void inspectBytes(selectedPfn)}>Read physical bytes</button>
          <button type="button" className={button} disabled={openingHex || !selectedByteCaptured}
            onClick={() => void openHex(selected.fragment?.physical ?? address(selectedPfn), undefined, selected.fragment?.length)}>Open physical hex</button>
        </div>}
        {width === 1 && bytes?.pfn === selectedPfn && (
          bytes.segments.length ? <pre className="max-h-48 overflow-auto">
            {bytes.segments.flatMap((segment) =>
              (segment.bytes.match(/.{1,32}/g) ?? []).map((line, index) =>
                `0x${(BigInt(segment.address) + BigInt(index * 16)).toString(16)}  ${line.match(/../g)?.join(" ")}`,
              )).join("\n")}
          </pre> : <p>No captured bytes in this frame.</p>
        )}
        <RamMapAnnotations key={`${selectedPfn}:${width}`} viewPath={viewPath}
          start={address(selectedPfn)} end={address(selectedPfn + width)} />
        {width === 1 && status.ready &&
          <RamMapPageEvidence key={selectedPfn} viewPath={viewPath} pfn={selectedPfn} />}
        {width === 1 && page && <>
          {page.mappings.length === 0 && <p>No observed user mappings for this frame.</p>}
          <ul>{page.mappings.map(([pid, va, kind, permissions, leaf]) => {
            const pageOffset = selected.fragment ? BigInt(selected.fragment.physical) % PAGE : 0n;
            const target = `0x${(BigInt(va) + pageOffset).toString(16)}`;
            const length = Math.min(Number(PAGE - pageOffset), selected.fragment?.length ?? Number(PAGE));
            return <li key={`${pid}:${va}`} className="flex items-center gap-2">
              <span>PID {pid} · VA {target} · {kind} · {permissions} · {leaf / 1024} KiB leaf</span>
              <button type="button" className={button} disabled={openingHex || !selectedByteCaptured}
                aria-label={`Open process ${pid} hex at ${target}`}
                onClick={() => void openHex(target, pid, length)}>Open process hex</button>
            </li>;
          })}</ul>
          {aliasOffset > 0 && <button className={button} onClick={() => setAliasOffset(aliasOffset - 100)}>Previous aliases</button>}
          {page.more && <button className={button} onClick={() => setAliasOffset(aliasOffset + 100)}>More aliases</button>}
        </>}
      </div>}
      {status.ready && <RamMapRelationships viewPath={viewPath}
        spaces={tiles?.spaces.map(([pid, name]) => ({ pid, name })) ?? []} onShowPhysical={showPhysical} pinned={pinned} onPinProjection={setPinned} />}
      {status.ready && <RamMapKeyFindings viewPath={viewPath} onShowPhysical={showPhysical} />}
      <RamMapCompare viewPath={viewPath} startPfn={selectedPfn} />
    </>}
  </section>;
}
