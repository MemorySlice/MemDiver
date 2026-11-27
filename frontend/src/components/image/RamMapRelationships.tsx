import { useId, useState, type FormEvent } from "react";

import { readableFailure, request } from "@/api/client";
import { openRamMapHex } from "./ram-map-navigation";

interface MappingEvidence {
  label: string;
  permissions: string;
}

interface AddressSpace {
  pid: number;
  name: string;
  state: string;
  frames: number;
}

interface Overlap {
  left: AddressSpace;
  right: AddressSpace;
  shared_frames: number;
  same_address_space: boolean;
  more_groups: boolean;
  groups: { left: MappingEvidence[]; right: MappingEvidence[]; frames: number; example_pfn: number }[];
}

export interface Projection {
  fragments: { virtual: string; physical: string; length: number }[];
  covered_bytes: number;
  requested_bytes: number;
}

type ShowPhysical = (pfn: number, fragment?: Projection["fragments"][number]) => void;

const button = "px-2 py-1 border rounded border-[var(--md-border)]";
const pageSize = 4096n;
const hex = (value: bigint) => `0x${value.toString(16)}`;

export function RamMapRelationships({ viewPath, spaces, onShowPhysical, pinned, onPinProjection }: {
  viewPath: string;
  spaces: { pid: number; name: string }[];
  onShowPhysical: ShowPhysical;
  pinned?: Projection;
  onPinProjection: (projection: Projection | undefined) => void;
}) {
  const processes = useId();
  const [left, setLeft] = useState("");
  const [right, setRight] = useState("");
  const [pid, setPid] = useState("");
  const [virtual, setVirtual] = useState("");
  const [length, setLength] = useState("4096");
  const [overlap, setOverlap] = useState<Overlap>();
  const [scatter, setScatter] = useState<{ pid: string; start: string; data: Projection }>();
  const [overlapError, setOverlapError] = useState("");
  const [scatterError, setScatterError] = useState("");
  const [overlapBusy, setOverlapBusy] = useState(false);
  const [scatterBusy, setScatterBusy] = useState(false);
  const [hexBusy, setHexBusy] = useState(false);

  async function openProcessHex() {
    if (!scatter) return;
    onPinProjection(scatter.data);
    setHexBusy(true);
    setScatterError("");
    try {
      await openRamMapHex(viewPath, scatter.start, scatter.data.requested_bytes, Number(scatter.pid));
    } catch (error) {
      setScatterError(readableFailure(error));
    } finally {
      setHexBusy(false);
    }
  }

  async function explain(event: FormEvent) {
    event.preventDefault();
    setOverlap(undefined);
    setOverlapError("");
    setOverlapBusy(true);
    try {
      const params = new URLSearchParams({ view_path: viewPath, left_pid: left, right_pid: right });
      setOverlap(await request<Overlap>(`/api/image/ram-map/overlap?${params}`));
    } catch (error) {
      setOverlapError(readableFailure(error));
    } finally {
      setOverlapBusy(false);
    }
  }

  async function project(event: FormEvent) {
    event.preventDefault();
    setScatter(undefined);
    setScatterError("");
    setScatterBusy(true);
    try {
      const params = new URLSearchParams({
        view_path: viewPath, pid, virtual_address: virtual.trim(), length,
      });
      const data = await request<Projection>(`/api/image/ram-map/project?${params}`);
      setScatter({ pid, start: hex(BigInt(`0x${virtual.trim().replace(/^0x/i, "")}`)), data });
    } catch (error) {
      setScatterError(readableFailure(error));
    } finally {
      setScatterBusy(false);
    }
  }

  return <details className="space-y-3 rounded border border-[var(--md-border)] p-2">
    <summary className="cursor-pointer font-medium">Mapping relationships</summary>
    <datalist id={processes}>{spaces.map((space) => (
      <option key={space.pid} value={space.pid} label={space.name} />
    ))}</datalist>
    <form className="space-y-2" onSubmit={(event) => void explain(event)}>
      <h4 className="font-medium">Process overlap</h4>
      <div className="flex flex-wrap items-end gap-2">
        <label>First PID <input required inputMode="numeric" pattern="[0-9]+" list={processes}
          className={`${button} w-24`} value={left} onChange={(event) => setLeft(event.target.value)} /></label>
        <label>Second PID <input required inputMode="numeric" pattern="[0-9]+" list={processes}
          className={`${button} w-24`} value={right} onChange={(event) => setRight(event.target.value)} /></label>
        <button className={button} disabled={overlapBusy} type="submit">Explain overlap</button>
      </div>
      {overlapError && <p role="alert">{overlapError}</p>}
      {overlap && <div aria-live="polite" className="space-y-2">
        <p>{overlap.left.name} ({overlap.left.pid}) and {overlap.right.name} ({overlap.right.pid})
          {" share "}{overlap.shared_frames.toLocaleString()} observed captured frames
          {" out of "}{overlap.left.frames.toLocaleString()} and {overlap.right.frames.toLocaleString()} respectively.</p>
        {overlap.same_address_space && <p>Both PIDs refer to the same address space.</p>}
        {[overlap.left, overlap.right].some((space) => space.state === "partial") &&
          <p>Attribution is partial for at least one selected address space.</p>}
        {overlap.groups.length > 0 && <table className="w-full table-auto text-left">
          <thead><tr><th>First mapping</th><th>Second mapping</th><th>Frames</th><th>Inspect</th></tr></thead>
          <tbody>{overlap.groups.map((group) => <tr key={group.example_pfn}>
            <td>{mappingText(group.left)}</td><td>{mappingText(group.right)}</td>
            <td>{group.frames.toLocaleString()}</td>
            <td><button className={button} type="button" onClick={() => onShowPhysical(group.example_pfn)}>
              {hex(BigInt(group.example_pfn) * pageSize)}
            </button></td>
          </tr>)}</tbody>
        </table>}
        {overlap.more_groups && <p>Showing up to 25 mapping groups, with common backing paths first.</p>}
      </div>}
    </form>
    <form className="space-y-2" onSubmit={(event) => void project(event)}>
      <h4 className="font-medium">Virtual range scatter</h4>
      <div className="flex flex-wrap items-end gap-2">
        <label>PID <input required inputMode="numeric" pattern="[0-9]+" list={processes}
          className={`${button} w-24`} value={pid} onChange={(event) => setPid(event.target.value)} /></label>
        <label>Virtual start (hex) <input required pattern="(0[xX])?[0-9a-fA-F]{1,16}"
          className={`${button} w-40`} value={virtual} onChange={(event) => setVirtual(event.target.value)} /></label>
        <label>Bytes <input required type="number" min={1} max={1048576} className={`${button} w-28`}
          value={length} onChange={(event) => setLength(event.target.value)} /></label>
        <button className={button} disabled={scatterBusy} type="submit">Show physical fragments</button>
        {pinned && <button className={button} type="button" onClick={() => onPinProjection(undefined)}>Clear pinned range</button>}
      </div>
      {scatterError && <p role="alert">{scatterError}</p>}
      {scatter && <div aria-live="polite" className="space-y-2">
        <p>PID {scatter.pid} at {scatter.start} · {scatter.data.covered_bytes.toLocaleString()} of
          {" "}{scatter.data.requested_bytes.toLocaleString()} bytes resolved.</p>
        {scatter.data.covered_bytes < scatter.data.requested_bytes && scatter.data.fragments.length > 0 &&
          <p>Process hex starts at the first captured part of this range.</p>}
        {scatter.data.fragments.length > 0 && <div className="flex flex-wrap gap-2">
          <button className={button} type="button" disabled={pinned === scatter.data}
            onClick={() => onPinProjection(scatter.data)}>Pin fragments on map</button>
          <button className={button} type="button" disabled={hexBusy}
            onClick={() => void openProcessHex()}>Open range in process hex</button>
        </div>}
        <ScatterPlot start={scatter.start} projection={scatter.data} onShowPhysical={onShowPhysical} />
      </div>}
    </form>
  </details>;
}

function mappingText(evidence: MappingEvidence[]) {
  return evidence.map(({ label, permissions }) => `${label || "Unnamed mapping"} ${permissions}`).join(", ");
}

function ScatterPlot({ start, projection, onShowPhysical }: {
  start: string;
  projection: Projection;
  onShowPhysical: ShowPhysical;
}) {
  if (!projection.fragments.length) return <p>No captured physical fragments resolved.</p>;
  const points = projection.fragments.map((fragment) => ({
    ...fragment, pa: BigInt(fragment.physical), va: BigInt(fragment.virtual),
  }));
  const physicalStart = points.reduce((min, point) => point.pa < min ? point.pa : min, points[0].pa);
  const physicalEnd = points.reduce((max, point) => point.pa > max ? point.pa : max, points[0].pa);
  const physicalSpan = physicalEnd - physicalStart || 1n;
  const virtualStart = BigInt(start);
  return <>
    <p className="text-xs">Physical address · {hex(physicalEnd)} (top) to {hex(physicalStart)} (bottom)</p>
    <div className="relative m-1 h-32 rounded border border-[var(--md-border)]">
      {points.map((point) => {
        const x = Number(point.va - virtualStart) / projection.requested_bytes;
        const y = Number(physicalEnd - point.pa) / Number(physicalSpan);
        const title = `${point.virtual} → ${point.physical} · ${point.length} bytes`;
        return <button key={`${point.virtual}:${point.physical}`} aria-label={title} title={title}
          type="button" className="absolute z-0 h-2 min-w-2 -translate-y-1/2 rounded md-text-accent
            focus:z-10 focus:outline hover:z-10"
          style={{ top: `${y * 100}%`, left: `${x * 100}%`, background: "currentColor",
            width: `${point.length / projection.requested_bytes * 100}%` }}
          onClick={() => onShowPhysical(Number(point.pa / pageSize), point)} />;
      })}
    </div>
    <p className="text-xs">Virtual address · {start} to {hex(virtualStart + BigInt(projection.requested_bytes))} (exclusive)</p>
    <ol className="max-h-32 overflow-auto">
      {points.map((point) => (
        <li key={`${point.virtual}:${point.physical}`}>
          <button type="button" className="underline" onClick={() => onShowPhysical(Number(point.pa / pageSize), point)}>
            {point.virtual} → {point.physical} · {point.length} bytes
          </button>
        </li>
      ))}
    </ol>
  </>;
}
