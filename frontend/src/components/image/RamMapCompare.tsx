import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { postJson, readableFailure } from "@/api/client";
import { useDumpStore } from "@/stores/dump-store";
import { RamMapPageEvidence } from "./RamMapPageEvidence";
import { openRamMapHex } from "./ram-map-navigation";

type Mode = "physical" | "virtual" | "artifact";
type ByteState = "equal" | "changed" | "before_only" | "after_only" | "unavailable";
type Comparison = {
  counts: Record<ByteState, number>;
  rows: {
    offset: number;
    length: number;
    before_physical: string | null;
    after_physical: string | null;
    before_mapped: boolean | null;
    after_mapped: boolean | null;
    state: ByteState;
  }[];
  partial_attribution: boolean;
  before_address: string;
  after_address: string;
  before_capture: string;
  after_capture: string;
};

const FIELD = "rounded border border-[var(--md-border)] px-2 py-1";
// Translation keys, resolved with t() at render time (t() cannot run at module load).
const STATE_LABEL_KEYS: Record<ByteState, string> = {
  equal: "ramMap.compare.states.equal",
  changed: "ramMap.compare.states.changed",
  before_only: "ramMap.compare.states.beforeOnly",
  after_only: "ramMap.compare.states.afterOnly",
  unavailable: "ramMap.compare.states.unavailable",
};

function mappingKey(value: boolean | null, address: string | null) {
  if (address === null) return "ramMap.compare.mapping.unavailable";
  if (value === null) return "ramMap.compare.mapping.indexUnavailable";
  return value ? "ramMap.compare.mapping.observed" : "ramMap.compare.mapping.none";
}

export function RamMapCompare({ viewPath, startPfn }: { viewPath: string; startPfn?: number }) {
  const { t } = useTranslation("image");
  const dumps = useDumpStore((state) => state.dumps);
  const [mode, setMode] = useState<Mode>("physical");
  const [beforeView, setBeforeView] = useState("");
  const [afterView, setAfterView] = useState("");
  const [address, setAddress] = useState("");
  const [afterAddress, setAfterAddress] = useState("");
  const [length, setLength] = useState(4096);
  const [confirmed, setConfirmed] = useState(false);
  const [result, setResult] = useState<Comparison>();
  const [pending, setPending] = useState(false);
  const [inspectOffset, setInspectOffset] = useState<number>();
  const [error, setError] = useState("");
  const defaultAddress = startPfn === undefined ? "" : `0x${(BigInt(startPfn) * 4096n).toString(16)}`;
  const beforeAddress = address || (mode === "virtual" ? "" : defaultAddress);
  const matchingBytes = result?.counts.equal === length;
  const inspected = result?.rows.find((row) => row.offset === inspectOffset);
  const beforePath = mode === "virtual" ? beforeView.trim() : viewPath;

  function resetComparison() {
    setInspectOffset(undefined);
    setResult(undefined);
    setConfirmed(false);
    setError("");
  }

  async function compare(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    setInspectOffset(undefined);
    setResult(undefined);
    setError("");
    try {
      setResult(await postJson<Comparison>("/api/image/ram-map/compare", {
        view_path: viewPath,
        before_view_path: mode === "virtual" ? beforeView.trim() : undefined,
        after_view_path: afterView.trim(),
        mode,
        before_address: beforeAddress.trim(),
        after_address: mode === "physical" ? undefined : afterAddress.trim(),
        length,
        confirmed_alignment: confirmed,
      }));
    } catch (err) {
      setError(readableFailure(err));
    } finally {
      setPending(false);
    }
  }

  return <details className="space-y-2 border-t border-[var(--md-border)] py-2">
    <summary className="cursor-pointer font-semibold">{t("ramMap.compare.summary")}</summary>
    <form className="space-y-2" onSubmit={(event) => void compare(event)}>
      <fieldset disabled={pending} className="space-y-2">
        <label className="flex flex-wrap items-center gap-2">{t("ramMap.compare.alignBy")}
          <select className={FIELD} value={mode} onChange={(event) => {
            setMode(event.target.value as Mode);
            setAddress("");
            setAfterAddress("");
            resetComparison();
          }}>
            <option value="physical">{t("ramMap.compare.modes.physical")}</option>
            <option value="virtual">{t("ramMap.compare.modes.virtual")}</option>
            <option value="artifact">{t("ramMap.compare.modes.artifact")}</option>
          </select>
        </label>
        {mode === "virtual" && <label className="flex flex-wrap items-center gap-2">
          {t("ramMap.compare.captureAProcessView")}
          <input className={FIELD} list="ram-map-compare-views" placeholder={t("ramMap.compare.captureAPlaceholder")}
            value={beforeView} onChange={(event) => { setBeforeView(event.target.value); resetComparison(); }} required />
        </label>}
        <label className="flex flex-wrap items-center gap-2">
          {mode === "virtual" ? t("ramMap.compare.captureBProcessView") : t("ramMap.compare.captureBImageView")}
          <input className={FIELD} list="ram-map-compare-views" placeholder={t("ramMap.compare.captureBPlaceholder")}
            value={afterView} onChange={(event) => { setAfterView(event.target.value); resetComparison(); }} required />
        </label>
        <datalist id="ram-map-compare-views">
          {Array.from(new Set(dumps.filter((dump) => !dump.missing && /\.mdview$/i.test(dump.path))
            .map((dump) => dump.path))).map((path) => <option key={path} value={path} />)}
        </datalist>
        <div className="flex flex-wrap gap-2">
          <label>{mode === "physical" ? t("ramMap.compare.address") : t("ramMap.compare.addressInA")}
            {" "}<input className={FIELD} value={beforeAddress}
            pattern="(0[xX])?[0-9a-fA-F]+" placeholder="0x…" required
            onChange={(event) => { setAddress(event.target.value); resetComparison(); }} /></label>
          {mode !== "physical" && <label>{t("ramMap.compare.addressInB")} <input className={FIELD} value={afterAddress}
            pattern="(0[xX])?[0-9a-fA-F]+" placeholder="0x…" required
            onChange={(event) => { setAfterAddress(event.target.value); resetComparison(); }} /></label>}
          <label>{t("ramMap.bytesLabel")} <input className={FIELD} type="number" min={1} max={262144}
            value={length} required onChange={(event) => { setLength(Number(event.target.value)); resetComparison(); }} /></label>
        </div>
        <p className="md-text-secondary">{mode === "virtual"
          ? t("ramMap.compare.hintVirtual")
          : t("ramMap.compare.hintDefault")}</p>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={confirmed} onChange={(event) => {
            setConfirmed(event.target.checked); setResult(undefined); setError("");
          }} required />
          {mode === "virtual"
            ? t("ramMap.compare.confirmVirtual")
            : t("ramMap.compare.confirmDefault")}
        </label>
        <button className={FIELD} disabled={!confirmed}>{t("ramMap.compare.submit")}</button>
      </fieldset>
    </form>
    {pending && <p role="status">{t("ramMap.compare.pending")}</p>}
    {error && <p role="alert">{error}</p>}
    {result && <div aria-live="polite" className="space-y-2">
      <p className="md-text-secondary" title={`${result.before_capture} → ${result.after_capture}`}>
        {t("ramMap.compare.route", {
          beforeCapture: result.before_capture.slice(0, 12), beforeAddress: result.before_address,
          afterCapture: result.after_capture.slice(0, 12), afterAddress: result.after_address,
        })}
      </p>
      {mode === "artifact" && <p>{matchingBytes
        ? t("ramMap.compare.verdict.present")
        : result.counts.changed > 0
          ? t("ramMap.compare.verdict.differs")
          : t("ramMap.compare.verdict.insufficient")}</p>}
      {result.partial_attribution && <p>{t("ramMap.compare.partialAttribution")}</p>}
      <dl className="flex flex-wrap gap-x-4 gap-y-1">
        {Object.entries(result.counts).map(([state, count]) => <div key={state}>
          <dt>{t(STATE_LABEL_KEYS[state as ByteState])}</dt>
          <dd>{t("ramMap.compare.stateBytes", { count, bytes: count.toLocaleString() })}</dd>
        </div>)}
      </dl>
      <div className="max-h-64 overflow-auto">
        <table className="w-full text-left text-xs">
          <thead><tr>
            <th>{t("ramMap.compare.columns.offset")}</th><th>{t("ramMap.bytesLabel")}</th>
            <th>{t("ramMap.compare.columns.beforePhysical")}</th><th>{t("ramMap.compare.columns.afterPhysical")}</th>
            <th>{t("ramMap.compare.columns.evidence")}</th>
            <th><span className="sr-only">{t("ramMap.compare.columns.actions")}</span></th>
          </tr></thead>
          <tbody>{result.rows.map((row) => <tr key={row.offset} className="border-t border-[var(--md-border)]">
            <td>{row.offset}</td><td>{row.length}</td>
            <td>{row.before_physical ?? "—"}<br />{t(mappingKey(row.before_mapped, row.before_physical))}</td>
            <td>{row.after_physical ?? "—"}<br />{t(mappingKey(row.after_mapped, row.after_physical))}</td>
            <td>{row.state === "changed" ? t("ramMap.compare.containsDifferences") : t(STATE_LABEL_KEYS[row.state])}</td>
            <td><button type="button" className={FIELD} aria-pressed={inspectOffset === row.offset}
              onClick={() => setInspectOffset(row.offset)}
              disabled={row.before_physical === null && row.after_physical === null}>{t("ramMap.inspect")}</button></td>
          </tr>)}</tbody>
        </table>
      </div>
      {inspected && <div className="grid gap-2 sm:grid-cols-2">
        {([
          ["A", beforePath, inspected.before_physical],
          ["B", afterView.trim(), inspected.after_physical],
        ] as const).map(([side, source, physical]) => physical && (
          <section key={side} className="space-y-1">
            <h4 className="font-medium">{t("ramMap.compare.captureSide", { side, physical })}</h4>
            <button type="button" className={FIELD} onClick={() => {
              void openRamMapHex(source, physical, inspected.length)
                .catch((err) => setError(readableFailure(err)));
            }}>{t("ramMap.compare.openHex")}</button>
            <RamMapPageEvidence key={`${source}:${physical}`} viewPath={source}
              pfn={Number(BigInt(physical) / 4096n)} />
          </section>
        ))}
      </div>}
    </div>}
  </details>;
}
