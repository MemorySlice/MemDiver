import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { readableFailure } from "@/api/client";
import {
  checkReference, fetchReferenceRows, type ReferenceCheck, type ReferenceEmptyReason,
  type ReferenceJump, type ReferenceRow,
} from "@/api/consensus-reference";
import { useAppStore } from "@/stores/app-store";
import { useConsensusStore } from "@/stores/consensus-store";
import { useDumpStore } from "@/stores/dump-store";
import { baseName } from "@/utils/path";

function JumpButton({ location, label }: { location: ReferenceJump; label: string }) {
  const dump = useDumpStore((s) => s.dumps.find((entry) => entry.path === location.dump_path));
  const offset = location.offset;
  if (!dump || offset === null) return null;
  return (
    <button type="button" className="underline" onClick={() => {
      const store = useDumpStore.getState();
      store.setActiveDump(dump.id);
      store.setMainView("single");
      useAppStore.getState().setHexFocus({ dumpPath: dump.path, view: location.view, offset, length: 1 });
    }}>
      {label}
    </button>
  );
}

/** The server's reason codes this panel can say in the user's language. */
const NO_HEAP_BOUNDED_ROWS = "consensus.reference_no_heap_bounded_rows";

function EmptyRows({ reason }: { reason: ReferenceEmptyReason | null }) {
  const { t } = useTranslation("dumps", { keyPrefix: "consensus.reference" });
  if (reason?.code === NO_HEAP_BOUNDED_ROWS) {
    return (
      <p role="status" data-testid="reference-empty-reason" data-reason={reason.code}>
        {t("noHeapBoundedRows", { count: reason.details.window_rows ?? 0 })}
      </p>
    );
  }
  return <p>{t("empty")}</p>;
}

function ReferenceForm({ consensusId, paths }: { consensusId: string; paths: string[] }) {
  const { t } = useTranslation("dumps", { keyPrefix: "consensus.reference" });
  const [buildId, setBuildId] = useState("");
  const [rows, setRows] = useState<ReferenceRow[]>([]);
  const [reason, setReason] = useState<ReferenceEmptyReason | null>(null);
  const [next, setNext] = useState<number | null>(null);
  const [source, setSource] = useState("");
  const [target, setTarget] = useState("");
  const [byteOffset, setByteOffset] = useState("");
  const [result, setResult] = useState<ReferenceCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function load(after: number) {
    setBusy(true);
    setError("");
    try {
      const page = await fetchReferenceRows(consensusId, paths, after);
      if (after !== -1 && buildId !== page.build_id) {
        setError(t("stale"));
        setBuildId("");
        setRows([]);
        setNext(null);
        setSource("");
        setTarget("");
        setByteOffset("");
        setResult(null);
        return;
      }
      setRows((previous) => after === -1 ? page.rows : [...previous, ...page.rows]);
      setReason(page.reason ?? null);
      setBuildId(page.build_id);
      setNext(page.next_after);
    } catch (err) {
      setError(readableFailure(err));
    } finally {
      setBusy(false);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const offset = Number(byteOffset);
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await checkReference(consensusId, paths, {
        build_id: buildId, source_row: Number(source), target_row: Number(target), byte_offset: offset,
      }));
    } catch (err) {
      setError(readableFailure(err));
    } finally {
      setBusy(false);
    }
  }

  const max = (rows.find((row) => String(row.slab_offset) === source)?.length ?? 0) - 8;
  const options = rows.map((row) => (
    <option key={row.slab_offset} value={row.slab_offset}>
      {row.label} · 0x{row.slab_offset.toString(16)} · {row.length} B
    </option>
  ));

  return (
    <section className="space-y-2 px-3 text-sm" aria-label={t("check")}>
      {!buildId && (
        <button type="button" className="underline" disabled={busy} onClick={() => void load(-1)}>
          {t("check")}
        </button>
      )}
      {busy && <p role="status">{t("loading")}</p>}
      {error && <p role="alert">{error}</p>}
      {buildId && rows.length === 0 && <EmptyRows reason={reason} />}
      {rows.length > 0 && (
        <form onSubmit={submit} className="space-y-2">
          <fieldset disabled={busy} className="space-y-2">
            <label className="block">
              {t("source")}
              <select className="block w-full" required value={source}
                onChange={(e) => { setSource(e.target.value); setResult(null); }}>
                <option value="">{t("select")}</option>
                {options}
              </select>
            </label>
            <label className="block">
              {t("offset")}
              <input className="block w-full" type="number" required min={0} max={Math.max(max, 0)}
                value={byteOffset} onChange={(e) => { setByteOffset(e.target.value); setResult(null); }} />
            </label>
            <label className="block">
              {t("target")}
              <select className="block w-full" required value={target}
                onChange={(e) => { setTarget(e.target.value); setResult(null); }}>
                <option value="">{t("select")}</option>
                {options}
              </select>
            </label>
            {next !== null && (
              <button type="button" className="mr-3 underline" onClick={() => void load(next)}>
                {t("more")}
              </button>
            )}
            <button type="submit" className="underline" disabled={max < 0 || !target || byteOffset === ""}>
              {t("check")}
            </button>
          </fieldset>
        </form>
      )}
      {result && (
        <div aria-live="polite">
          <p>{t("coverage", { observed: result.observed_members, total: result.total_members })}</p>
          <ul className="space-y-1">
            {result.members.map((member) => (
              <li key={member.dump_index}>
                <p className="truncate font-medium" title={member.source.dump_path}>
                  {baseName(member.source.dump_path)}
                </p>
                <p>
                  {t(`status.${member.status}`)}
                  {member.target_offset !== null && ` (+0x${member.target_offset.toString(16)})`}
                </p>
                <div className="flex flex-wrap gap-x-3">
                  <JumpButton location={member.source} label={t("jumpField")} />
                  <JumpButton location={member.expected_target} label={t("jumpTarget")} />
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

export function ConsensusReferenceCheck() {
  const consensusId = useConsensusStore((s) => s.consensusId);
  const enabled = useConsensusStore((s) => s.propagationEnabled);
  const paths = useConsensusStore((s) => s.builtFrom);
  return enabled && consensusId
    ? <ReferenceForm key={consensusId} consensusId={consensusId} paths={paths} />
    : null;
}
