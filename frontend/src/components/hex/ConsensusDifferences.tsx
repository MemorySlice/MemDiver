import { CopyFindingReference } from "@/components/finding-reference/FindingReferenceControls";
import { useState } from "react";
import { useKeyFinderStore } from "@/stores/keyfinder-store";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";

import { useImageViewFacts } from "@/hooks/useImageViewFacts";
import { useHexStore } from "@/stores/hex-store";
import { useMultiHexStore } from "@/stores/multi-hex-store";
import { liveRequestKey, useVarianceRegionsStore } from "@/stores/variance-regions-store";
import { byteToHex } from "@/utils/hex-codec";
import { VARIANCE_META, varianceCategoryForCode, type VarianceCategory } from "@/utils/variance-classes";

export type Difference = { offset: number; length: number; category: VarianceCategory | "not_in_dump" };

type EvidenceDump = { path: string; name: string };

function SelectedDifference({ run, anchorPath, dumps, label }: {
  run?: Difference;
  anchorPath: string;
  dumps: EvidenceDump[];
  label: (category: Difference["category"]) => string;
}) {
  const { t } = useTranslation("hex");
  const [copyStatus, setCopyStatus] = useState("");
  const { category, minLength, maxLength, sort, requestKey, active } = useVarianceRegionsStore(useShallow((state) => ({
    category: state.category, minLength: state.minLength, maxLength: state.maxLength, sort: state.sort,
    requestKey: state.requestKey, active: state.regions[state.activeIndex],
  })));
  const cursor = useHexStore((state) => state.cursorOffset);
  const region = category && requestKey === liveRequestKey(category, minLength, maxLength, sort) &&
    active?.anchor_contiguous && cursor !== null && active.anchor_offset <= cursor && cursor < active.anchor_offset_end
    ? active : undefined;
  const va = region && region.anchor_va >= 0 ? region.anchor_va : undefined;
  const preview = useImageViewFacts(va !== undefined ? anchorPath : "");
  const mapping = region && va !== undefined && preview.status === "ready"
    ? preview.preview.regions.find((entry) => entry.base_addr <= va && va - entry.base_addr + region.length <= entry.size)
    : undefined;
  const mappingName = mapping?.name || mapping?.module_path;
  const offset = region?.anchor_offset ?? run?.offset;
  const length = region?.length ?? run?.length;
  if (offset === undefined || length === undefined || length <= 0) return null;

  const store = useMultiHexStore.getState();
  const classification = region?.classification ?? run?.category ?? varianceCategoryForCode(store.getClassAt(offset) ?? -1) ?? "differs";
  const start = va !== undefined ? va : offset;
  const hex = (value: number) => value.toString(16);
  const sampleLength = Math.min(length, 8);
  const present = (path: string, count: number) => Array.from({ length: count }, (_, index) => offset + index)
    .every((at) => store.isPresentAt(path, at));
  const covered = dumps.filter(({ path }) => present(path, sampleLength)).length;
  const range = va !== undefined
    ? t("consensusDetail.virtualRange", { start: hex(start), end: hex(start + length - 1) })
    : t("consensusDetail.offsetRange", { start: hex(start), end: hex(start + length - 1) });
  const coverage = `${covered}/${dumps.length} dumps supplied every byte in the displayed sample.`;
  const unavailable = classification !== "key_candidate" ? "Select a key-candidate span to verify."
    : !region ? "Select a current, contiguous region to verify."
      : anchorPath !== useHexStore.getState().dumpPath ? "The selected source is no longer active."
        : ![16, 24, 32, 48].includes(length) ? "The selected span has an unsupported verification length."
          : !present(anchorPath, length) ? "Some bytes in the selected span are unavailable." : "";
  const canVerify = unavailable === "";
  const copySummary = async () => {
    const facts = [label(classification), anchorPath, mappingName, range,
      region && Number.isFinite(region.mean_variance) ? `Mean variance ${region.mean_variance}` : null, coverage];
    try {
      await navigator.clipboard.writeText(facts.filter(Boolean).join("\n"));
      setCopyStatus("Evidence summary copied.");
    } catch {
      setCopyStatus("Could not copy the evidence summary.");
    }
  };

  return <section aria-label={t("consensusDetail.selection")} className="max-h-52 shrink-0 overflow-auto border-t border-[var(--md-border)] p-2">
    <div className="space-y-2 rounded-lg border border-[var(--md-border)] px-3 py-2">
      <h4 className="font-semibold">{label(classification)} · {length} B</h4>
      {mappingName && <p className="break-all font-mono">{mappingName}</p>}
      <p className="font-mono">{range}</p>
      {classification === "key_candidate" && <p>Consensus classified this span by cross-dump variance. Oracle verification can test the candidate.</p>}
      <p>{coverage}</p>
      <div className="flex flex-wrap gap-2">
        <button type="button" className="rounded border px-2 py-1" disabled={!canVerify} onClick={() => {
          const hexStore = useHexStore.getState();
          if (!canVerify || hexStore.dumpPath !== anchorPath) return;
          hexStore.selectRange(offset, offset + length - 1);
          useKeyFinderStore.getState().requestVerifyTab();
        }}>Verify with an oracle…</button>
        {region && anchorPath && <CopyFindingReference getLocation={() => {
          const hex = useHexStore.getState();
          if (hex.dumpPath !== anchorPath) throw new Error("The selected source is no longer active.");
          return { path: anchorPath, view: hex.viewMode, offset, length };
        }} />}
        <button type="button" className="rounded border px-2 py-1" onClick={() => void copySummary()}>Copy evidence summary</button>
      </div>
      {!canVerify && <p className="md-text-secondary">{unavailable}</p>}
      {copyStatus && <p role="status">{copyStatus}</p>}
      {region && Number.isFinite(region.mean_variance) &&
        <p className="md-text-secondary">{t("consensusDetail.meanVariance", { value: region.mean_variance.toLocaleString() })}</p>}
      <div className="space-y-1">
        <p className="md-text-secondary">{t("consensusDetail.sample", { count: sampleLength })}</p>
        <ul>
          {dumps.map(({ path, name }, index) => <li key={path} className="flex flex-wrap items-baseline gap-x-2">
            <span title={path} className="min-w-0 break-all font-semibold">
              {dumps.some((other) => other.path !== path && other.name === name)
                ? `${String.fromCharCode(65 + index)} · ${path.split(/[\\/]/).filter(Boolean).slice(-2).join("/")}`
                : name}
            </span>
            <span className="font-mono">{Array.from({ length: sampleLength }, (_, index) => {
              const at = offset + index;
              const value = store.isPresentAt(path, at) ? store.getByteAt(path, at) : undefined;
              return value === undefined ? "··" : byteToHex(value);
            }).join(" ")}</span>
          </li>)}
        </ul>
      </div>
    </div>
  </section>;
}

export function ConsensusDifferences({ differences, first, end, selected, onJump, anchorPath, dumps, docked = false }: {
  differences: Difference[];
  anchorPath: string;
  dumps: EvidenceDump[];
  docked?: boolean;
  first: number;
  end: number;
  selected: number | null;
  onJump: (offset: number) => void;
}) {
  const { t } = useTranslation("hex");
  if (end <= first) return null;
  const label = (category: Difference["category"]) => category === "not_in_dump"
    ? t("consensusDetail.absent") : t(VARIANCE_META[category].labelKey);
  const color = (category: Difference["category"]) => category === "not_in_dump"
    ? "var(--md-hl-kind-7)" : VARIANCE_META[category].colorVar;
  const selectedRun = differences.find(({ offset, length }) => selected !== null && offset <= selected && selected < offset + length);
  return (
    <aside className={docked
      ? "flex max-h-96 min-h-0 flex-col border-b border-[var(--md-border)] text-xs md-bg-secondary"
      : "hidden min-h-0 w-60 shrink-0 flex-col border-l border-[var(--md-border)] text-xs md-bg-secondary xl:flex 2xl:w-72"} aria-label={t("consensusDetail.differences")}>
      <div className="space-y-2 border-b border-[var(--md-border)] px-3 py-2">
        <h3 className="font-semibold uppercase tracking-wide md-text-secondary">{t("consensusDetail.differences")}</h3>
        {differences.length > 0 && <div className="h-3 relative rounded md-bg-tertiary" aria-hidden="true">
          {differences.map(({ offset, length, category }) => (
            <button type="button" tabIndex={-1} key={offset} className="absolute top-0 h-full min-w-px"
              onClick={() => onJump(offset)}
              title={`${label(category)} · +${offset.toString(16)}`}
              style={{ backgroundColor: color(category),
                left: `${(offset - first) / (end - first) * 100}%`, width: `${length / (end - first) * 100}%` }} />
          ))}
        </div>}
      </div>
      <div className="min-h-0 max-h-44 flex-1 space-y-1 overflow-auto p-2">
        {differences.length ? differences.map(({ offset, length, category }) => (
          <button type="button" key={offset} aria-current={selectedRun?.offset === offset ? "location" : undefined}
            className="flex w-full items-center gap-2 rounded-md border border-[var(--md-border)] px-2 py-1.5 text-left hover:bg-[var(--md-bg-hover)] aria-current:bg-[var(--md-bg-selected)]"
            onClick={() => onJump(offset)}>
            <span aria-hidden="true" className="size-2 shrink-0 rounded-sm" style={{ backgroundColor: color(category) }} />
            <span className="font-mono">+{offset.toString(16)}</span>
            <span className="flex-1">{label(category)}</span>
            <span className="md-text-muted">{length} B</span>
          </button>
        )) : <p className="p-2 md-text-muted">{t("consensusDetail.empty")}</p>}
      </div>
      <SelectedDifference key={`${anchorPath}:${selected ?? ""}`} run={selectedRun} anchorPath={anchorPath} dumps={dumps} label={label} />
    </aside>
  );
}
