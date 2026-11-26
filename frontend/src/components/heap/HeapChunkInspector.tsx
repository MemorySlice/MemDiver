import { heapClassLabel, heapUnit } from "@/components/heap/heap-vocabulary";
/**
 * Details of the chunk selected in the heap panel: the common header fields,
 * then the allocator's own (`extra`) fields — ptmalloc prev_size/flags,
 * scudo class_id/state/checksum, mallocng slot_idx/meta_va, …, with any other
 * key listed generically.
 */

import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useShallow } from "zustand/react/shallow";

import { useHeapFreeListData } from "@/hooks/useHeapData";
import { selectHeapDump, useHeapStore } from "@/stores/heap-store";
import {
  chunkAllocator, decodeChunkFlags, extraValueLabelKey, fieldLabelKeys, orderedExtraFields,
} from "./chunk-fields";
import { confidencePercent, formatAddress, formatFieldValue, formatFlags } from "./heap-format";
import { jumpHexToVa, jumpHexToViewOffset } from "./heap-navigation";

interface Props {
  dumpPath: string;
}

export function HeapChunkInspector({ dumpPath }: Props) {
  const { t } = useTranslation("heap");
  const { chunk, allocator, freeLists } = useHeapStore(
    useShallow((s) => {
      const e = selectHeapDump(dumpPath)(s);
      return { chunk: e.selectedChunk, freeLists: e.freeLists, allocator: e.summary?.allocator ?? e.detection?.best ?? null };
    }),
  );

  const [failedJump, setFailedJump] = useState<number | null>(null);
  const hasLink = allocator === "ptmalloc2" && chunk?.state === "cached" && typeof chunk.extra.fd === "number";
  useHeapFreeListData(hasLink ? dumpPath : "");

  if (!chunk) {
    return <p className="p-2 text-xs md-text-muted" data-testid="heap-inspector-empty">{t("vocabulary.select")}</p>;
  }

  const linked = hasLink ? freeLists?.lists.find((list) => list.decoded && !list.corrupt && !list.cycle
    && list.chunk_vas.includes(chunk.va)) : undefined;
  const next = linked?.chunk_vas[linked.chunk_vas.indexOf(chunk.va) + 1];

  const owner = chunkAllocator(allocator, chunk);
  const unit = heapUnit(owner, chunk);
  const flags = formatFlags(decodeChunkFlags(owner, chunk.flags));
  const extra = orderedExtraFields(allocator, chunk);
  const extraValue = (key: string, value: unknown) => {
    const labelKey = extraValueLabelKey(owner, key, value);
    return labelKey ? t(labelKey) : formatFieldValue(key, value);
  };
  const row = (label: string, value: string, testId?: string) => (
    <>
      <dt className="md-text-muted">{label}</dt>
      <dd className="font-mono break-all" data-testid={testId}>{value}</dd>
    </>
  );

  return (
    <div className="p-2 text-xs space-y-2" data-testid="heap-inspector">
      <h4 className="font-semibold md-text-secondary">{t("vocabulary.inspector", { unit: t(`vocabulary.units.${unit}.title`) })}</h4>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
        {row(t("chunks.columns.va"), formatAddress(chunk.va), "heap-inspector-va")}
        {row(t("chunks.columns.offset"), formatAddress(chunk.view_offset))}
        {row(t("chunks.columns.size"), chunk.size.toLocaleString())}
        {row(t("chunks.columns.state"), t(`states.${chunk.state}`))}
        {row(t("inspector.headerLength"), String(chunk.header_len))}
        {row(
          t("inspector.userRange"),
          `${formatAddress(chunk.user_va)} +${chunk.user_len.toLocaleString()}`,
        )}
        {flags && row(t("inspector.flags"), flags, "heap-inspector-flags")}
        {chunk.bin !== null && chunk.bin !== "" && row(t(heapClassLabel(owner)), String(chunk.bin))}
        {row(t("chunks.columns.confidence"), `${confidencePercent(chunk.confidence)}%`)}
      </dl>
      {extra.length > 0 && (
        <section>
          <h5 className="font-semibold md-text-muted mb-0.5">{t("inspector.extra")}</h5>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5" data-testid="heap-inspector-extra">
            {extra.map(([key, value]) => (
              <div key={key} className="contents" data-field={key}>
                <dt className="font-mono md-text-muted">{t(fieldLabelKeys(owner, key), { defaultValue: key })}</dt>
                <dd className="font-mono break-all">{extraValue(key, value)}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}
      {next !== undefined && (
        <section className="rounded border border-[var(--md-border)] p-2">
          <h5 className="font-semibold">{t("inspector.decodedLink")}</h5>
          <p className="font-mono break-all">{formatFieldValue("fd", chunk.extra.fd)} → {formatAddress(next)}</p>
          <button type="button" className="md-text-accent hover:underline" onClick={() => {
            setFailedJump(null);
            void jumpHexToVa(dumpPath, next).then((ok) => { if (!ok) setFailedJump(next); })
              .catch(() => setFailedJump(next));
          }}>{t("inspector.nextInList")}</button>
          {failedJump === next && <p role="status" className="md-text-warning">{t("overview.regionUnmapped")}</p>}
        </section>
      )}
      {chunk.view_offset !== null && (
        <button
          type="button"
          onClick={() => jumpHexToViewOffset(chunk.view_offset)}
          className="px-1.5 py-0.5 rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)]"
        >
          {t("vocabulary.jump")}
        </button>
      )}
    </div>
  );
}
