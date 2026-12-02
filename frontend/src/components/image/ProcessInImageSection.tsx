import type { TFunction } from "i18next";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { postJson, readableFailure } from "@/api/client";
import type { ImageJobTicket, TranslateReason, TranslateResult } from "@/api/image";
import { useActiveDump } from "@/hooks/useActiveDump";
import { useImageViewFacts, viewFactsOf } from "@/hooks/useImageViewFacts";
import { useImageStore, type ImageSubView } from "@/stores/image-store";
import { baseName } from "@/utils/path";
import { JobStatus } from "./JobStatus";
import { openRamMapHex } from "./ram-map-navigation";
import { useCursorViewRange, useViewRangeTranslation, type TranslationState, type ViewRange } from "./useCursorTranslation";
import { useImageJob } from "./useImageJob";
import { useRamMapStatus } from "./useRamMapStatus";

const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

/**
 * The detail-panel section of a process sub-view: which process of which image this
 * is, and where the byte under the hex cursor lives in the image (VA → PA → image
 * file offset), with jumps to the physical view and the RAM Map.
 */
export function ProcessInImageSection({ subView }: { subView: ImageSubView }) {
  const { t } = useTranslation("image");
  const viewPath = useActiveDump()?.path ?? "";
  const storedKernelView = useImageStore((s) => s.kernelViewPath);
  const kernelView = subView.sourceView || storedKernelView;
  const range = useCursorViewRange();
  const translation = useViewRangeTranslation(viewPath, range);
  const result = translation.status === "ready" ? translation.result : null;
  return (
    <section aria-label={t("subView.section")} data-testid="process-in-image"
      className="border-b border-[var(--md-border)] p-3 text-xs space-y-2">
      <h3 className="font-semibold uppercase tracking-wide md-text-secondary">{t("subView.section")}</h3>
      <ProcessFacts subView={subView} kernelView={kernelView} />
      <CursorTranslation range={range} translation={translation} />
      <PhysicalActions kernelView={kernelView || viewPath} result={result} />
    </section>
  );
}

/** One label/value row; `text` values (sentences) wrap at words, addresses anywhere. */
function Fact({ label, value, title, testId, text = false }: {
  label: string; value: string; title?: string; testId?: string; text?: boolean;
}) {
  return (
    <div className="flex gap-2">
      <dt className="w-28 shrink-0 md-text-secondary">{label}</dt>
      <dd className={text ? "break-words" : "font-mono break-all"} title={title} data-testid={testId}>{value}</dd>
    </div>
  );
}

function ProcessFacts({ subView, kernelView }: { subView: ImageSubView; kernelView: string }) {
  const { t } = useTranslation("image");
  const imagePath = useImageStore((s) => s.imagePath);
  const profile = viewFactsOf(useImageViewFacts(kernelView))?.profile ?? null;
  return (
    <dl className="space-y-1">
      <Fact label={t("subView.pid")} value={String(subView.pid)} />
      <Fact label={t("subView.comm")} value={subView.comm || "—"} />
      <Fact label={t("subView.image")} value={baseName(imagePath) || "—"} title={imagePath} />
      <Fact label={t("subView.profile")} text value={profile
        ? t("profile.inUse", { name: profile.isf_name, origin: profile.origin }) : t("subView.noProfile")} />
    </dl>
  );
}

function CursorTranslation({ range, translation }: { range: ViewRange | null; translation: TranslationState }) {
  const { t } = useTranslation("image");
  if (!range) return <p className="md-text-muted" data-testid="translate-no-cursor">{t("subView.translate.noCursor")}</p>;
  if (translation.status === "error") return <p role="alert" data-testid="translate-error">{translation.error}</p>;
  if (translation.status !== "ready") return <p role="status" className="md-text-muted">{t("subView.translate.loading")}</p>;
  const { result } = translation;
  return (
    <div className="space-y-1" data-testid="translate-result">
      <dl className="space-y-1">
        <Fact label={t("subView.translate.va")} value={result.va} testId="translate-va" />
        <Fact label={t("subView.translate.pa")} value={result.pa ?? "—"} testId="translate-pa" />
        <Fact label={t("subView.translate.imageOffset")} value={result.image_offset ?? "—"} testId="translate-image-offset"
          title={t(`subView.translate.basis.${result.image_offset_basis}`)} />
        <Fact label={t("subView.translate.pageSize")}
          value={result.page_size === null ? "—" : t("subView.translate.bytes", { count: result.page_size })} />
        <Fact label={t("subView.translate.state")} text value={pageStateText(t, result)} testId="translate-state" />
      </dl>
      {range.capped && <p className="md-text-muted">{t("subView.translate.capped", { count: range.length })}</p>}
      {result.fragments.length > 1 && <FragmentList result={result} />}
    </div>
  );
}

/** Present and captured, or why the first byte has no captured physical page. */
function pageStateText(t: TFunction<"image">, result: TranslateResult): string {
  if (result.present && result.captured) return t("subView.translate.captured");
  if (result.present) return t("subView.translate.notCaptured");
  const reason: TranslateReason | undefined = result.fragments[0]?.reason ?? result.unmapped[0]?.reason;
  return reason ? t(`subView.translate.reason.${reason}`) : t("subView.translate.notPresent");
}

/** A selection crossing pages: one line per page-bounded piece. */
function FragmentList({ result }: { result: TranslateResult }) {
  const { t } = useTranslation("image");
  return (
    <details>
      <summary className="cursor-pointer md-text-secondary">
        {t("subView.translate.fragments", { count: result.fragments.length })}</summary>
      <ul className="font-mono space-y-0.5" data-testid="translate-fragments">
        {result.fragments.map((fragment) => (
          <li key={fragment.va}>{t("subView.translate.fragment", {
            va: fragment.va, pa: fragment.pa ?? "—", size: fragment.size })}</li>
        ))}
      </ul>
    </details>
  );
}

/** `kernelView` is the image view the RAM Map and the physical jump are resolved from. */
function PhysicalActions({ kernelView, result }: { kernelView: string; result: TranslateResult | null }) {
  const { t } = useTranslation("image");
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState("");
  const physical = result?.present && result.captured ? result.pa : null;
  const openPhysical = async () => {
    if (!physical) return;
    setOpening(true);
    setError("");
    try {
      await openRamMapHex(kernelView, physical, Math.max(1, result?.fragments[0]?.size ?? 1));
    } catch (err) {
      setError(readableFailure(err));
    } finally {
      setOpening(false);
    }
  };
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap gap-2">
        <button type="button" className={buttonClass} disabled={!physical || opening}
          data-testid="open-physical-here" onClick={() => void openPhysical()}>{t("subView.openPhysicalHere")}</button>
        <RamMapAction kernelView={kernelView} physical={physical} />
      </div>
      {error && <p role="alert">{error}</p>}
    </div>
  );
}

/** "Show in RAM Map" once the kernel view's mapping index exists, else "Build RAM map". */
function RamMapAction({ kernelView, physical }: { kernelView: string; physical: string | null }) {
  const { t } = useTranslation("image");
  const job = useImageJob<{ ready: boolean }>();
  const status = useRamMapStatus(kernelView, job.state.result);
  if (!status) return null;
  if (status.ready) {
    return <button type="button" className={buttonClass} disabled={!physical} data-testid="show-in-ram-map"
      onClick={() => physical && useImageStore.getState().requestRamMap(kernelView, physical)}>
      {t("subView.showInRamMap")}</button>;
  }
  if (!status.profiled) return null;
  return <>
    <button type="button" className={buttonClass} disabled={job.state.status === "running"} data-testid="build-ram-map"
      onClick={() => void job.start(() => postJson<ImageJobTicket>("/api/image/ram-map/build", { view_path: kernelView }))}>
      {t("subView.buildRamMap")}</button>
    <JobStatus state={job.state} label={t("ramMap.index.building")} testId="sub-view-ram-map-build"
      onCancel={() => void job.cancel()} />
  </>;
}
