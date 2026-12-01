import { Fragment, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { useTranslation } from "react-i18next";

import { getHuntSignaturePreview, matchHuntSignature, type HuntSignatureMatches, type HuntSignaturePreview } from "@/api/pipeline";
import { readableFailure } from "@/api/client";
import { useSliderCommit } from "@/hooks/useSliderCommit";
import { baseName } from "@/utils/path";
import { downloadTextFile } from "@/utils/download";
import { usePipelineStore } from "@/stores/pipeline-store";

const views = ["pattern", "reference", "variance"] as const;
const colors = {
  anchor: "border-[var(--md-accent-blue)] md-text-accent",
  wildcard: "border-[var(--md-accent-orange)] md-text-warning",
  masked: "border-[var(--md-accent-red)] md-text-primary",
};

export function SignaturePreview({ enabled }: { enabled: boolean }) {
  const { t } = useTranslation("pipeline");
  const taskId = usePipelineStore((state) => state.taskId);
  const hit = usePipelineStore((state) => state.hits[state.selectedHit]);
  const revision = usePipelineStore((state) => state.convergenceHistory.length);
  const committedThreshold = usePipelineStore((state) => state.signatureThreshold);
  const setThreshold = usePipelineStore((state) => state.setSignatureThreshold);
  // The slider moves on local state; the persisted store is written once per
  // gesture and the preview is fetched once the value rests.
  const slider = useSliderCommit(committedThreshold, setThreshold, 160);
  const threshold = slider.value;
  const requestThreshold = slider.settled;
  const [mode, setMode] = useState<(typeof views)[number]>("pattern");
  const [active, setActive] = useState(0);
  const buttons = useRef<(HTMLButtonElement | null)[]>([]);
  const requestKey = taskId && hit ? `${taskId}:${hit.offset}:${hit.size}:${requestThreshold}:${revision}` : null;
  const [matching, setMatching] = useState(false);
  const [matches, setMatches] = useState<{ key: string; result?: HuntSignatureMatches; error?: string }>();
  const [result, setResult] = useState<{ key: string; preview?: HuntSignaturePreview; error?: string }>();

  useEffect(() => {
    if (!enabled || !requestKey || !taskId || !hit) return;
    const controller = new AbortController();
    void getHuntSignaturePreview(taskId, hit.offset, hit.size, requestThreshold, controller.signal)
      .then((preview) => setResult({ key: requestKey, preview }))
      .catch((error) => {
        if (!controller.signal.aborted) setResult({ key: requestKey, error: readableFailure(error) });
      });
    return () => controller.abort();
  }, [enabled, hit, requestKey, requestThreshold, taskId]);

  if (!taskId || !hit) return <p className="text-sm md-text-secondary">{t("signature.selectFinding")}</p>;
  const current = result?.key === requestKey ? result : null;
  const preview = current?.preview;
  const currentMatches = matches?.key === requestKey ? matches : null;
  const testPattern = async () => {
    if (!preview || preview.blocked.length || !requestKey || threshold !== requestThreshold) return;
    setMatching(true);
    try {
      const result = await matchHuntSignature(taskId, hit.offset, hit.size, threshold);
      setMatches({ key: requestKey, result });
    } catch (error) {
      setMatches({ key: requestKey, error: readableFailure(error) });
    } finally {
      setMatching(false);
    }
  };
  const exportPattern = () => {
    if (!preview || preview.blocked.length || threshold !== requestThreshold) return;
    const pattern = preview.cells.map((cell, index) => {
      const offset = preview.start + index;
      const findingByte = offset >= hit.offset && offset < hit.offset + hit.size;
      return !findingByte && cell.type === "anchor" && /^[\da-f]{2}$/i.test(cell.reference ?? "")
        ? cell.reference : "??";
    }).join(" ");
    downloadTextFile(pattern + "\n", "signature-pattern.txt", "text/plain;charset=utf-8");
  };
  const focus = (index: number) => {
    const next = Math.max(0, Math.min((preview?.cells.length ?? 1) - 1, index));
    setActive(next);
    buttons.current[next]?.focus();
  };
  const navigation = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const positions: Record<string, number> = {
      ArrowLeft: index - 1, ArrowRight: index + 1, ArrowUp: index - 16, ArrowDown: index + 16,
      Home: 0, End: (preview?.cells.length ?? 1) - 1,
    };
    const next = positions[event.key];
    if (next === undefined) return;
    event.preventDefault();
    focus(next);
  };

  return <div className="md-panel mb-3 space-y-3 rounded-lg p-3 text-sm">
    <div className="flex flex-wrap justify-between gap-2">
      <nav aria-label={t("signature.views")} className="flex flex-wrap gap-1">
        {views.map((view) => <button key={view} type="button" aria-pressed={mode === view}
          className="rounded border border-[var(--md-border)] px-2 py-1 aria-pressed:bg-[var(--md-bg-hover)]"
          onClick={() => setMode(view)}>{t(`signature.${view}`)}</button>)}
      </nav>
      <label className="flex items-center gap-2">
        {t("signature.threshold")}
        <input type="range" min={0} max={16256} step={1} value={threshold}
          onChange={(event) => slider.change(Number(event.target.value))}
          onPointerUp={slider.end} onKeyUp={slider.end} onBlur={slider.end} />
        <output className="font-mono">{threshold}</output>
      </label>
    </div>
    {current?.error && <p role="alert" className="md-text-error">{current.error}</p>}
    {!current && <p role="status">{t("signature.loading")}</p>}
    {preview && <>
      <div className="flex flex-wrap gap-2">
        {(["anchor", "wildcard", "masked"] as const).map((type) =>
          <span key={type} className={`rounded border px-2 py-0.5 ${colors[type]}`}>{t(`signature.${type}`)}</span>)}
      </div>
      <div className="overflow-x-auto">
        <div role="group" aria-label={t("signature.bytes")} className="grid grid-cols-[4rem_repeat(16,minmax(1.9rem,1fr))] gap-px font-mono">
          {preview.cells.map((cell, index) => {
            const value = cell.type === "masked" ? "••"
              : mode === "variance" ? Math.round(cell.variance ?? 0)
              : mode === "pattern" && cell.type === "wildcard" ? "??" : cell.reference;
            const relative = preview.start + index - hit.offset;
            const coordinate = `${relative < 0 ? "-" : "+"}0x${Math.abs(relative).toString(16)}`;
            return <Fragment key={index}>
              {index % 16 === 0 && <span className="self-center text-right pe-2 text-xs md-text-secondary">{coordinate}</span>}
              <button ref={(node) => { buttons.current[index] = node; }} type="button"
              tabIndex={index === Math.min(active, preview.cells.length - 1) ? 0 : -1}
              onFocus={() => setActive(index)} onKeyDown={(event) => navigation(event, index)}
              aria-label={t("signature.byte", { offset: `0x${(preview.start + index).toString(16)}`, kind: t(`signature.${cell.type}`), value })}
              className={`rounded border px-px py-1 text-xs ${colors[cell.type]}`}>{value}</button>
            </Fragment>;
          })}
        </div>
      </div>
      <div className="flex flex-wrap gap-1" aria-label={t("signature.fields")}>
        {preview.cells.map((cell, index) => {
          if (index > 0 && preview.cells[index - 1].type === cell.type) return null;
          return <button key={index} type="button" onClick={() => focus(index)}
            className="rounded border border-[var(--md-border)] px-2 py-0.5 text-xs">
            {t(`signature.${cell.type}`)} +{index}
          </button>;
        })}
      </div>
      <div role="status">
        <p>{t("signature.summary", { anchors: preview.anchors, count: preview.num_dumps })}</p>
        {preview.blocked.length > 0 && <ul className="mt-2 rounded border border-[var(--md-accent-orange)] p-2 md-text-warning">
          {preview.blocked.map((reason) => <li key={reason}>{t(`signature.blocked.${reason}`)}</li>)}
        </ul>}
      </div>
      <button type="button" className="rounded border border-[var(--md-border)] px-2 py-1 disabled:opacity-50"
        disabled={matching || threshold !== requestThreshold || preview.blocked.length > 0}
        onClick={() => void testPattern()}>{t(matching ? "signature.matching" : "signature.testPattern")}</button>
      <section className="rounded-lg border border-[var(--md-border)] p-3" aria-label={t("signature.exportTitle")}>
        <h3 className="font-semibold">{t("signature.exportTitle")}</h3>
        <p className="my-1 text-xs md-text-secondary">{t("signature.exportHint")}</p>
        <button type="button" className="rounded border border-[var(--md-border)] px-2 py-1 disabled:opacity-50"
          disabled={threshold !== requestThreshold || preview.blocked.length > 0}
          onClick={exportPattern}>{t("signature.exportPattern")}</button>
      </section>
      {currentMatches?.error && <p role="alert" className="md-text-error">{currentMatches.error}</p>}
      {currentMatches?.result && <ul className="max-h-48 space-y-1 overflow-y-auto" aria-label={t("signature.matches")}>
        {currentMatches.result.captures.map((capture) => <li key={capture.path} title={capture.path}>
          {baseName(capture.path)} · {t(`signature.matchStatus.${capture.status}`)} · {capture.matched}/{currentMatches.result!.anchors}
        </li>)}
      </ul>}
    </>}
  </div>;
}
