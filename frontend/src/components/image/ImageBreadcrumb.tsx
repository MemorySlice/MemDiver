import { useTranslation } from "react-i18next";

import type { WorkspaceMemoryContext } from "@/components/layout/workspace-context";
import { useImageStore } from "@/stores/image-store";
import { baseName } from "@/utils/path";
import { navigateToImageView, openSubViewEntries, subViewLabel } from "./image-navigation";

const segmentClass = "rounded px-1.5 py-0.5 md-text-accent hover:bg-[var(--md-bg-hover)]";
const currentClass = "px-1.5 py-0.5 font-semibold";

type BreadcrumbContext = Pick<WorkspaceMemoryContext, "imagePath" | "activePath" | "kind" | "subView">;

/**
 * Where the user is inside an image session, with a way back:
 * `<image> › Kernel view | Physical view › PID N comm`, plus a switcher between
 * the process views opened from this image. Replaces the dump bar in an image session.
 */
export function ImageBreadcrumb({ context, onShowImage }: { context: BreadcrumbContext; onShowImage: () => void }) {
  const { t } = useTranslation("image");
  const { imagePath, subView } = context;
  return (
    <nav aria-label={t("subView.breadcrumb")} data-testid="image-breadcrumb"
      className="flex min-w-0 flex-wrap items-center gap-1 border-b border-[var(--md-border)] px-3 py-1.5 text-xs md-bg-secondary">
      <button type="button" className={segmentClass} onClick={onShowImage} title={imagePath}
        data-testid="breadcrumb-image">{baseName(imagePath) || t("subView.image")}</button>
      <Separator />
      <WholeImageSegments context={context} />
      {subView && <>
        <Separator />
        <span aria-current="page" className={currentClass} data-testid="breadcrumb-process">{subViewLabel(t, subView)}</span>
      </>}
      <SubViewSwitcher activePath={context.activePath} />
    </nav>
  );
}

function Separator() {
  return <span aria-hidden="true" className="md-text-muted">›</span>;
}

/** "Kernel view | Physical view": the current one marked, the other a back action when it exists. */
function WholeImageSegments({ context }: { context: BreadcrumbContext }) {
  const { t } = useTranslation("image");
  const kernelViewPath = useImageStore((s) => s.kernelViewPath);
  const physicalViewPath = useImageStore((s) => s.physicalViewPath);
  const { kind, subView, activePath } = context;
  const imageOnlySource = useImageStore((s) => s.physicalViewSources[activePath]);
  const imageOnlyPhysical = useImageStore((s) => s.physicalViewSources[physicalViewPath] === activePath ? physicalViewPath : "");
  const kernelTarget = subView ? subView.sourceView || kernelViewPath : kernelViewPath;
  const onKernel = !subView && kind === "kernel";
  const onPhysical = !subView && kind === "physical";
  const showPhysical = !subView && (onPhysical || physicalViewPath !== "");
  if (!subView && (kind === "image" || imageOnlySource)) {
    const physicalTarget = imageOnlySource ? activePath : imageOnlyPhysical;
    return <>
      <ViewSegment label={t("subView.imageView")} current={!imageOnlySource} target={imageOnlySource || activePath}
        testId="breadcrumb-image-view" />
      {physicalTarget && <>
        <span aria-hidden="true" className="md-text-muted">|</span>
        <ViewSegment label={t("subView.physicalView")} current={Boolean(imageOnlySource)} target={physicalTarget}
          testId="breadcrumb-physical" />
      </>}
    </>;
  }
  return <>
    <ViewSegment label={t("subView.kernelView")} current={onKernel} target={onKernel ? activePath : kernelTarget}
      testId="breadcrumb-kernel" />
    {showPhysical && <>
      <span aria-hidden="true" className="md-text-muted">|</span>
      <ViewSegment label={t("subView.physicalView")} current={onPhysical}
        target={onPhysical ? activePath : physicalViewPath} testId="breadcrumb-physical" />
    </>}
  </>;
}

function ViewSegment({ label, current, target, testId }: {
  label: string; current: boolean; target: string; testId: string;
}) {
  if (current) return <span aria-current="page" className={currentClass} data-testid={testId}>{label}</span>;
  if (!target) return <span className="px-1.5 py-0.5 md-text-muted" data-testid={testId}>{label}</span>;
  return <button type="button" className={segmentClass} data-testid={testId} title={target}
    onClick={() => void navigateToImageView(target)}>{label}</button>;
}

/** Jump between the process views opened from this image. */
function SubViewSwitcher({ activePath }: { activePath: string }) {
  const { t } = useTranslation("image");
  const subViews = useImageStore((s) => s.imageSubViews);
  const entries = openSubViewEntries(subViews);
  if (entries.length === 0) return null;
  const value = subViews[activePath] ? activePath : "";
  return (
    <select aria-label={t("subView.switch")} value={value} data-testid="breadcrumb-switcher"
      onChange={(event) => void navigateToImageView(event.target.value)}
      className="ml-auto rounded border border-[var(--md-border)] md-bg-secondary px-1.5 py-0.5">
      {value === "" && <option value="" disabled>{t("subView.switchPlaceholder", { count: entries.length })}</option>}
      {entries.map(([path, subView]) => <option key={path} value={path}>{subViewLabel(t, subView)}</option>)}
    </select>
  );
}
