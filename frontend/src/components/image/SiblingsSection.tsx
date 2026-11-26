import { useTranslation } from "react-i18next";

import { startSiblingsJob, type SiblingsResult } from "@/api/image-siblings";
import { useImageStore } from "@/stores/image-store";
import { JobStatus } from "./JobStatus";
import { SiblingGroupCard } from "./SiblingGroupCard";
import { useImageJob } from "./useImageJob";

const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

/** A group of one process is not a sibling group; hide the single-member noise. */
const MIN_SIBLINGS = 2;

/**
 * Sibling groups of the image: instances of one binary that can stand in for N captures.
 * Walking every member's page tables is expensive, so nothing runs until "Find siblings".
 */
export function SiblingsSection({ onFound }: { onFound?: (result: SiblingsResult) => void }) {
  const { t } = useTranslation("image");
  const imagePath = useImageStore((s) => s.imagePath).trim();
  const isfPath = useImageStore((s) => s.isfPath);
  const caseDir = useImageStore((s) => s.caseDir);
  const job = useImageJob<SiblingsResult>(onFound);
  const result = job.state.result;
  const find = () => void job.start(() => startSiblingsJob({
    image_path: imagePath, isf: isfPath || undefined, case_dir: caseDir.trim(), open_views: true,
    min_members: MIN_SIBLINGS,
  }));
  return (
    <div className="space-y-2" data-testid="siblings-section">
      <h4 className="font-semibold md-text-secondary">{t("siblings.title")}</h4>
      <p className="md-text-muted">{t("siblings.hint")}</p>
      <button className={buttonClass} data-testid="siblings-find"
        disabled={!imagePath || job.state.status === "running"} onClick={find}>{t("siblings.find")}</button>
      <JobStatus state={job.state} label={t("siblings.running")} testId="siblings-progress"
        onCancel={() => void job.cancel()} />
      {result && result.groups.length === 0 &&
        <p className="md-text-muted" data-testid="siblings-empty">{t("siblings.none")}</p>}
      {result?.groups.map((g, i) => (
        <SiblingGroupCard key={`${g.identity}-${g.family_root ?? i}`} group={g} index={i}
          imagePath={imagePath} isf={isfPath} caseDir={caseDir} />
      ))}
    </div>
  );
}
