import { useState } from "react";
import { useTranslation } from "react-i18next";

import { Modal } from "@/components/common/Modal";
import { useAppStore } from "@/stores/app-store";
import type { SiblingDiffResult, SiblingGroup } from "@/api/image-siblings";
import { startSiblingDiffJob } from "@/api/image-siblings";
import { JobStatus } from "./JobStatus";
import { SiblingCandidateTable } from "./SiblingCandidateTable";
import { analysedMembers, canDiff, memberViewPaths, privatePct, shortBuildId } from "./sibling-format";
import { jumpToMemberVa, openGroupInWorkspace } from "./sibling-workspace";
import { useImageJob } from "./useImageJob";

const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

interface Props {
  group: SiblingGroup;
  index: number;
  imagePath: string;
  isf: string;
  caseDir: string;
}

/** One sibling group: its members, "Open group in workspace" and "Run sibling differential". */
export function SiblingGroupCard({ group, index, imagePath, isf, caseDir }: Props) {
  const { t } = useTranslation("image");
  const mode = useAppStore((state) => state.mode);
  const [pending, setPending] = useState<(() => void) | null>(null);
  const compare = (action: () => void) => {
    if (mode === "verification") setPending(() => action);
    else action();
  };
  const diffJob = useImageJob<SiblingDiffResult>();
  const views = memberViewPaths(group);
  const running = diffJob.state.status === "running";
  const build = shortBuildId(group.members[0]?.build_id);
  const runDiff = () => void diffJob.start(() => startSiblingDiffJob({
    image_path: imagePath, pids: group.analysis_pids, isf: isf || undefined, case_dir: caseDir.trim(),
  }));
  return (
    <section data-testid="sibling-group" data-group-index={index}
      className="rounded border border-[var(--md-border)] p-2 space-y-2">
      <header className="flex gap-2 flex-wrap items-baseline">
        <span className="font-semibold md-text-accent" data-testid="sibling-group-title">
          {group.members[0]?.comm ?? group.identity}</span>
        <span className="md-text-secondary" data-testid="sibling-shape">
          {t("siblings.shape", { shape: group.shape })}</span>
        <span className="md-text-muted font-mono" data-testid="sibling-build-id">
          {t("siblings.buildId", { id: build ?? t("siblings.unknown") })}</span>
      </header>
      <table className="w-full text-[11px] border-collapse" data-testid="sibling-members">
        <caption className="sr-only">{t("siblings.membersCaption")}</caption>
        <thead>
          <tr className="md-text-muted text-left border-b border-[var(--md-border)]">
            <th scope="col" className="py-1 pr-2 font-medium">{t("siblings.col.pid")}</th>
            <th scope="col" className="py-1 pr-2 font-medium">{t("siblings.col.comm")}</th>
            <th scope="col" className="py-1 pr-2 font-medium">{t("siblings.col.role")}</th>
            <th scope="col" className="py-1 font-medium text-right">{t("siblings.col.private")}</th>
          </tr>
        </thead>
        <tbody>
          {group.members.map((m) => {
            const pct = privatePct(m);
            return (
              <tr key={m.pid} data-testid="sibling-member" className={m.analysed ? "" : "md-text-muted"}>
                <td className="py-1 pr-2">{m.pid}</td>
                <td className="py-1 pr-2">{m.comm}</td>
                <td className="py-1 pr-2">{t(`siblings.role.${m.role}`, { defaultValue: m.role })}</td>
                <td className="py-1 text-right">{pct === null ? "—" : t("siblings.privatePct", { pct })}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <div className="flex gap-2 flex-wrap">
        <button className={buttonClass} data-testid="sibling-open-group"
          disabled={views.length < 2} title={views.length < 2 ? t("siblings.needTwo") : undefined}
          onClick={() => compare(() => void openGroupInWorkspace(views))}>{t("siblings.openGroup")}</button>
        <button className={buttonClass} data-testid="sibling-run-diff"
          disabled={!canDiff(group) || running} title={canDiff(group) ? undefined : t("siblings.needTwo")}
          onClick={() => compare(runDiff)}>{t("siblings.runDiff")}</button>
        {mode === "verification" && <span className="rounded border border-[var(--md-accent-purple)] px-1.5 py-0.5">{t("analysis:modeBanner.explorationName")}</span>}
        <span className="md-text-muted">{t("siblings.analysed", { n: analysedMembers(group).length })}</span>
      </div>
      {pending && <Modal title={t("siblings.switchTitle")} onClose={() => setPending(null)}
        footer={<>
          <button type="button" className={buttonClass} onClick={() => setPending(null)}>{t("common:cancel")}</button>
          <button type="button" className={buttonClass} onClick={() => {
            useAppStore.getState().setMode("exploration");
            setPending(null);
            pending();
          }}>{t("siblings.switchAndCompare")}</button>
        </>}>
        <p>{t("siblings.switchDescription")}</p>
      </Modal>}
      <JobStatus state={diffJob.state} label={t("siblings.diff.running")}
        testId="sibling-diff-progress" onCancel={() => void diffJob.cancel()} />
      {diffJob.state.result && (
        <SiblingCandidateTable result={diffJob.state.result} onJump={(v, va, len) => void jumpToMemberVa(v, va, len)} />
      )}
    </section>
  );
}
