import { useState } from "react";
import { useTranslation } from "react-i18next";

import { startDiscoverJob, type DiscoverResult } from "@/api/vol3-discover";
import { discoverJobKey } from "@/stores/discover-job-store";
import { DiscoverJobResult } from "./DiscoverJobResult";
import { DiscoverSynthesisSummary } from "./DiscoverSynthesisSummary";
import { imageGroupDiscoverArgs, type ImageOnlyGroup } from "./image-only";
import { useDiscoverJob } from "./useDiscoverJob";

const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";
const inputClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]";

const DEFAULT_SYNTH_NAME = "memdiver_discovered";

/** Each member's proven key count. */
function MemberProofs({ result }: { result: DiscoverResult }) {
  const { t } = useTranslation("image");
  return (
    <ul className="font-mono" data-testid="image-only-discover-members">
      {result.members.map((m) => (
        <li key={m.pid} data-testid="image-only-discover-member" data-pid={m.process_pid ?? m.pid} data-keys={m.keys}>
          {t("imageOnly.memberKeys", { pid: m.process_pid ?? m.pid, count: m.keys })}
        </li>
      ))}
    </ul>
  );
}

/**
 * One group of same-name processes of an image view: blind key discovery over them and,
 * optionally, a plugin synthesized from all but one held-out process and proven on it.
 */
export function ImageOnlyGroupCard({ group, imagePath, isf, caseDir, onRunPlugin }: {
  group: ImageOnlyGroup;
  imagePath: string;
  isf: string;
  /** The case the image view lives in: the synthesized plugin is stored there. */
  caseDir: string;
  onRunPlugin: (plugin: string, pid: number) => void;
}) {
  const { t } = useTranslation("image");
  const job = useDiscoverJob(discoverJobKey(imagePath, group.pids.map(String)));
  const [synthesize, setSynthesize] = useState(true);
  const [synthName, setSynthName] = useState(DEFAULT_SYNTH_NAME);
  const [holdOut, setHoldOut] = useState("");
  const running = job.state.status === "running";
  const discover = () => void job.start(() => startDiscoverJob(imageGroupDiscoverArgs({
    imagePath, isf, group, caseDir, synthesize, synthName, holdOut: holdOut === "" ? null : Number(holdOut),
  })));
  return (
    <section className="rounded border border-[var(--md-border)] p-2 space-y-2" data-testid="image-only-group"
      data-name={group.name}>
      <header className="flex gap-2 items-baseline">
        <span className="font-semibold md-text-accent" data-testid="image-only-group-title">{group.name}</span>
        <span className="md-text-secondary">{t("processes.groupCount", { count: group.pids.length })}</span>
        <span className="font-mono md-text-muted" data-testid="image-only-group-pids">{group.pids.join(", ")}</span>
      </header>
      <fieldset disabled={running} className="flex flex-wrap gap-2 items-center">
        <label className="flex items-center gap-1">
          <input type="checkbox" checked={synthesize} onChange={(e) => setSynthesize(e.target.checked)}
            data-testid="image-only-synthesize" />{t("imageOnly.synthesize")}</label>
        <label className="flex items-center gap-1">{t("imageOnly.synthName")}
          <input className={inputClass} value={synthName} disabled={!synthesize}
            onChange={(e) => setSynthName(e.target.value)} data-testid="image-only-synth-name" /></label>
        <label className="flex items-center gap-1">{t("imageOnly.holdOut")}
          <select className={inputClass} value={holdOut} disabled={!synthesize}
            onChange={(e) => setHoldOut(e.target.value)} data-testid="image-only-hold-out">
            <option value="">{t("imageOnly.holdOutDefault")}</option>
            {group.pids.map((pid) => <option key={pid} value={String(pid)}>{pid}</option>)}
          </select></label>
      </fieldset>
      <button type="button" className={buttonClass} disabled={running} onClick={discover}
        title={t("imageOnly.discoverHint")} data-testid="image-only-discover">{t("imageOnly.discover")}</button>
      <DiscoverJobResult state={job.state} result={job.result} onCancel={() => void job.cancel()}
        testIdPrefix="image-only-discover" summary />
      {job.result && <MemberProofs result={job.result} />}
      {job.result?.synthesis && <DiscoverSynthesisSummary synthesis={job.result.synthesis} testIdPrefix="image-only"
        onRunPlugin={onRunPlugin} />}
    </section>
  );
}
