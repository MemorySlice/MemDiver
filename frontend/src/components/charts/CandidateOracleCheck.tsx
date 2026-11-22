import { useTranslation } from "react-i18next";

import { startDiscoverJob, type DiscoverResult } from "@/api/vol3-discover";
import { DiscoverJobResult } from "@/components/image/DiscoverJobResult";
import { provenSlots } from "@/components/image/discover-slots";
import { useDiscoverJob } from "@/components/image/useDiscoverJob";
import { discoverJobKey } from "@/stores/discover-job-store";
import { baseName } from "@/utils/path";

const buttonClass =
  "px-3 py-1 font-medium rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

/** The proven keys of a discovery over the dumps: one row per key slot, its VA in each dump. */
function ProvenKeyList({ result, dumpPaths }: { result: DiscoverResult; dumpPaths: readonly string[] }) {
  const { t } = useTranslation("candidates");
  const slots = provenSlots(result);
  const nameOf = (index: number) => dumpPaths[index] ? baseName(dumpPaths[index]) : String(index);
  if (slots.length === 0) return null;
  return (
    <table className="w-full text-[11px] border-collapse" data-testid="candidate-oracle-table">
      <caption className="sr-only">{t("oracle.caption")}</caption>
      <thead>
        <tr className="md-text-muted text-left border-b border-[var(--md-border)]">
          {(["rank", "kind", "length", "oracle", "where"] as const).map((k) => (
            <th key={k} scope="col" className="py-1 pr-2 font-medium">{t(`oracle.col.${k}`)}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {slots.map((s) => (
          <tr key={s.id} data-testid="candidate-oracle-row" className="border-b border-[var(--md-border)]">
            <td className="py-1 pr-2">{s.rank ?? "—"}</td>
            <td className="py-1 pr-2">{s.keyKind}</td>
            <td className="py-1 pr-2 text-right">{s.length}</td>
            <td className="py-1 pr-2 font-mono">{s.chains.join(", ")}</td>
            <td className="py-1 font-mono">{s.members.map((m) => `${nameOf(m.pid)} ${m.vaHex}`).join(" · ")}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * "Verify with oracle" over the selected dumps: the blind discovery job in its dumps
 * form (`POST /api/vol3/discover` with `dump_paths`). Its own differential ranks the
 * regions, and a memory-only oracle proves keys in them: a proof, not a ranking.
 */
export function CandidateOracleCheck({ dumpPaths }: { dumpPaths: readonly string[] }) {
  const jobKey = discoverJobKey("dumps", dumpPaths);
  return <OracleCheck key={jobKey} jobKey={jobKey} dumpPaths={dumpPaths} />;
}

function OracleCheck({ jobKey, dumpPaths }: { jobKey: string; dumpPaths: readonly string[] }) {
  const { t } = useTranslation("candidates");
  const job = useDiscoverJob(jobKey);
  const running = job.state.status === "running";
  const start = () => void job.start(() => startDiscoverJob({ dump_paths: [...dumpPaths] }));
  return (
    <div className="space-y-1" data-testid="candidate-oracle-check">
      <div className="flex items-center gap-2">
        <button type="button" className={buttonClass} data-testid="candidate-verify-oracle"
          disabled={dumpPaths.length < 2 || running} title={t("oracle.hint")} onClick={start}>
          {t("oracle.action")}</button>
      </div>
      <DiscoverJobResult state={job.state} result={job.result} onCancel={() => void job.cancel()}
        testIdPrefix="candidate-oracle" />
      {job.result && <ProvenKeyList result={job.result} dumpPaths={dumpPaths} />}
    </div>
  );
}
