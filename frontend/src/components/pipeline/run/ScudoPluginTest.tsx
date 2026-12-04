/**
 * The Scudo plugin of a run (`summary["emit"]` with template `scudo_block`,
 * app/pipeline/emit_scudo.py): the block kinds it scans for, the key offset it
 * reads in each and the memory proof of each key, then its test on every dump.
 * Each dump row counts the keys proven from memory and by that dump's oracle
 * (`both`), by the oracle only (`pcap_only`: a key the plugin's own proof
 * missed), from memory only and by neither. No key byte reaches this view.
 * Self-hides when the record has no sites and no test.
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";

import type { EmitSummary, ScudoPluginSite, ScudoPluginTestDump } from "@/api/pipeline";

const cellClass = "py-0.5 pr-3 align-top";
const numberClass = `${cellClass} text-right tabular-nums`;

function hex(value: number): string {
  return `0x${value.toString(16)}`;
}

function SiteTable({ sites }: { sites: readonly ScudoPluginSite[] }): JSX.Element {
  const { t } = useTranslation("pipeline");
  return (
    <div className="overflow-x-auto">
      <div className="text-xs font-semibold md-text-secondary">{t("run.emitOutcome.scudo.sitesTitle")}</div>
      <table className="w-full text-[11px] border-collapse" data-testid="pipeline-emit-scudo-sites">
        <caption className="sr-only">{t("run.emitOutcome.scudo.sitesCaption")}</caption>
        <thead>
          <tr className="md-text-muted text-left">
            <th scope="col" className={cellClass}>{t("run.emitOutcome.scudo.colSignature")}</th>
            <th scope="col" className={cellClass}>{t("run.emitOutcome.scudo.colOffset")}</th>
            <th scope="col" className={cellClass}>{t("run.emitOutcome.scudo.colKey")}</th>
            <th scope="col" className={cellClass}>{t("run.emitOutcome.scudo.colProof")}</th>
          </tr>
        </thead>
        <tbody>
          {sites.flatMap((site) => site.keys.map((key) => (
            <tr key={key.label} data-testid="pipeline-emit-scudo-site" data-label={key.label}>
              <td className={`${cellClass} font-mono`}>{site.signature}</td>
              <td className={`${cellClass} font-mono`}>{hex(key.offset)}</td>
              <td className={cellClass}>{t("run.emitOutcome.scudo.keyBytes", { count: key.length })}</td>
              <td className={key.chains.length ? cellClass : `${cellClass} md-text-warning`}>
                {key.chains.length ? key.chains.join(", ") : t("run.emitOutcome.scudo.noProof")}
              </td>
            </tr>
          )))}
        </tbody>
      </table>
    </div>
  );
}

function TestTable({ dumps }: { dumps: readonly ScudoPluginTestDump[] }): JSX.Element {
  const { t } = useTranslation("pipeline");
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-[11px] border-collapse" data-testid="pipeline-emit-scudo-dumps">
        <caption className="sr-only">{t("run.emitOutcome.scudo.testCaption")}</caption>
        <thead>
          <tr className="md-text-muted text-left">
            <th scope="col" className={cellClass}>{t("run.emitOutcome.scudo.colDump")}</th>
            <th scope="col" className={cellClass}>{t("run.emitOutcome.scudo.colRole")}</th>
            <th scope="col" className={cellClass}>{t("run.emitOutcome.scudo.colOracle")}</th>
            <th scope="col" className={numberClass}>{t("run.emitOutcome.scudo.colBoth")}</th>
            <th scope="col" className={numberClass}>{t("run.emitOutcome.scudo.colPcapOnly")}</th>
            <th scope="col" className={numberClass}>{t("run.emitOutcome.scudo.colMemoryOnly")}</th>
            <th scope="col" className={numberClass}>{t("run.emitOutcome.scudo.colUnverified")}</th>
          </tr>
        </thead>
        <tbody>
          {dumps.map((dump) => (
            <tr key={dump.dump} data-testid="pipeline-emit-scudo-dump" data-role={dump.role}
              data-tested={String(dump.tested)}>
              <td className={`${cellClass} font-mono`}>{dump.dump}</td>
              <td className={cellClass}>
                {t(`run.emitOutcome.scudo.roles.${dump.role}`, { defaultValue: dump.role })}
              </td>
              <td className={dump.tested ? `${cellClass} font-mono` : `${cellClass} md-text-warning`}
                title={dump.pairing ?? undefined}>
                {dump.tested ? dump.oracle ?? "" : t("run.emitOutcome.scudo.untested")}
              </td>
              <td className={numberClass}>{dump.both}</td>
              <td className={dump.pcap_only ? `${numberClass} md-text-warning font-semibold` : numberClass}>
                {dump.pcap_only}
              </td>
              <td className={numberClass}>{dump.memory_only}</td>
              <td className={numberClass}>{dump.unverified}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ScudoPluginTest({ outcome }: { outcome: EmitSummary }): JSX.Element | null {
  const { t } = useTranslation("pipeline");
  const sites = outcome.sites ?? [];
  const test = outcome.test ?? null;
  const dumps = outcome.test_dumps ?? [];
  if (!sites.length && !test) return null;
  const recall = test?.held_out_recall;
  return (
    <div className="space-y-2" data-testid="pipeline-emit-scudo">
      {sites.length > 0 && <SiteTable sites={sites} />}
      {test && (
        <div className="space-y-1">
          <div className="text-xs font-semibold md-text-secondary">{t("run.emitOutcome.scudo.testTitle")}</div>
          <p className={test.pcap_only ? "text-xs md-text-warning" : "text-xs md-text-secondary"}
            data-testid="pipeline-emit-scudo-totals">
            {t("run.emitOutcome.scudo.totals", {
              both: test.both, pcapOnly: test.pcap_only, memoryOnly: test.memory_only,
              unverified: test.unverified, tested: test.tested, dumps: test.dumps,
            })}
          </p>
          {recall != null && (
            <p className="text-xs md-text-secondary" data-testid="pipeline-emit-scudo-recall">
              {t("run.emitOutcome.scudo.heldOutRecall", { recall: `${Math.round(recall * 1000) / 10} %` })}
            </p>
          )}
          {dumps.length > 0 && <TestTable dumps={dumps} />}
        </div>
      )}
      {outcome.vol_command && (
        <div className="text-xs md-text-secondary">
          {t("run.emitOutcome.scudo.volCommand")}
          <pre className="mt-1 whitespace-pre-wrap break-all font-mono text-[10px] md-text-muted"
            data-testid="pipeline-emit-scudo-vol">{outcome.vol_command}</pre>
        </div>
      )}
    </div>
  );
}
