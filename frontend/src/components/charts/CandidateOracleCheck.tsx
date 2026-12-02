import { useId, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

import {
  DEFAULT_DISCOVER_OPTIONS, badSynthName, discoverArgsOf, startDiscoverJob,
  type DiscoverOptions, type DiscoverResult, type DiscoverSynthesis,
} from "@/api/vol3-discover";
import { DiscoverJobResult } from "@/components/image/DiscoverJobResult";
import { provenSlots } from "@/components/image/discover-slots";
import { useDiscoverJob } from "@/components/image/useDiscoverJob";
import { discoverJobKey } from "@/stores/discover-job-store";
import { baseName } from "@/utils/path";

const buttonClass =
  "px-3 py-1 font-medium rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";
const inputClass = "px-2 py-0.5 rounded border border-[var(--md-border)] md-bg-secondary";

/** The oracle kinds the options offer (`""` = the discovery picks one). */
const ORACLE_KINDS = ["", "packet-residue"] as const;

type DumpNamer = (index: number) => string;

const dumpNamer = (dumpPaths: readonly string[]): DumpNamer =>
  (index) => (dumpPaths[index] ? baseName(dumpPaths[index]) : String(index));

/** Every distinct `key_id` proven in a slot, across its members. */
const keyIdsOf = (members: readonly { keyId: string }[]): string =>
  [...new Set(members.map((m) => m.keyId))].join(",");

/** The proven keys of a discovery over the dumps: one row per key slot, its VA in each dump. */
function ProvenKeyList({ result, dumpPaths }: { result: DiscoverResult; dumpPaths: readonly string[] }) {
  const { t } = useTranslation("candidates");
  const slots = provenSlots(result);
  const nameOf = dumpNamer(dumpPaths);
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
          <tr key={s.id} data-testid="candidate-oracle-row" data-key-ids={keyIdsOf(s.members)} className="border-b border-[var(--md-border)]">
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
  const [options, setOptions] = useState<DiscoverOptions>(DEFAULT_DISCOVER_OPTIONS);
  const running = job.state.status === "running";
  const nameRefused = badSynthName(options);
  const start = () => void job.start(() => startDiscoverJob(discoverArgsOf(dumpPaths, options)));
  return (
    <div className="space-y-1" data-testid="candidate-oracle-check">
      <div className="flex items-center gap-2">
        <button type="button" className={buttonClass} data-testid="candidate-verify-oracle"
          disabled={dumpPaths.length < 2 || running || nameRefused} title={t("oracle.hint")} onClick={start}>
          {t("oracle.action")}</button>
      </div>
      <OracleOptions value={options} onChange={setOptions} dumpPaths={dumpPaths} disabled={running} />
      {nameRefused && <p role="alert" className="md-text-error text-[11px]" data-testid="candidate-oracle-synth-name-error">
        {t("oracle.options.synthNameInvalid")}</p>}
      <DiscoverJobResult state={job.state} result={job.result} onCancel={() => void job.cancel()}
        testIdPrefix="candidate-oracle" />
      {job.result?.synthesis && <SynthesisResult synthesis={job.result.synthesis} nameOf={dumpNamer(dumpPaths)} />}
      {job.result && <ProvenKeyList result={job.result} dumpPaths={dumpPaths} />}
    </div>
  );
}

interface OptionsProps {
  value: DiscoverOptions;
  onChange: (next: DiscoverOptions) => void;
  dumpPaths: readonly string[];
  disabled: boolean;
}

/** A labelled form control in the options' flex row. */
function Field({ id, label, children }: { id: string; label: string; children: ReactNode }) {
  return (
    <label htmlFor={id} className="flex flex-col gap-0.5">
      <span className="md-text-muted">{label}</span>
      {children}
    </label>
  );
}

/** A checkbox with its label to the right. */
function Check({ id, testId, label, checked, disabled, onToggle }: {
  id: string; testId: string; label: string; checked: boolean; disabled: boolean; onToggle: (on: boolean) => void;
}) {
  return (
    <label htmlFor={id} className="flex items-center gap-1">
      <input id={id} type="checkbox" data-testid={testId} checked={checked} disabled={disabled}
        onChange={(e) => onToggle(e.target.checked)} />
      <span>{label}</span>
    </label>
  );
}

/** The collapsed discovery options (`vol3 discover` flags); untouched, the server defaults run. */
function OracleOptions({ value, onChange, dumpPaths, disabled }: OptionsProps) {
  const { t } = useTranslation("candidates");
  const ids = useId();
  const set = (patch: Partial<DiscoverOptions>) => onChange({ ...value, ...patch });
  return (
    <details className="text-[11px]" data-testid="candidate-oracle-options">
      <summary className="cursor-pointer md-text-muted">{t("oracle.options.summary")}</summary>
      <div className="mt-1 flex flex-wrap items-end gap-3">
        <Check id={`${ids}-residue`} testId="candidate-oracle-residue" label={t("oracle.options.residue")}
          checked={value.residue} disabled={disabled} onToggle={(residue) => set({ residue })} />
        <OracleKindFields value={value} set={set} ids={ids} disabled={disabled} />
        <Field id={`${ids}-length`} label={t("oracle.options.length")}>
          <input id={`${ids}-length`} type="number" min={1} className={`${inputClass} w-20`}
            data-testid="candidate-oracle-length" value={value.length} disabled={disabled}
            placeholder={t("oracle.options.default")} onChange={(e) => set({ length: e.target.value })} />
        </Field>
        <Field id={`${ids}-top`} label={t("oracle.options.top")}>
          <input id={`${ids}-top`} type="number" min={1} className={`${inputClass} w-24`}
            data-testid="candidate-oracle-top" value={value.top} disabled={disabled}
            placeholder={t("oracle.options.default")} onChange={(e) => set({ top: e.target.value })} />
        </Field>
      </div>
      <SynthesisFields value={value} set={set} ids={ids} dumpPaths={dumpPaths} disabled={disabled} />
    </details>
  );
}

interface FieldsProps {
  value: DiscoverOptions;
  set: (patch: Partial<DiscoverOptions>) => void;
  ids: string;
  disabled: boolean;
}

/** The oracle select, plus the protocol a packet-residue oracle reads. */
function OracleKindFields({ value, set, ids, disabled }: FieldsProps) {
  const { t } = useTranslation("candidates");
  return (
    <>
      <Field id={`${ids}-kind`} label={t("oracle.options.kind")}>
        <select id={`${ids}-kind`} className={inputClass} data-testid="candidate-oracle-kind"
          value={value.oracleKind} disabled={disabled} onChange={(e) => set({ oracleKind: e.target.value })}>
          {ORACLE_KINDS.map((kind) => (
            <option key={kind} value={kind}>{kind || t("oracle.options.kindAuto")}</option>
          ))}
        </select>
      </Field>
      {value.oracleKind === "packet-residue" && (
        <Field id={`${ids}-protocol`} label={t("oracle.options.protocol")}>
          <input id={`${ids}-protocol`} type="text" className={`${inputClass} w-28`}
            data-testid="candidate-oracle-protocol" value={value.protocol} disabled={disabled}
            placeholder={t("oracle.options.protocolPlaceholder")} onChange={(e) => set({ protocol: e.target.value })} />
        </Field>
      )}
    </>
  );
}

/** "Synthesize a plugin": its name and the dump held out to verify it on. */
function SynthesisFields({ value, set, ids, dumpPaths, disabled }: FieldsProps & { dumpPaths: readonly string[] }) {
  const { t } = useTranslation("candidates");
  const nameOf = dumpNamer(dumpPaths);
  return (
    <div className="mt-2 flex flex-wrap items-end gap-3">
      <Check id={`${ids}-synth`} testId="candidate-oracle-synthesize" label={t("oracle.options.synthesize")}
        checked={value.synthesize} disabled={disabled} onToggle={(synthesize) => set({ synthesize })} />
      <Field id={`${ids}-synth-name`} label={t("oracle.options.synthName")}>
        <input id={`${ids}-synth-name`} type="text" className={`${inputClass} w-40`}
          data-testid="candidate-oracle-synth-name" value={value.synthName}
          disabled={disabled || !value.synthesize} placeholder="memdiver_discovered"
          onChange={(e) => set({ synthName: e.target.value })} />
      </Field>
      <Field id={`${ids}-hold-out`} label={t("oracle.options.holdOut")}>
        <select id={`${ids}-hold-out`} className={inputClass} data-testid="candidate-oracle-hold-out"
          value={value.holdOut} disabled={disabled || !value.synthesize}
          onChange={(e) => set({ holdOut: e.target.value })}>
          <option value="">{t("oracle.options.holdOutDefault")}</option>
          {dumpPaths.map((_, index) => <option key={index} value={String(index)}>{nameOf(index)}</option>)}
        </select>
      </Field>
    </div>
  );
}

/** One `term: value` line of the synthesis summary. */
function SynthesisLine({ term, testId, children }: { term: string; testId?: string; children: ReactNode }) {
  return (
    <div className="flex gap-1">
      <dt className="md-text-muted">{term}</dt>
      <dd className="font-mono break-all" data-testid={testId}>{children}</dd>
    </div>
  );
}

/** The vol plugin name `<module>.<ClassName>` of a synthesized recipe, when the result names it. */
const pluginNameOf = (synthesis: DiscoverSynthesis): string | null => {
  const recipe = synthesis.result?.recipe;
  return recipe?.name && recipe.class_name ? `${recipe.name}.${recipe.class_name}` : null;
};

/** A refused synthesis: only why (its reason, else its code), no held-out verdict or plugin lines. */
function SynthesisRefusal({ synthesis }: { synthesis: DiscoverSynthesis }) {
  const { t } = useTranslation("candidates");
  return (
    <dl className="text-[11px] space-y-0.5" data-testid="candidate-oracle-synthesis"
      data-status={synthesis.status} data-held-out-proven="false">
      <SynthesisLine term={t("oracle.synthesis.status")}>{t("oracle.synthesis.statusValue.refused")}</SynthesisLine>
      <SynthesisLine term={t("oracle.synthesis.reason")} testId="candidate-oracle-synthesis-reason">
        {synthesis.reason || synthesis.code || t("oracle.synthesis.noReason")}</SynthesisLine>
    </dl>
  );
}

/** The plugin a `synthesize` discovery emitted, verified on the held-out dump. */
function SynthesisResult({ synthesis, nameOf }: { synthesis: DiscoverSynthesis; nameOf: DumpNamer }) {
  const { t } = useTranslation("candidates");
  const heldOutProven = synthesis.result?.held_out_proven === true;
  const pluginName = pluginNameOf(synthesis);
  if (synthesis.status === "refused") return <SynthesisRefusal synthesis={synthesis} />;
  return (
    <dl className="text-[11px] space-y-0.5" data-testid="candidate-oracle-synthesis"
      data-status={synthesis.status} data-held-out-proven={String(heldOutProven)}>
      <SynthesisLine term={t("oracle.synthesis.status")}>{t(`oracle.synthesis.statusValue.${synthesis.status}`)}</SynthesisLine>
      {synthesis.reason && <SynthesisLine term={t("oracle.synthesis.reason")}>{synthesis.reason}</SynthesisLine>}
      {synthesis.held_out !== undefined && (
        <SynthesisLine term={t("oracle.synthesis.heldOut")}>{nameOf(synthesis.held_out)}</SynthesisLine>)}
      <SynthesisLine term={t("oracle.synthesis.learners")}>{(synthesis.learners ?? []).map(nameOf).join(", ")}</SynthesisLine>
      <SynthesisLine term={t("oracle.synthesis.labels")}>{(synthesis.labels ?? []).map((l) => l.label).join(", ")}</SynthesisLine>
      <SynthesisLine term={t("oracle.synthesis.heldOutProven")}>
        {t(heldOutProven ? "oracle.synthesis.yes" : "oracle.synthesis.no")}</SynthesisLine>
      {synthesis.plugin_path && (
        <SynthesisLine term={t("oracle.synthesis.pluginPath")} testId="candidate-oracle-plugin-path">
          {synthesis.plugin_path}</SynthesisLine>)}
      {synthesis.result?.plugin_dir && (
        <SynthesisLine term={t("oracle.synthesis.pluginDir")} testId="candidate-oracle-plugin-dir">
          {synthesis.result.plugin_dir}</SynthesisLine>)}
      {pluginName && (
        <SynthesisLine term={t("oracle.synthesis.pluginName")} testId="candidate-oracle-plugin-name">
          {pluginName}</SynthesisLine>)}
    </dl>
  );
}
