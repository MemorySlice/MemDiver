/**
 * The Volatility 3 plugin this run's emit stage wrote and proved: its folder,
 * its proof, and "Run under vol" on any of the run's dumps.
 *
 * The run is named by its task id, never by a directory: the server resolves
 * the plugin folder (`GET /api/pipeline/runs/{id}/emitted-plugin`) and puts it
 * on `-p` itself (`POST /api/vol3/exec` with `task_id`). Each dump runs with
 * the arguments its proof used, e.g. that session's `--oracle-sample`.
 */

import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { getEmittedPlugin, type EmittedPlugin, type EmittedPluginDump } from "@/api/pipeline";
import { execVol3Plugin, vol3ErrorOf, type Vol3ExecResult } from "@/api/vol3";
import { SynthExecResult } from "@/components/vol3/SynthExecResult";
import { buttonClass, inputClass } from "@/components/vol3/styles";

type RunState =
  | { status: "idle" }
  | { status: "running"; name: string }
  | { status: "done"; result: Vol3ExecResult }
  | { status: "error"; message: string };

/** The run's emitted plugin, or null while loading / when the run has none. */
function useEmittedPlugin(taskId: string): EmittedPlugin | null {
  const [info, setInfo] = useState<EmittedPlugin | null>(null);
  useEffect(() => {
    let alive = true;
    getEmittedPlugin(taskId)
      .then((answer) => { if (alive) setInfo(answer); })
      .catch(() => { if (alive) setInfo(null); });
    return () => { alive = false; };
  }, [taskId]);
  return info;
}

function PluginFolder({ dir }: { dir: string }) {
  const { t } = useTranslation("pipeline");
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(dir);
      setCopied(true);
    } catch { /* clipboard unavailable: the field stays selectable */ }
  };
  return (
    <label className="block space-y-0.5">
      <span className="md-text-secondary">{t("emittedPlugin.folder")}</span>
      <span className="flex items-center gap-2">
        <input type="text" readOnly value={dir} className={`${inputClass} font-mono`}
          onFocus={(e) => e.target.select()} data-testid="emitted-plugin-dir" />
        <button type="button" className={buttonClass} onClick={() => void copy()}
          data-testid="emitted-plugin-copy">{t("emittedPlugin.copy")}</button>
        {copied && <span role="status" className="md-text-muted">{t("emittedPlugin.copied")}</span>}
      </span>
    </label>
  );
}

function ProofLines({ info }: { info: EmittedPlugin }) {
  const { t } = useTranslation("pipeline");
  return (
    <div className="space-y-0.5" data-testid="emitted-plugin-proof">
      <p className="font-mono">{t("emittedPlugin.name", { name: info.plugin_name })}</p>
      <p style={info.proven ? { color: "var(--md-accent-green)" } : undefined}>
        {t("emittedPlugin.proof", {
          proven: t(info.proven ? "emittedPlugin.yes" : "emittedPlugin.no"),
          hits: info.proven_hits ?? 0, oracle: info.oracle_kind ?? "?" })}
      </p>
      {info.self_test && (
        <p className="md-text-muted" data-testid="emitted-plugin-self-test">
          {t("emittedPlugin.selfTest", { rows: info.self_test.rows ?? 0, proven: info.self_test.proven ?? 0 })}
        </p>
      )}
    </div>
  );
}

function DumpPicker({ dumps, index, onChange }: {
  dumps: EmittedPluginDump[]; index: number; onChange: (index: number) => void;
}) {
  const { t } = useTranslation("pipeline");
  const args = dumps[index]?.args ?? [];
  return (
    <div className="space-y-0.5">
      <label className="block space-y-0.5">
        <span className="md-text-secondary">{t("emittedPlugin.dump")}</span>
        <select className={inputClass} value={index} onChange={(e) => onChange(Number(e.target.value))}
          data-testid="emitted-plugin-dump">
          {dumps.map((d) => (
            <option key={d.index} value={d.index}>
              {t("emittedPlugin.dumpOption", { name: d.name, hits: d.proven_hits ?? 0 })}
            </option>
          ))}
        </select>
      </label>
      <p className="md-text-muted font-mono break-all" data-testid="emitted-plugin-args">
        {args.length ? t("emittedPlugin.args", { args: args.join(" ") }) : t("emittedPlugin.noArgs")}
      </p>
    </div>
  );
}

function RunOutput({ state }: { state: RunState }) {
  const { t } = useTranslation("pipeline");
  if (state.status === "running") {
    return <p role="status" data-testid="emitted-plugin-running">{t("emittedPlugin.running", { name: state.name })}</p>;
  }
  if (state.status === "error") {
    return <p role="alert" data-testid="emitted-plugin-error" style={{ color: "var(--md-accent-red)" }}>
      {t("emittedPlugin.error", { message: state.message })}</p>;
  }
  return state.status === "done" ? <SynthExecResult result={state.result} /> : null;
}

export function EmittedPluginPanel({ taskId }: { taskId: string }) {
  const { t } = useTranslation("pipeline");
  const info = useEmittedPlugin(taskId);
  const [index, setIndex] = useState(0);
  const [run, setRun] = useState<RunState>({ status: "idle" });
  if (!info || info.dumps.length === 0) return null;

  const start = async () => {
    const dump = info.dumps[index];
    setRun({ status: "running", name: dump.name });
    try {
      const result = await execVol3Plugin({
        plugin: info.plugin_name, image_path: dump.path, task_id: taskId, args: dump.args });
      setRun({ status: "done", result });
    } catch (err) {
      setRun({ status: "error", message: vol3ErrorOf(err).message });
    }
  };

  return (
    <section className="md-panel mb-3 space-y-2 rounded-lg p-3 text-xs" data-testid="emitted-plugin-panel"
      aria-labelledby="emitted-plugin-title">
      <h4 id="emitted-plugin-title" className="text-sm font-semibold">{t("emittedPlugin.title")}</h4>
      <PluginFolder dir={info.plugin_dir} />
      <ProofLines info={info} />
      <DumpPicker dumps={info.dumps} index={index} onChange={(i) => { setIndex(i); setRun({ status: "idle" }); }} />
      <button type="button" className={`${buttonClass} md-text-accent`} disabled={run.status === "running"}
        onClick={() => void start()} data-testid="emitted-plugin-run">{t("emittedPlugin.run")}</button>
      <RunOutput state={run} />
    </section>
  );
}
