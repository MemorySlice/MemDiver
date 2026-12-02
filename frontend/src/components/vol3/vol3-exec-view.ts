import type { Vol3ExecViewRequest, Vol3Plugin, Vol3PluginSource } from "@/api/vol3";
import { lines, shellSplit } from "./synth-utils";

/** The groups of the plugin picker, in display order. */
export const PLUGIN_GROUPS: readonly Vol3PluginSource[] = ["volatility3", "memdiver", "case"];

export const isSubprocessPlugin = (plugin: Vol3Plugin | undefined): boolean => plugin?.runner === "subprocess";

/** The listing of a target only `vol` can read (an image view): every plugin runs as a subprocess. */
export const asSubprocessPlugins = (plugins: readonly Vol3Plugin[]): Vol3Plugin[] =>
  plugins.map((plugin) => ({ ...plugin, runner: "subprocess" }));

/** The picker's groups: only those with plugins. `null` when the listing carries no `source` (a plain listing). */
export function groupPlugins(plugins: readonly Vol3Plugin[]): { source: Vol3PluginSource; plugins: Vol3Plugin[] }[] | null {
  if (!plugins.some((p) => p.source)) return null;
  return PLUGIN_GROUPS
    .map((source) => ({ source, plugins: plugins.filter((p) => (p.source ?? "volatility3") === source) }))
    .filter((group) => group.plugins.length > 0);
}

/**
 * The view a subprocess plugin runs on. `vol` is run on the image behind the view, and the
 * backend adds `--pid` itself when the view is a PROCESS view and the plugin has a pid
 * argument (the pid comes from the view descriptor). So a plugin with a pid argument gets the
 * process view while one is open, and every other plugin gets the kernel view (a whole-image run).
 */
export function execViewTarget(
  plugin: Vol3Plugin | undefined,
  facts: { kernelViewPath: string; processViewPath: string },
): string {
  return plugin?.pid_argument && facts.processViewPath ? facts.processViewPath : facts.kernelViewPath;
}

export interface ExecViewForm {
  plugin: string;
  viewPath: string;
  args: string;
  symbolDirs: string;
  timeoutS: string;
  asJob: boolean;
  /** The case of a `case` plugin: the server adds its registered-plugin folder to `-p`. */
  caseDir?: string;
}

export const EXEC_VIEW_DEFAULT_TIMEOUT_S = 900;

export const EXEC_VIEW_MAX_TIMEOUT_S = 900;

/** `invalid` (not a whole number of at least 1 second; fractions included) blocks the run; `clamped` (above the limit) is sent as the limit. */
export function timeoutProblem(text: string): "invalid" | "clamped" | null {
  const value = Number(text);
  if (text.trim() === "" || !Number.isInteger(value) || value < 1) return "invalid";
  return value > EXEC_VIEW_MAX_TIMEOUT_S ? "clamped" : null;
}

/** The request for one form state; a job unless the user turned it off. */
export function buildExecViewRequest(form: ExecViewForm): Vol3ExecViewRequest {
  const timeout = Number(form.timeoutS);
  return {
    plugin: form.plugin, view_path: form.viewPath, args: shellSplit(form.args),
    symbol_dirs: lines(form.symbolDirs),
    timeout_s: Number.isFinite(timeout) && timeout >= 1 ? Math.min(EXEC_VIEW_MAX_TIMEOUT_S, Math.floor(timeout)) : EXEC_VIEW_DEFAULT_TIMEOUT_S,
    async: form.asJob,
    ...(form.caseDir?.trim() ? { case_dir: form.caseDir.trim() } : {}),
  };
}
