import type { DiscoverArgs } from "@/api/vol3-discover";

/**
 * The discover body of a Linux sibling group: blind discovery over its member pids and,
 * with `synthName`, ONE plugin with every proven label learned from all members but the
 * held-out one (one key per member per label) -- the same server-side synthesis as
 * `memdiver vol3 discover --image ... --synthesize NAME --synth-case CASE`. The plugin is
 * stored in the case, so the Vol3 tab's case group lists it.
 */
export interface SiblingDiscovery {
  imagePath: string;
  pids: readonly number[];
  isf: string;
  caseDir: string;
  /** Synthesize the plugin under this name; null = discovery only. */
  synthName: string | null;
}

export function siblingDiscoverArgs(d: SiblingDiscovery): DiscoverArgs {
  const caseDir = d.caseDir.trim();
  const name = d.synthName?.trim() ?? "";
  return {
    image_path: d.imagePath, pids: [...d.pids], isf: d.isf || undefined, case_dir: caseDir || undefined,
    ...(d.synthName !== null ? {
      synthesize: true, ...(name ? { synth_name: name } : {}),
      ...(caseDir ? { synth_options: { case_dir: caseDir } } : {}),
    } : {}),
  };
}

/** Longest plugin name the backend accepts (`NAME_PATTERN`, analysis/plugin_store.py). */
const MAX_SYNTH_NAME = 64;

/** `memdiver_<comm>_keys` with every non-word run as `_`: a name `SYNTH_NAME_PATTERN` accepts. */
export function defaultSiblingSynthName(comm: string | undefined): string {
  const stem = (comm ?? "").replace(/\W+/g, "_").replace(/^_+|_+$/g, "");
  return `memdiver_${stem || "siblings"}_keys`.slice(0, MAX_SYNTH_NAME);
}
