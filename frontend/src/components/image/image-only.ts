import type { Vol3ExecRow } from "@/api/vol3";
import type { DiscoverArgs, DiscoverSynthesis } from "@/api/vol3-discover";
import type { Location } from "@/api/image";
import { wireIntToBigInt } from "@/api/lossless-json";

/**
 * Helpers of an "image" view session: a memory image (e.g. Windows) that MemDiver does not
 * page itself. Its process list comes from the OS's `pslist` run under stock `vol`, and its
 * sibling groups are processes of one image name.
 */

/** The process listing plugin of each OS family an image view can have, run as a `vol` subprocess. */
const PROCESS_PLUGINS: Readonly<Record<string, string>> = {
  windows: "windows.pslist.PsList", linux: "linux.pslist.PsList", mac: "mac.pslist.PsList",
};

/** The process listing plugin of *osFamily* (the view's ISF), else "" (none known). */
export const processPluginFor = (osFamily: string | null | undefined): string =>
  (osFamily && PROCESS_PLUGINS[osFamily]) || "";

/** OS families whose image the sibling discovery (`POST /api/vol3/discover` with an image) reads. */
const DISCOVERY_OS_FAMILIES: ReadonlySet<string> = new Set(["windows", "linux"]);

/** Whether key discovery over sibling processes supports an image of *osFamily*. */
export const supportsSiblingDiscovery = (osFamily: string | null | undefined): boolean =>
  Boolean(osFamily && DISCOVERY_OS_FAMILIES.has(osFamily));

/** Fewest processes of one name that form a sibling group (discovery needs a differential). */
export const MIN_GROUP_MEMBERS = 2;

export interface ImageOnlyProcess {
  pid: number;
  ppid: number | null;
  name: string;
  location?: Location;
}

export interface ImageOnlyGroup {
  name: string;
  pids: number[];
}

const intOf = (value: unknown): number | null => {
  if (value === null || value === undefined || value === "") return null;   // Number(null) is 0
  const n = typeof value === "number" ? value : Number(value);
  return Number.isInteger(n) ? n : null;
};

/** The process name of a pslist row: `ImageFileName` (Windows) or `COMM` (Linux, macOS). */
const processName = (row: Vol3ExecRow): string => String(row.ImageFileName ?? row.COMM ?? "");

/** The processes of a `pslist` run (rows without a pid are skipped), in pid order. */
export function processesOfPslist(rows: readonly Vol3ExecRow[], captureId?: string | null): ImageOnlyProcess[] {
  return rows.flatMap((row) => {
    const pid = intOf(row.PID);
    if (pid === null) return [];
    const physical = Object.keys(row).find((key) => /^offset\s*\(p\)$/i.test(key.trim()));
    const value = physical ? row[physical] : null;
    const address = typeof value === "string" && /^0x[0-9a-f]+$/i.test(value)
      ? BigInt(value) : wireIntToBigInt(value);
    const location = address !== null && address >= 0n ? {
      space: "physical", value: address.toString(), capture_id: captureId,
    } : undefined;
    return [{ pid, ppid: intOf(row.PPID), name: processName(row), ...(location ? { location } : {}) }];
  }).sort((a, b) => a.pid - b.pid);
}

/** Processes sharing an image name, at least `MIN_GROUP_MEMBERS` of them, largest group first. */
export function siblingGroupsOf(processes: readonly ImageOnlyProcess[]): ImageOnlyGroup[] {
  const byName = new Map<string, number[]>();
  for (const { name, pid } of processes) {
    if (name) byName.set(name, [...(byName.get(name) ?? []), pid]);
  }
  return [...byName.entries()]
    .filter(([, pids]) => pids.length >= MIN_GROUP_MEMBERS)
    .map(([name, pids]) => ({ name, pids }))
    .sort((a, b) => b.pids.length - a.pids.length || a.name.localeCompare(b.name));
}

/** The case directory a view was written into (`<case>/views/<name>.mdview`), else "". */
export function caseDirOfView(viewPath: string): string {
  const parts = viewPath.split("/");
  return parts.length >= 3 && parts[parts.length - 2] === "views" ? parts.slice(0, -2).join("/") : "";
}

export interface ImageGroupDiscovery {
  imagePath: string;
  isf: string;
  group: ImageOnlyGroup;
  caseDir: string;
  synthesize: boolean;
  synthName: string;
  /** The process held out to prove the plugin on; `null` = the server default (the last member). */
  holdOut: number | null;
}

/**
 * The discover body for one group: blind discovery over its processes, optionally a plugin
 * synthesized into the case (so the vol3 picker lists it in the case group) and proven on
 * the held-out process of the full image.
 */
export function imageGroupDiscoverArgs(d: ImageGroupDiscovery): DiscoverArgs {
  const name = d.synthName.trim();
  return {
    image_path: d.imagePath, isf: d.isf || undefined, comm: d.group.name, pids: d.group.pids,
    case_dir: d.caseDir || undefined,
    ...(d.synthesize ? {
      synthesize: true, ...(name ? { synth_name: name } : {}),
      ...(d.holdOut !== null ? { hold_out: d.holdOut } : {}),
      ...(d.caseDir ? { synth_options: { case_dir: d.caseDir } } : {}),
    } : {}),
  };
}

/** A vol argument line scoping a plugin to *pid*, or "" when the plugin takes no pid. */
export function pidArgsOf(pidArgument: string | undefined, pid: number | null): string {
  return pidArgument && pid !== null ? `--${pidArgument} ${pid}` : "";
}

/** The vol plugin name of a synthesized plugin (`<name>.<class_name>`), else "". */
export function synthesizedPluginName(synthesis: DiscoverSynthesis | null | undefined): string {
  const recipe = synthesis?.result?.recipe;
  return recipe?.name && recipe.class_name ? `${recipe.name}.${recipe.class_name}` : "";
}
