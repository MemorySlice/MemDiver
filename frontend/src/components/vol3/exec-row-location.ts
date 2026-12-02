import type { Vol3ExecRow } from "@/api/vol3";
import { cellToBigInt } from "./vol3-address";
import type { AddressRef } from "./vol3-navigation";

export function execRowPid(row: Vol3ExecRow): number | null {
  const pid = row.PID ?? row.Pid ?? row.pid;
  return typeof pid === "number" && Number.isSafeInteger(pid) && pid >= 0 ? pid : null;
}

const processPlugin = /^(linux\.(pslist|pstree|psscan|pidhashtable)|windows\.(pslist|pstree|psscan))(\.|$)/i;
export const isExecProcessListing = (plugin: string) => processPlugin.test(plugin);

function addressSpace(plugin: string, key: string, row: Vol3ExecRow, pid: number | null): string | null {
  if (isExecProcessListing(plugin)) {
    if (key === "offset(v)") return "kernel_va";
    if (key === "offset(p)") return "physical";
  }
  if (/^(linux\.proc\.maps|windows\.vadinfo)(\.|$)/i.test(plugin)
      && /^(start|startvpn)$/.test(key)) return "process_va";
  if (key !== "addr" && key !== "address") return null;
  const explicit = row.Space ?? row.space;
  if (explicit === "kernel_va" || explicit === "physical" || explicit === "process_va") return explicit;
  const scope = typeof row.Scope === "string" ? /^process:(\d+)$/.exec(row.Scope) : null;
  return scope && pid !== null && Number(scope[1]) === pid ? "process_va" : null;
}

/** Subprocess JSON lacks column types. Use the plugin's documented columns or an explicit address space. */
export function execRowLocations(plugin: string, row: Vol3ExecRow): AddressRef[] {
  const pid = execRowPid(row);
  return Object.entries(row).flatMap(([column, cell]) => {
    const space = addressSpace(plugin, column.replace(/\s/g, "").toLowerCase(), row, pid);
    if (!space || (space === "process_va" && pid === null)) return [];
    const value = typeof cell === "string" && /^0x[0-9a-f]+$/i.test(cell)
      ? BigInt(cell) : cellToBigInt(cell);
    if (value === null || value < 0n || (space === "process_va" && value === 0n)) return [];
    return [{ value, space, pid }];
  });
}
