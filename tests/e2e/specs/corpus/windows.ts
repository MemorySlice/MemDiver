/**
 * Windows helpers of the real-corpus suite (VALIDATION.md entries 5 and 6, specs 05/06).
 *
 * The data is the redacted Win10 x64 set (`MEMDIVER_WIN_CORPUS` = the `win10_x64/` folder:
 * `ssh_session{1..4}_pid*.DMP`, `symbols/windows/ntkrnlmp.pdb/<GUID>-1.json.xz`, `win10_x64.raw`).
 * Ground truth is the corpus gate's own pins (`XOS2_DUMPS` in tests/test_vol3plugins_corpus_gate.py,
 * the SHA-256 of every proven key, never the key bytes), read through python, not copied here.
 */
import { expect } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import path from "node:path";

import { PYTHON, sha256OfHex } from "./corpus";

export { sha256OfHex };

export const WIN_CORPUS = process.env.MEMDIVER_WIN_CORPUS ?? "";
export const WIN_IMAGE = path.join(WIN_CORPUS, "win10_x64.raw");
export const WIN_SYMBOLS = path.join(WIN_CORPUS, "symbols");
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");

/** The one ntkrnlmp ISF under `symbols/windows/ntkrnlmp.pdb/` (as the gate's `_xos3_isf`), or "". */
export function windowsIsf(): string {
  const dir = path.join(WIN_SYMBOLS, "windows", "ntkrnlmp.pdb");
  if (!existsSync(dir)) return "";
  const found = readdirSync(dir).filter((name) => name.includes(".json")).sort();
  return found.length === 1 ? path.join(dir, found[0]) : "";
}

/** One minidump of the set and its pinned keys: `{"c2s/key": sha256, "s2c/key": sha256}`. */
export interface WinDump {
  case: string;
  pid: number;
  dmp: string;
  pins: Record<string, string>;
}

/** The held-out process of VALIDATION.md entries 5 and 6. */
export const HELD_OUT_PID = 5996;

const PINS_SCRIPT = `import json
from tests.test_vol3plugins_corpus_gate import XOS2_DUMPS, XOS_ORACLE
print(json.dumps({"oracle": XOS_ORACLE["chacha"], "dumps": [
    {"case": case, "relative": rel, "pins": {"%s/%s" % key: sha for key, sha in pins.items()}}
    for case, (rel, _cipher, pins) in sorted(XOS2_DUMPS.items())]}))`;

let pinsCache: { oracle: string; dumps: WinDump[] } | null = null;

/** The gate's C-XOS2 pins (chacha oracle label + the four dumps), from python. */
export function winPins(): { oracle: string; dumps: WinDump[] } {
  if (pinsCache) return pinsCache;
  const raw = JSON.parse(execFileSync(PYTHON, ["-c", PINS_SCRIPT], { cwd: REPO_ROOT, encoding: "utf8" })) as {
    oracle: string; dumps: { case: string; relative: string; pins: Record<string, string> }[] };
  pinsCache = { oracle: raw.oracle, dumps: raw.dumps.map((d) => ({
    case: d.case, pins: d.pins, pid: Number(/_pid(\d+)\.DMP$/.exec(d.relative)?.[1]),
    // The gate's paths are relative to the corpus root; MEMDIVER_WIN_CORPUS is its win10_x64/ folder.
    dmp: path.join(WIN_CORPUS, path.basename(d.relative)) })) };
  return pinsCache;
}

/** Why the Windows specs cannot run here, or `null`. */
export function winSkipReason(needImage: boolean): string | null {
  if (!WIN_CORPUS) return "set MEMDIVER_WIN_CORPUS to the redacted win10_x64 folder";
  if (needImage && (!existsSync(WIN_IMAGE) || !windowsIsf())) return `missing ${WIN_IMAGE} or its symbols/windows ISF`;
  try {
    const missing = winPins().dumps.find((d) => !existsSync(d.dmp));
    return missing ? `missing ${missing.dmp}` : null;
  } catch (error) {
    return `${PYTHON} cannot read the gate's XOS2 pins: ${String(error).slice(0, 200)}`;
  }
}


type Row = Record<string, unknown>;

const provenRows = (rows: Row[]) => rows.filter((r) => String(r.Proven).startsWith("oracle:"));

/** `memdiver.ssh` rows of one dump: exactly its pinned keys, proven by the chacha oracle, the rest IVs
 *  (the gate's `_xos_assert_ssh_rows`). Returns a log line of 8-hex fingerprints. */
export function expectSshRows(rows: Row[], dump: WinDump, scope: string): string {
  const { oracle } = winPins();
  const proven = provenRows(rows);
  const digests = Object.fromEntries(proven.map((r) => [`${String(r.Direction)}/${String(r.Kind)}`, sha256OfHex(String(r.KeyHex))]));
  expect(digests, `pid ${dump.pid} proven keys`).toEqual(dump.pins);
  expect(proven).toHaveLength(Object.keys(dump.pins).length);
  for (const r of proven) {
    expect([r.Proven, r.Process, r.Scope], `pid ${dump.pid} proven row`).toEqual([oracle, "ssh.exe", scope]);
  }
  for (const r of rows.filter((x) => !proven.includes(x))) expect([r.Kind, r.Proven]).toEqual(["iv", "unverified"]);
  return Object.entries(digests).map(([k, v]) => `${k}=${v.slice(0, 16)}`).join(" ");
}

/** A synthesized plugin's rows on the held-out process: exactly its two enc keys, proven, in *scope*
 *  (the gate's `_xos_assert_held_out`). */
export function expectHeldOutRows(rows: Row[], dump: WinDump, scope: string, labels: string[]): string {
  const { oracle } = winPins();
  const proven = provenRows(rows);
  const got = [...new Set(proven.map((r) => sha256OfHex(String(r.KeyHex))))].sort();
  expect(got, `held-out pid ${dump.pid}: ${rows.length} rows`).toEqual([dump.pins["c2s/key"], dump.pins["s2c/key"]].sort());
  for (const r of rows) expect(r.Scope).toBe(scope);
  const observations = new Set<string>();
  for (const r of proven) {
    expect(r.Proven).toBe(oracle);
    const paths = String(r.Detail).split("; ").filter((field) => field.startsWith("path "));
    expect(paths.length).toBeLessThanOrEqual(1);
    const label = paths[0]?.slice(5);
    if (label !== undefined) expect(labels).toContain(label);
    const observation = JSON.stringify([r.KeyOffset, sha256OfHex(String(r.KeyHex)), label]);
    expect(observations.has(observation), `duplicate observation at ${r.KeyOffset}`).toBe(false);
    observations.add(observation);
  }
  return got.map((s) => s.slice(0, 16)).join(" ");
}
