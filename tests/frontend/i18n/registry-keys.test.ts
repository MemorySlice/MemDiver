/**
 * Drift guard: every id the UI registers in code has an en translation key.
 *
 * A missing key never throws: i18next renders the raw key (or the id, where a
 * `defaultValue` is passed), so a registry entry added without its label ships
 * silently. This reads the en namespace files and asserts the key for every
 * tab, mode, role, allocator, state, highlight kind and variance class.
 *
 * Known gaps today are named in KNOWN_GAPS with a reason. The suite is
 * shrink-only: a known gap that has been fixed FAILS until its entry is deleted.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import { HEAP_ALLOCATORS, HEAP_CHUNK_STATES, HEAP_ROLES } from "@/api/heap";
import { APP_MODES } from "@/stores/app-store";
import { OVERLAY_RENDER_MODES } from "@/stores/overlay-render-store";
import { HIGHLIGHT_TYPES } from "@/utils/highlight-types";
import { VARIANCE_META } from "@/utils/variance-classes";

const FRONTEND = resolve(__dirname, "../../../frontend/src");
const EN = resolve(FRONTEND, "i18n/locales/en");

type Json = { [key: string]: Json | string };

const namespaces = new Map<string, Json>();
function ns(name: string): Json {
  if (!namespaces.has(name)) {
    namespaces.set(name, JSON.parse(readFileSync(resolve(EN, `${name}.json`), "utf8")) as Json);
  }
  return namespaces.get(name) as Json;
}

/** True when `dotted` resolves to a string leaf in en/<namespace>.json. */
function exists(namespace: string, dotted: string): boolean {
  let node: Json | string = ns(namespace);
  for (const part of dotted.split(".")) {
    if (typeof node !== "object" || !(part in node)) return false;
    node = node[part];
  }
  return typeof node === "string";
}

/** "<ns>:<key>" for every id whose key is missing. */
function missing(namespace: string, ids: readonly string[], keyOf: (id: string) => string): string[] {
  return ids.filter((id) => !exists(namespace, keyOf(id))).map((id) => `${namespace}:${keyOf(id)}`);
}

/** Shrink-only comparison, the vitest twin of tests/_drift_guard.py:assert_gaps. */
function expectGaps(actual: string[], known: Record<string, string>): void {
  const knownKeys = Object.keys(known);
  expect(actual.filter((k) => !knownKeys.includes(k)), "NEW missing en key (add it, or add a KNOWN_GAPS entry)")
    .toEqual([]);
  expect(knownKeys.filter((k) => !actual.includes(k)), "these KNOWN_GAPS are fixed: delete the entries")
    .toEqual([]);
}

/** Members of a `type X = "a" | "b" ...;` union declared in a source file. */
function unionMembers(file: string, typeName: string): string[] {
  const source = readFileSync(resolve(FRONTEND, file), "utf8");
  const match = new RegExp(`type ${typeName} =([^;]*);`).exec(source);
  if (!match) throw new Error(`type ${typeName} not found in ${file}`);
  return [...match[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
}

const KNOWN_GAPS: Record<string, string> = {
  // Workspace.tsx renders `translate("bottomTabs.<id>", { defaultValue: id })`; only 4 of the
  // 15 bottom tabs have an entry, so the other 11 show their raw id (audit B3).
  "layout:bottomTabs.analysis": "bottom tab label not localised",
  "layout:bottomTabs.results": "bottom tab label not localised",
  "layout:bottomTabs.strings": "bottom tab label not localised",
  "layout:bottomTabs.entropy": "bottom tab label not localised",
  "layout:bottomTabs.consensus": "bottom tab label not localised",
  "layout:bottomTabs.live-consensus": "bottom tab label not localised",
  "layout:bottomTabs.architect": "bottom tab label not localised",
  "layout:bottomTabs.experiment": "bottom tab label not localised",
  "layout:bottomTabs.convergence": "bottom tab label not localised",
  "layout:bottomTabs.verify-key": "bottom tab label not localised",
  "layout:bottomTabs.pipeline": "bottom tab label not localised",
  // utils/highlight-types.ts HIGHLIGHT_META carries hard-coded English labels, so no
  // highlight kind has an en key (audit B5; "neighborhood" is also not a HIGHLIGHT_TYPE).
  "hex:legend.highlight.exact-match": "HIGHLIGHT_META label is hard-coded English",
  "hex:legend.highlight.entropy": "HIGHLIGHT_META label is hard-coded English",
  "hex:legend.highlight.change-point": "HIGHLIGHT_META label is hard-coded English",
  "hex:legend.highlight.pattern": "HIGHLIGHT_META label is hard-coded English",
  "hex:legend.highlight.structure": "HIGHLIGHT_META label is hard-coded English",
  "hex:legend.highlight.search": "HIGHLIGHT_META label is hard-coded English",
  "hex:legend.highlight.differential": "HIGHLIGHT_META label is hard-coded English",
  "hex:legend.highlight.constraint": "HIGHLIGHT_META label is hard-coded English",
  "hex:legend.highlight.strings": "HIGHLIGHT_META label is hard-coded English",
};

/** A highlight kind counts as localised under any en key `...highlight|legend...<kind>`. */
function highlightKeyExists(kind: string): boolean {
  const found = (node: Json | string, path: string[]): boolean => {
    if (typeof node === "string") {
      const joined = path.join(".").toLowerCase();
      return path[path.length - 1] === kind && (joined.includes("highlight") || joined.includes("legend"));
    }
    return Object.entries(node).some(([k, v]) => found(v, [...path, k]));
  };
  return found(ns("hex"), []) || found(ns("misc"), []);
}

function allMissingKeys(): string[] {
  const side = unionMembers("components/layout/Workspace.tsx", "SideTab");
  const bottom = unionMembers("components/layout/Workspace.tsx", "BottomTab");
  // A blind probe would pass vacuously: pin that each registry was actually read.
  expect(side.length).toBeGreaterThan(10);
  expect(bottom.length).toBeGreaterThan(10);
  expect(HIGHLIGHT_TYPES.length).toBeGreaterThan(5);
  const out = [
    ...missing("layout", side, (id) => `tabs.${id}`),
    ...missing("layout", bottom, (id) => `bottomTabs.${id}`),
    ...HIGHLIGHT_TYPES.filter((k) => !highlightKeyExists(k)).map((k) => `hex:legend.highlight.${k}`),
    ...missing("analysis", APP_MODES, (m) => `modeBanner.${m}Name`),
    ...missing("hex", OVERLAY_RENDER_MODES, (m) => `renderMode.${m}`),
    ...missing("heap", ["auto", ...HEAP_ALLOCATORS], (a) => `allocators.${a}`),
    ...missing("heap", HEAP_CHUNK_STATES, (s) => `states.${s}`),
    ...missing("heap", [...HEAP_ROLES, "mixed", "uncovered"], (r) => `roles.${r}`),
  ];
  for (const meta of Object.values(VARIANCE_META)) {
    for (const key of [meta.labelKey, meta.descriptionKey]) {
      if (!exists("hex", key)) out.push(`hex:${key}`);
    }
  }
  return out;
}

describe("en translation keys for code-side registries", () => {
  it("every tab / mode / role / allocator / state / highlight kind / variance class has a key", () => {
    expectGaps(allMissingKeys(), KNOWN_GAPS);
  });

  it("the covered registries are non-empty", () => {
    expect(APP_MODES.length).toBe(3);
    expect(OVERLAY_RENDER_MODES.length).toBeGreaterThan(2);
    expect(HEAP_ALLOCATORS.length).toBeGreaterThan(8);
    expect(Object.keys(VARIANCE_META).length).toBeGreaterThan(3);
  });
});
