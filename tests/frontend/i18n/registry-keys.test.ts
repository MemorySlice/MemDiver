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

import { BOTTOM_TAB_DEFS, SIDE_TAB_DEFS } from "@/components/layout/workspace-tabs";
import { HEAP_ALLOCATORS, HEAP_CHUNK_STATES, HEAP_ROLES } from "@/api/heap";
import { APP_MODES } from "@/stores/app-store";
import { OVERLAY_RENDER_MODES } from "@/stores/overlay-render-store";
import {
  HIGHLIGHT_KIND_FAMILIES, HIGHLIGHT_KIND_META, HIGHLIGHT_META, HIGHLIGHT_TYPES, UNREGISTERED_KIND_LABEL_KEY,
} from "@/utils/highlight-types";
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

const KNOWN_GAPS: Record<string, string> = {
};

/** Every i18n key the highlight registry names (types, known kinds, kind families). */
function highlightRegistryKeys(): string[] {
  return [
    ...Object.values(HIGHLIGHT_META).map((m) => m.labelKey),
    ...Object.values(HIGHLIGHT_KIND_META).map((m) => m.labelKey),
    ...HIGHLIGHT_KIND_FAMILIES.flatMap((f) => [f.labelKey, ...Object.values(f.memberLabelKeys)]),
    UNREGISTERED_KIND_LABEL_KEY,
  ];
}

function allMissingKeys(): string[] {
  // Every tab's label comes from its registry entry's labelKey (layout namespace).
  const side = SIDE_TAB_DEFS.map((def) => def.labelKey);
  const bottom = BOTTOM_TAB_DEFS.map((def) => def.labelKey);
  // A blind probe would pass vacuously: pin that each registry was actually read.
  expect(side.length).toBeGreaterThan(10);
  expect(bottom.length).toBeGreaterThan(10);
  expect(HIGHLIGHT_TYPES.length).toBeGreaterThan(5);
  const out = [
    ...missing("layout", side, (key) => key),
    ...missing("layout", bottom, (key) => key),
    ...highlightRegistryKeys().filter((k) => !exists("hex", k)).map((k) => `hex:${k}`),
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
