import { describe, expect, it } from "vitest";

import type { EmitParams } from "@/api/pipeline";
import type { CaptureFolderSession } from "@/api/types";
import { GOCRYPTFS_RECIPE, recipeFormPatch } from "@/components/pipeline/stages/recipes";
import { imageExtractionEvidence, runRequestFromForm } from "@/stores/pipeline-run-request";
import { usePipelineStore, type PipelineFormValues } from "@/stores/pipeline-store";

/**
 * The bodies below are the ones the two pre-refactor inline builders
 * (StageThresholds.submit, Wizard quick start) produced for the same forms.
 * The threshold-form bodies are compared as JSON strings, so the key ORDER is
 * pinned too.
 */

const DEFAULTS = usePipelineStore.getInitialState().form;
const BRUTE_FORCE = { key_sizes: [32], stride: 1, jobs: 0, exhaustive: true, top_k: 10 };
const DUMPS = ["/a.core", "/b.core"];

function form(patch: Partial<PipelineFormValues>): PipelineFormValues {
  return { ...DEFAULTS, sourcePaths: DUMPS, oracleId: "o1", ...patch };
}

const json = (value: unknown): string => JSON.stringify(value);

describe("runRequestFromForm: threshold-form path", () => {
  it("sends only the method, the brute force and the oracle for a pristine form", () => {
    expect(json(runRequestFromForm(form({})))).toBe(json({
      source_paths: DUMPS, method: "auto", brute_force: BRUTE_FORCE, oracle_id: "o1",
    }));
  });

  it("orders every opt-in key exactly as before and trims the pcap fields", () => {
    const emit = { template: "vol3" } as unknown as EmitParams;
    const body = runRequestFromForm(form({
      autoMethod: false, emit, nsweep: { n_values: [1, 2] }, escalate: false, expectedKeys: 2,
      pcapPath: " /s.pcap ", tlsClientRandom: " ab ",
    }));
    expect(json(body)).toBe(json({
      source_paths: DUMPS, method: "positional", reduce: DEFAULTS.reduce, brute_force: BRUTE_FORCE,
      emit, escalate: false, expected_keys: 2, nsweep: { n_values: [1, 2] },
      pcap_path: "/s.pcap", tls_client_random: "ab",
    }));
  });

  it("always sends the emit template, naming the default auto when the form has none", () => {
    expect(runRequestFromForm(form({ emit: { name: "p" } })).emit).toEqual({ name: "p", template: "auto" });
    expect(runRequestFromForm(form({ emit: { name: "p", template: "anchor" } })).emit)
      .toEqual({ name: "p", template: "anchor" });
    expect(runRequestFromForm(form({ emit: null }))).not.toHaveProperty("emit");
  });

  it("sends oracle_samples one per dump (blank -> null) after the oracle id", () => {
    const body = runRequestFromForm(form({ oracleSamples: [" /s0.bin ", ""] }));
    expect(body.oracle_samples).toEqual(["/s0.bin", null]);
    expect(Object.keys(body).slice(-2)).toEqual(["oracle_id", "oracle_samples"]);
  });

  it("omits oracle_samples when every entry is blank, absent, or the source is a pcap", () => {
    expect(runRequestFromForm(form({ oracleSamples: ["", null] }))).not.toHaveProperty("oracle_samples");
    expect(runRequestFromForm(form({ oracleSamples: null }))).not.toHaveProperty("oracle_samples");
    expect(runRequestFromForm(form({}))).not.toHaveProperty("oracle_samples");
    expect(runRequestFromForm(form({ pcapPath: "/s.pcap", oracleSamples: ["/s0.bin", null] })))
      .not.toHaveProperty("oracle_samples");
  });

  it("omits a blank client random and falls back to the oracle for a blank pcap path", () => {
    expect(runRequestFromForm(form({ pcapPath: "/s.pcap", tlsClientRandom: "  " })))
      .not.toHaveProperty("tls_client_random");
    expect(runRequestFromForm(form({ pcapPath: "   " }))).toMatchObject({ oracle_id: "o1" });
  });

  it.each([
    ["scudo", { scudo: { allocator: "auto" } }],
    ["windows_heap", { windowsHeap: { allocator: "nt_heap" } }],
    ["go_heap", { goHeap: { allocator: "auto" } }],
  ] as const)("sends the %s params object and never an escalate opt-out", (wire, patch) => {
    const body = runRequestFromForm(form({ ...patch, escalate: false }));
    expect(json(body)).toBe(json({
      source_paths: DUMPS, [wire]: Object.values(patch)[0], brute_force: BRUTE_FORCE, oracle_id: "o1",
    }));
  });

  it("puts image-extraction evidence first, and omits an empty list", () => {
    const evidence = [{ image: "/i1", artifact: "/a.core", pid: 7 }];
    expect(Object.keys(runRequestFromForm(form({}), { imageExtraction: evidence }))[0]).toBe("image_extraction");
    expect(runRequestFromForm(form({}), { imageExtraction: [] })).not.toHaveProperty("image_extraction");
  });
});

describe("runRequestFromForm: wizard quick-start path", () => {
  const wizardBody = (recipe: Parameters<typeof recipeFormPatch>[0]) => runRequestFromForm(form({
    ...recipeFormPatch(recipe, DEFAULTS.bruteForce), oracleSha256: "sha",
  }));
  const heapBruteForce = { ...BRUTE_FORCE, stride: 1, exhaustive: true };

  it.each([
    ["blank", { source_paths: DUMPS, oracle_id: "o1", method: "auto", brute_force: BRUTE_FORCE }],
    ["gocryptfs", {
      source_paths: DUMPS, oracle_id: "o1", method: "positional", reduce: GOCRYPTFS_RECIPE.reduce,
      brute_force: GOCRYPTFS_RECIPE.bruteForce, nsweep: GOCRYPTFS_RECIPE.nsweep, expected_keys: 1,
    }],
    ["scudo", { source_paths: DUMPS, oracle_id: "o1", scudo: { allocator: "auto" }, brute_force: heapBruteForce }],
    ["windowsHeap", { source_paths: DUMPS, oracle_id: "o1", windows_heap: { allocator: "auto" }, brute_force: heapBruteForce }],
  ] as const)("posts the same fields as before for the %s recipe", (recipe, expected) => {
    expect(wizardBody(recipe)).toStrictEqual(expected);
  });
});

describe("imageExtractionEvidence", () => {
  const FOLDER: CaptureFolderSession = { path: "/f", kind: "memory-images", last_view: "hunt", captures: [
    { path: "/i1", size: 1, selected: true, excluded: false, check: "ready", pid: 7, extraction_path: "/a.core",
      captured_bytes: 5, reused: false },
    { path: "/i2", size: 1, selected: true, excluded: false, check: "ready", pid: 8, extraction_path: "/b.core" },
    { path: "/i3", size: 1, selected: false, excluded: true, check: "failed", pid: 9,
      contribution_issue: { kind: "no_pages" } },
  ] };

  it("lists one entry per dump, then every image that contributed none", () => {
    expect(imageExtractionEvidence(DUMPS, FOLDER)).toStrictEqual([
      { artifact: "/a.core", image: "/i1", pid: 7, captured_bytes: 5, reused: false },
      { artifact: "/b.core", image: "/i2", pid: 8, captured_bytes: undefined, reused: undefined },
      { image: "/i3", pid: 9, excluded: true, failed: true, contribution_issue: { kind: "no_pages" } },
    ]);
  });

  it.each([
    ["a dump without an image", ["/a.core", "/other.core"], FOLDER],
    ["a pending extraction", DUMPS, { ...FOLDER, extraction_pending: true }],
    ["a process-dump folder", DUMPS, { ...FOLDER, kind: "process-dumps" as const }],
    ["no folder", DUMPS, null],
  ])("is empty for %s", (_label, paths, folder) => {
    expect(imageExtractionEvidence(paths, folder)).toStrictEqual([]);
  });
});
