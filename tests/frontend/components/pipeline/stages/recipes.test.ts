import { describe, expect, it } from "vitest";

import {
  EXPECTED_KEYS_BY_RECIPE,
  GOCRYPTFS_RECIPE,
  PIPELINE_RECIPES,
  recipeFormPatch,
  recipeForOracle,
} from "@/components/pipeline/stages/recipes";
import { defaultFloorForN } from "@/utils/variance-floor";

describe("expected-keys pre-fill", () => {
  it("names the minimum per target: gocryptfs 1, TLS 1.3 2, SSH 2", () => {
    expect(EXPECTED_KEYS_BY_RECIPE).toEqual({ gocryptfs: 1, tls13: 2, ssh: 2 });
    expect(GOCRYPTFS_RECIPE.expectedKeys).toBe(1);
  });

  it("keeps the gocryptfs recipe's explicit published floor", () => {
    expect(GOCRYPTFS_RECIPE.reduce.min_variance).toBe(1500);
  });

  it.each([
    [{ pcapPath: "/c/s.pcapng" }, "tls13"],
    [{ filename: "tls13_stub.py" }, "tls13"],
    [{ filename: "format:ssh-kdf-consistency", formatKind: "ssh-kdf-consistency" }, "ssh"],
    [{ filename: "gocryptfs.py" }, "gocryptfs"],
    [{ filename: "format:gocryptfs-gcm", formatKind: "gocryptfs-gcm" }, "gocryptfs"],
    [{ filename: "generic_aes_gcm.py" }, null],
    [{ pcapPath: "   " }, null],
  ])("maps %o to %s", (oracle, expected) => {
    expect(recipeForOracle(oracle)).toBe(expected);
  });
});

describe("defaultFloorForN (preview mirror of default_floor_for_n)", () => {
  it.each([
    [0, 0], [2, 0], [5, 0], [10, 500], [15, 1000], [20, 1500], [30, 2000],
    [40, 2000], [45, 2250], [50, 2500], [200, 2500],
  ])("N=%i -> %i", (n, floor) => {
    expect(defaultFloorForN(n)).toBe(floor);
  });
});

describe("recipeFormPatch", () => {
  // A form a previous recipe left behind: stride 8, a 48-byte key size.
  const bruteForce = { key_sizes: [48], stride: 8, jobs: 3, exhaustive: false, top_k: 5 };
  const noHeap = { scudo: null, windowsHeap: null, goHeap: null };

  it.each([
    ["blank", { ...noHeap, autoMethod: true, expectedKeys: null, bruteForce: { ...bruteForce, key_sizes: [32] } }],
    ["gocryptfs", { ...noHeap, reduce: GOCRYPTFS_RECIPE.reduce, bruteForce: GOCRYPTFS_RECIPE.bruteForce,
      nsweep: GOCRYPTFS_RECIPE.nsweep, expectedKeys: 1, autoMethod: false }],
    ["scudo", { ...noHeap, scudo: { allocator: "auto" }, nsweep: null, emit: null,
      bruteForce: { ...bruteForce, stride: 1, exhaustive: true } }],
    ["windowsHeap", { ...noHeap, windowsHeap: { allocator: "auto" }, nsweep: null, emit: null,
      bruteForce: { ...bruteForce, stride: 1, exhaustive: true } }],
  ] as const)("applies the %s recipe", (recipe, expected) => {
    expect(recipeFormPatch(recipe, bruteForce)).toStrictEqual(expected);
  });

  it("covers every offered recipe", () => {
    expect(PIPELINE_RECIPES).toEqual(["blank", "gocryptfs", "scudo", "windowsHeap"]);
  });
});
