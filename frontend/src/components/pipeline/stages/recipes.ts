/** Published pipeline recipes, shared by the Recipe stage and the wizard. */

import type { BruteForceParams } from "@/api/pipeline";
import { noHeapMethodPatch } from "@/api/heap-methods";
import {
  DEFAULT_KEY_SIZES,
  DEFAULT_SCUDO,
  DEFAULT_WINDOWS_HEAP,
  type PipelineFormValues,
} from "@/stores/pipeline-store";

export const GOCRYPTFS_RECIPE = {
  // The published result is a positional consensus, so the recipe names it
  // explicitly rather than leaving the method to the server's probe (its
  // reduce thresholds and N-sweep would force positional anyway).
  autoMethod: false,
  // One volume master key per gocryptfs mount: "at least 1" key.
  expectedKeys: 1,
  reduce: {
    alignment: 8,
    block_size: 32,
    density_threshold: 0.5,
    min_variance: 1500.0,
    entropy_window: 32,
    entropy_threshold: 4.5,
    min_region: 16,
  },
  bruteForce: {
    key_sizes: [32],
    // Deliberately pinned: the product default is stride 1 (full coverage),
    // but the published IMF gocryptfs result was produced at stride 8, so
    // this recipe keeps 8 in order to keep reproducing that paper.
    stride: 8,
    // Pinned alongside the stride above for the same reason: the published
    // result was produced by a single-threaded sweep, so this recipe stays
    // serial rather than following the product default of 0 (auto-parallel).
    jobs: 1,
    // Deliberately the OPPOSITE of `nsweep.exhaustive` below, and not a typo:
    // the single-N brute force reproduces §4.2, where every hit is reported,
    // while the sweep reproduces §7, which the published CLI run drove with
    // --first-hit. The two stages share no settings (see the file header), so
    // the card copy names the stage each value belongs to — a reader who sees
    // "first verified key" on this card and "Exhaustive ✓" on the thresholds
    // screen would otherwise read the recipe as self-contradictory.
    exhaustive: true,
    top_k: 10,
  },
  // The sweep is part of the published result, not an extra: without it the
  // recipe produces no survivor curve and no report artifacts at all. Every
  // value below is pinned to the run that produced the committed reference
  // artifact tests/e2e/fixtures/pipeline/summary.json.
  nsweep: {
    n_values: [1, 3, 5, 10, 15, 20],
    // The sweep re-derives its own candidate grid and inherits only
    // `reduce_kwargs` from the form, so key_sizes/stride/exhaustive must be
    // repeated here or the sweep silently falls back to the Pydantic defaults
    // (stride 1, exhaustive true) and measures a different grid than the paper.
    key_sizes: [32],
    // Same reason as bruteForce.stride above: the published run was stride 8.
    stride: 8,
    // The published CLI run passed --first-hit, which the CLI forwards as
    // `exhaustive=not args.first_hit` (cli/pipeline.py), so the sweep stops at
    // the first verified key exactly as the reference artifact recorded it.
    exhaustive: false,
  },
};

/**
 * Which key family a run targets, for the "Expected keys (at least)" pre-fill.
 *
 * Only gocryptfs is a recipe card; TLS 1.3 and SSH are implied by the oracle
 * the analyst armed (a pcap is always a TLS session; the bundled
 * ``tls13_stub`` example; the ``ssh-kdf-consistency`` format oracle).
 */
export type ExpectedKeysRecipe = "gocryptfs" | "tls13" | "ssh";

/**
 * The minimum key count each target implies:
 * - gocryptfs: the one volume master key.
 * - TLS 1.3: the client + server application traffic secrets (exporter,
 *   handshake, key-update and ECH secrets are extra, never required).
 * - SSH: one key per direction; a rekey adds more.
 */
export const EXPECTED_KEYS_BY_RECIPE: Record<ExpectedKeysRecipe, number> = {
  gocryptfs: 1,
  tls13: 2,
  ssh: 2,
};

/** The oracle identity a run is configured with, as far as the form knows it. */
export interface OracleIdentity {
  pcapPath?: string | null;
  /** Uploaded/example oracle file name, or ``format:<kind>`` for a format oracle. */
  filename?: string | null;
  formatKind?: string | null;
}

/** The target an oracle implies, or ``null`` when it says nothing about the key count. */
export function recipeForOracle(oracle: OracleIdentity): ExpectedKeysRecipe | null {
  if (oracle.pcapPath?.trim()) return "tls13";
  const name = `${oracle.formatKind ?? ""} ${oracle.filename ?? ""}`.toLowerCase();
  if (name.includes("gocryptfs")) return "gocryptfs";
  if (name.includes("tls13") || name.includes("tls1.3") || name.includes("tls_1_3")) return "tls13";
  if (name.includes("ssh")) return "ssh";
  return null;
}

/** A starting point the Recipe stage and the wizard's hunt goal both offer. */
export type PipelineRecipe = "blank" | "gocryptfs" | "scudo" | "windowsHeap";

export const PIPELINE_RECIPES: readonly PipelineRecipe[] = ["blank", "gocryptfs", "scudo", "windowsHeap"];

/**
 * The form patch that applies *recipe* over a form whose brute-force settings
 * are *bruteForce* (the settings a blank or heap recipe keeps). Every recipe
 * clears all heap methods before it selects at most one.
 */
export function recipeFormPatch(recipe: PipelineRecipe, bruteForce: BruteForceParams): Partial<PipelineFormValues> {
  const none = noHeapMethodPatch();
  switch (recipe) {
    case "blank":
      // A blank start leaves the method to the server (``auto``).
      return { ...none, autoMethod: true, expectedKeys: null,
        bruteForce: { ...bruteForce, key_sizes: DEFAULT_KEY_SIZES } };
    case "gocryptfs":
      return { ...none, reduce: GOCRYPTFS_RECIPE.reduce, bruteForce: GOCRYPTFS_RECIPE.bruteForce,
        nsweep: GOCRYPTFS_RECIPE.nsweep, expectedKeys: GOCRYPTFS_RECIPE.expectedKeys,
        autoMethod: GOCRYPTFS_RECIPE.autoMethod };
    case "scudo":
      return heapRecipePatch({ scudo: DEFAULT_SCUDO }, bruteForce);
    case "windowsHeap":
      return heapRecipePatch({ windowsHeap: DEFAULT_WINDOWS_HEAP }, bruteForce);
  }
}

/**
 * A heap recipe: the method it selects, no sweep or plugin (a heap method
 * refuses both), and stride 1 / exhaustive, because a secret can sit anywhere
 * in a chunk or block (the gocryptfs recipe would otherwise leave its stride
 * of 8 behind).
 */
function heapRecipePatch(
  method: Partial<Pick<PipelineFormValues, "scudo" | "windowsHeap">>,
  bruteForce: BruteForceParams,
): Partial<PipelineFormValues> {
  return { ...noHeapMethodPatch(), ...method, nsweep: null, emit: null,
    bruteForce: { ...bruteForce, stride: 1, exhaustive: true } };
}
