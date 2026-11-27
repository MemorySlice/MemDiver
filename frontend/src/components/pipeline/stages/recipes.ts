/** Published pipeline recipes, shared by the Recipe stage and the wizard. */

export const GOCRYPTFS_RECIPE = {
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
