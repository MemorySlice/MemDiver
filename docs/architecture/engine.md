# engine/

The engine combines analysis algorithms, consensus, verification oracles,
and exporters. These components support both individual operations and
end-to-end pipelines.

## Pipelines

- `pipeline.AnalysisPipeline` — classic `consensus → search → DiffStore → optional verify`.
- `app/pipeline/pipeline_runner.run_pipeline` (lives in `app/`, not `engine/`) — worker-safe orchestrator over an ordered stage registry (`consensus → search_reduce → brute_force → escalate → nsweep → emit_plugin`, and the last three run only when enabled). It emits progress events onto an `mp.Queue`. See [Adding a pipeline stage](../contributing/adding_pipeline_stage.md).
- `candidate_pipeline.reduce_search_space` — composable `variance-mask` (floor `default_floor_for_n(N)` unless given, skipped below N = 3, see [How many dumps you need](../vol3/POINTER_PATHS.md#how-many-dumps-you-need)) `→ heap gate` (`heap_policy` `mask` / `user_data`, when heap roles are passed) `→ class gate` (only when `classes` are named) `→ aligned-mask` (block density) `→ entropy-coverage-mask`, then regions of at least `min_region` bytes, O(total_size) memory. The heap methods (`scudo`, `windows_heap`, `go_heap`) build no positional consensus and pair allocator blocks instead. Only `go_heap` applies these filters afterwards, inside its kept slots. See [Heap analysis](../heap/index.md).

The figure shows the stages of `run_pipeline`, the filter steps of `reduce_search_space`, and the files each stage writes.

:::{figure} ../_static/figures/architecture/pipeline_funnel.svg
:alt: Flow diagram of the pipeline stages. At the top left, N dumps of one program enter a decision diamond labelled method (step 1); a note says that auto is explained by the method chooser. The positional branch goes right to the consensus stage (step 2), a Welford mean and variance over N dumps, which writes the consensus folder with mean.npy, m2.npy, variance.npy, reference.bin, state.json, heap_roles.npz and consensus.json. Its variance.npy feeds the search_reduce funnel (step 3), drawn as six stacked gate bars that get narrower from top to bottom: variance mask, heap gate, class gate, aligned mask, entropy coverage and min_region. A side arrow from each gate points to a hatched dropped swatch that says what the gate removes: variance below default_floor_for_n(N), with the gate off when N is below 3; for heap_policy mask the allocator metadata and for user_data the non-user bytes; byte classes not in classes, with the gate off when no class is named; sparse block_size blocks under density_threshold; windows below entropy_threshold; and runs shorter than min_region. The funnel exit is a green kept regions box that writes search_reduce/candidates.json. The heap-method branch goes down from the diamond to a yellow, allocator-specific heap-block producer for scudo, go_heap and windows_heap; it skips the consensus, writes the same candidates.json file, and its run ends at brute_force. The bottom row runs from right to left. brute_force (step 4) tries key-size windows at a stride against an oracle, which is a bring-your-own oracle file or a pcap from outside MemDiver, and writes brute_force/hits.json with coverage_fraction. escalate (step 5) runs when brute force found no hit or fewer than expected_keys, and writes escalate/verdict.json, report.md and a merged hits.json. nsweep (step 6) runs only when requested and writes nsweep/report.json, .html and .md. emit_plugin (step 7) builds a Volatility 3 plugin from the hits and writes emit_plugin/<name>.py, <name>.yar and <name>_fields.json. A legend names the yellow allocator-specific fill, the green kept fill, the hatched dropped swatch, the folded-corner file on disk, and the stadium shape for things outside MemDiver.
:width: 100%
:align: center

The positional key hunt: each stage, the filter steps of the `search_reduce` funnel, and the files on disk.
:::

1. **Method.** `auto` picks `positional` or one heap-block method from the dumps. See [Choose a heap method](../heap/index.md#choose-a-heap-method).
2. **`consensus`.** A Welford fold over the N dumps writes the per-byte variance and the reference bytes under `consensus/`. Heap-block methods skip it.
3. **`search_reduce`.** `reduce_search_space` applies its filter steps in order and keeps regions of at least `min_region` bytes in `candidates.json`. A heap-block method writes this file with its own producer. See [Heap-block reduction](../heap_reduction/index.md).
4. **`brute_force`.** It tests every key-size window of each candidate with the oracle and writes `hits.json`. See [Oracles](../oracle/index.md).
5. **`escalate`.** On by default for a positional run. It runs a floor-free sweep when brute force verified no key or fewer than `expected_keys`, and it needs an oracle file (a pcap run has none). See [Auto-floor](../user_guide/auto_floor.md).
6. **`nsweep`.** Runs only when `nsweep` parameters are given.
7. **`emit_plugin`.** Runs only when `emit` is set and writes a Volatility 3 plugin, a YARA rule and the inferred fields. A heap-block run stops after step 4.

## Consensus

- `consensus.ConsensusVector` — per-byte variance across N dumps. Its incremental Welford API lets dumps stream.
- `consensus_msl` — ASLR-aware path that aligns regions via `core.region_align` before variance.

## Brute force &amp; sweep

- `brute_force.run_brute_force` — serial or spawn-safe `ProcessPoolExecutor` with per-worker oracle import.
- `nsweep.run_nsweep` — user-facing N-sweep harness emitting JSON / Markdown / Plotly HTML.

## Oracle &amp; verification

- `oracle.load_oracle` — dual-shape (`verify(bytes) -> bool` vs `build_oracle(config)` factory). It refuses world-writable paths and logs sha256 on stderr.
- `verification.AesCbcVerifier` — default verifier. `VERIFIER_REGISTRY` is the extension point.

## Exports

- `vol3_emit.emit_plugin_for_hit` — synthesizes a Volatility3 plugin from neighborhood variance + reference bytes via `architect.pattern_generator.PatternGenerator`.

## Persistence

- `project_db.ProjectDB` — DuckDB + Ibis append-only schema (`projects`, `dumps`, `analysis_runs`, `findings`).
- `session_store.SessionStore` — gzipped `.memdiver` session snapshots with schema versioning.

## Concurrency

MemDiver uses threads for I/O-bound work and a `spawn`-context `ProcessPoolExecutor` for CPU-bound oracle work. Engine hot-loops cancel cooperatively via `progress.check_cancel` / `progress.Cancelled`. `WorkerContext.is_cancelled()` checks for cancellation at stage boundaries.
