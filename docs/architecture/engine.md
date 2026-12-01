# engine/

The engine combines analysis algorithms, consensus, verification oracles,
and exporters. These components support both individual operations and
end-to-end pipelines.

## Pipelines

- `pipeline.AnalysisPipeline` — classic `consensus → search → DiffStore → optional verify`.
- `app/pipeline/pipeline_runner.run_pipeline` (lives in `app/`, not `engine/`) — worker-safe orchestrator over an ordered stage registry (`consensus → search_reduce → brute_force → escalate → nsweep → emit_plugin`, and the last three run only when enabled). It emits progress events onto an `mp.Queue`. See [Adding a pipeline stage](../contributing/adding_pipeline_stage.md).
- `candidate_pipeline.reduce_search_space` — composable `variance-mask` (floor `default_floor_for_n(N)` unless given, skipped below N = 3) `→ heap gate` (`heap_policy` `mask` / `user_data`, when heap roles are passed) `→ class gate` (only when `classes` are named) `→ aligned-mask` (block density) `→ entropy-coverage-mask`, then regions of at least `min_region` bytes, O(total_size) memory. The heap methods (`scudo`, `windows_heap`, `go_heap`) build no positional consensus and pair allocator blocks instead. Only `go_heap` applies these filters afterwards, inside its kept slots. See [Heap analysis](../heap/index.md).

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
