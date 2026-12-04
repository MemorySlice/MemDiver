# api/

FastAPI backend. Serves the built React bundle at `/` and the Marimo notebook at `/notebook` (when installed). It mounts 31 routers under `/api/*` and two WebSockets: `/ws/tasks/{task_id}` and `/ws/agent/{chat_id}`.

## Routers

| Prefix | Responsibility |
|---|---|
| `/api/dataset` | Scan, list protocols, list phases. |
| `/api/analysis` | Run, consensus, verify-key, auto-export. |
| `/api/inspect` | Hex, entropy, strings, structure overlay, VAS, module / process / connection / handle tables. |
| `/api/heap` | Heap allocator analysis: allocator detection (`/detect`), whole-heap overview (`/summary`), paged/filtered chunk table (`/chunks`), chunk containing a VA or offset (`/chunk-at`), walked free lists (`/free-lists`), byte-role runs of a view window (`/roles`). Errors use the global `{error, code, category}` contract. |
| `/api/sessions` | `.memdiver` session CRUD. |
| `/api/tasks` | Background-task status + cancellation. A pipeline task record (`GET /api/tasks/{id}`, `GET /api/tasks/`, `GET /api/pipeline/runs/{id}`) carries an optional `run_summary`: `{"escalation"?: {verdict, hit_tier, inconclusive_reason, assumptions, offset, phi_star, phi0, coverage}, "emit"?: {template, refusal: {code, message}}}`, never key bytes. It is omitted when the run had neither an escalation nor an emit refusal, so default records are unchanged. The web UI rehydrates the escalation verdict and the emit refusal from it after a page reload. |
| `/api/dumps` | Multipart upload → MSL convert. |
| `/api/pcaps` | Packet-capture upload (`upload_dir/pcaps/`, 512 MiB cap), `validate` (arm) and `locate-field`. See [](../oracle/pcap_oracle.md). |
| `/api/path` | Browse and discover files. `POST /capture-preflight` checks whether selected MSL process captures share page coordinates. It reports executable identity separately. |
| `/api/image` | Probe images, select a profile, open a kernel or process view, and extract processes. `POST /capture-folder` checks a directory of images. `POST /extract-folder` starts extraction for the selected images. |
| `/api/vol3` | Run Volatility plugins, manage case source and versions, and register a reviewed synthesis result. |
| `/api/structures` | Structure library + Kaitai import/export. |
| `/api/architect` | Static check, pattern generate, export (YARA / JSON / Vol3). |
| `/api/consensus` | Incremental Welford consensus sessions. |
| `/api/algorithms` | `GET /availability` — which algorithms can run, and why not. |
| `/api/oracles` | BYO-oracle registry: bundled examples (`GET /examples`, `POST /examples/{filename}/load`, `POST /examples/{filename}/suggest-config`), upload / arm / delete, `dry-run` and `smoke-test`, and the oracle-directory switch (`GET /status`, `POST /enable`, `DELETE /orphans`). Upload, example-load and `DELETE /orphans` answer 503 until an oracle directory is enabled — from the UI or pinned by `MEMDIVER_ORACLE_DIR`. See [Directories chosen in the UI](../user_guide/configuration.md#directories-chosen-in-the-ui). |
| `/api/pipeline` | Phase-25 pipeline orchestration. `POST /run` with `scudo: {"allocator": "auto" \| "scudo"}` runs the Android Scudo method instead of the positional consensus: the first source is the reference and the run ends at brute-force. Plugin generation is supported: `emit` (`true` or an object, with `false` counted as unset) adds the `emit_plugin` stage with the Scudo block plugin, and `emit.test_pcaps` gives one capture or `null` per dump. An `emit.template` of `anchor` or `proven` answers 400 `scudo.plugin_unsupported`. Combined with `nsweep`, an explicit `escalate: true`, a region filter or `reduce` thresholds, 400 `scudo.unsupported_option` (the default escalation is not applied to a Scudo run). `windows_heap: {"allocator": "auto" \| "segment_heap" \| "nt_heap"}` runs the Windows heap-block method the same way, with the codes `winheap.plugin_unsupported` and `winheap.unsupported_option` (`scudo` and `windows_heap` together are refused), `go_heap: {"allocator": "auto" \| "golang"}` runs the Go heap-slot method with `goheap.plugin_unsupported` / `goheap.unsupported_option` (two different methods, or a `method` naming another method than the params object given, answer 400 `pipeline.method_conflict`). `method` (`auto` \| `positional` \| `windows_heap` \| `go_heap` \| `scudo`, unset = `auto`) names the method. On `auto` with no params object the server picks `windows_heap`, `go_heap`, `scudo` or `positional` from the dumps (the order in [Choose a heap method](../heap/index.md#choose-a-heap-method)) (`positional` whenever `nsweep`, `emit` (other than `false`), an explicit `escalate: true`, a region filter or any `reduce` field is set), and the run summary / task `run_summary` carry `method_effective`, `method_source` (`explicit` \| `auto`) and `method_reason`. The method is resolved before the job is queued, so the `POST /run` response already carries the same three fields (next to `task_id`, `status`, `oracle_sha256`), and so do the task record's `params` while the run is in flight. The seeded `stages` match it (no `consensus` stage for a heap method). `POST /api/pipeline/method-suggestion` (`dump_paths`) answers what `auto` picks: `windows_heap`, `go_heap`, `scudo` or `positional`. A positional run defaults to `reduce.order = "rank"` and `escalate = true`. `expected_keys` (>= 1, a minimum: at least N keys) also escalates when brute force verified fewer distinct keys, and the escalation then keeps every additional distinct key it verifies. The run summary carries `run_verdict` (`verdict`, `verdict_label`, `verdict_source`, `verdict_reason`, `exit_code`, `expected_keys`, `keys_found`, `keys_short`, `warnings`) and, after an escalation that added keys, `hits_path` points at `escalate/hits.json` (artifact `escalate_hits`). |
| `/api/experiment` | SPA experiment runner — spawn target, dump, analyze per tool, verify, emit Volatility3 plugins. |
| `/api/scan` | Run an emitted YARA rule over dumps (`/yara`), score its firings against known key intervals (`/score`), and run an emitted Volatility3 plugin (`/verify-plugin`). |
| `/api/settings` | User-chosen server settings persisted in `<memdiver home>/config.json`: `upload-dir` (GET/POST), file-browser `favourites` (GET/POST/DELETE) and `last-dir` (GET/PUT). |
| `/api/docs` | Serves the repo's `docs/*.md` to the SPA's in-app help links. |
| `/api/agent` | Agent chat: status, settings, provider model lists, playbooks, and chat create / delete. The live chat runs on `/ws/agent/{chat_id}`. |
| `/api/annotations` | Read and update the versioned annotation record of a capture (list, `add`, `supersede`, `retract`). |
| `/api/case` | Create, inspect, query and populate analysis cases (`init`, `status`, `manifest`, `schema`, `query`, `context-at`, `export`). |
| `/api/detector-fixtures` | YARA and key-finder fixtures: list, `run` (`pass` / `fail` / `indeterminate`), store and retire. |
| `/api/keyfinders` | List the key finders and scan captured memory for candidate keys (`/scan`). Large scans run as a task. |
| `/api/yara` | Check, store and run YARA rules against one capture (`/check`, `/scan`, `/rules`). |
| `/api/isf` | Probe image evidence and manage versioned ISF drafts (create, edit, compare, validate, export). |
| `/api/semantic` | Propose field layouts from multiple captures and build, export or validate artifact models. |
| `/api/disasm` | Disassemble the captured bytes at an address of one dump. |
| `/api/strings` | Return the strings in captured bytes (`/table`). Large requests run as a task. |
| `/ws/tasks/{id}` | WebSocket progress stream (ring buffer + HTTP fallback). The terminal frame for a task that ended in an earlier server life carries the record's `run_summary` as `extra`. |
| `/ws/agent/{chat_id}` | WebSocket for a live agent chat session. It checks the chat bind policy and the API token when one is set. |
| `/api/tasks/{id}/events` | HTTP backfill endpoint registered by the same WS router. It returns buffered events when the WebSocket ring has rolled past a client's last-seen sequence. |
| `/api/notebook/status` | Top-level status probe reporting whether the Marimo notebook mount at `/notebook` is available. |

## Progress bus

Background tasks run in a shared `ProcessPoolExecutor` with an `asyncio.Semaphore(1)` gating outer runs. Progress events (`stage_start`, `progress`, `stage_end`, `funnel`, `nsweep_point`, `oracle_tick`, `oracle_hit`, `artifact`, `done`, `error`) flow through a `ProgressBus` with per-task 512-event ring buffers.

## Memory-budget guard

Consensus-building routes estimate their peak memory and refuse when it exceeds the budget (`MEMDIVER_MEMORY_BUDGET_MB`, see [](../user_guide/configuration.md)). The refusal is a `CapabilityError` with `code: "memory_budget_exceeded"`, which the global handler in `api/main.py` maps to **HTTP 507** with a flat body (`api/memory_budget_errors.py`):

```json
{"error": "...", "code": "memory_budget_exceeded", "category": "PRECONDITION",
 "message": "...", "estimate_bytes": 123, "budget_bytes": 45, "details": {"operation": "...", "breakdown": {}, "source": "..."}}
```

Routes that translate other `CapabilityError`s to `{"detail"}` locally re-raise this one so it always stays a 507. To run anyway, re-send the same request with `force_memory: true` (the `MemoryOverrideFields` mixin). It is accepted by `/api/analysis/consensus`, `/consensus/aligned-window`, `/consensus/regions`, `/candidates`, `/auto-export`, `/run`, `/api/pipeline/run`, `/api/experiment/run` and `/api/consensus/begin`, where `force` remains an alias. Background tasks get `force_memory` in their params. A task that fails on the guard records `error` (the message) plus `error_info: {code, estimate_bytes, budget_bytes, details}` on its task record, and its terminal `error` event carries the same dict as `extra`.

## Persistence

Task records are atomically persisted to `<task_root>/<id>/record.json`. Orphan `PENDING` / `RUNNING` records are reset to `FAILED` on app restart.

Uploaded oracles are persisted as `<oracle_dir>/<uuid>.py` plus a `<uuid>.json` metadata sidecar, and are restored on restart (re-hashed against the stored sha256, and always restored **unarmed**). `.py` files without a sidecar are reported as `orphans` by `GET /api/oracles/status` and removed only on request (`DELETE /api/oracles/orphans`).

## Shutdown

`memdiver web` bounds uvicorn's graceful shutdown with `MEMDIVER_WEB_GRACEFUL_TIMEOUT_S` (default 10 s). The lifespan then closes the task manager, the oracle registry and the cached dump readers. The task manager's process-pool workers and `multiprocessing` manager child run a parent-death watchdog (`core/process_guard.py`), so they exit even if the server is killed with `SIGKILL`. Details: [Shutdown and child processes](../user_guide/configuration.md#shutdown-and-child-processes).

## Middleware

- **CORS** — `CORSMiddleware` with `allow_origins=settings.cors_origins` (default `["http://localhost:5173"]`, a literal `"*"` is dropped), credentials allowed, methods `GET`/`POST`/`PUT`/`DELETE`/`OPTIONS` (`PUT` is used by `PUT /api/settings/last-dir`, `PATCH` is not allowed), headers `Content-Type`/`Authorization`/`X-API-Key`.
- **GZip** — `GZipMiddleware` with `minimum_size=1000`.
- **Host allow-list** — `HostAllowListMiddleware` (pure ASGI, HTTP + WebSocket, always on) refuses any `Host` that is not `127.0.0.1`/`localhost`/`::1` (any port), `MEMDIVER_ALLOWED_HOSTS`, or a guarded non-loopback bind host, with `421` (DNS-rebinding defence).
- **Cross-site guard** — `CrossSiteRequestGuard` (pure ASGI, always on) refuses non-safe requests and WebSocket handshakes with `Sec-Fetch-Site: cross-site` or an `Origin` that is not same-origin with `Host`, not in `cors_origins` and not the Vite dev origin (`localhost`/`127.0.0.1` on `MEMDIVER_FRONTEND_PORT` / `FRONTEND_PORT` / `5173`) — loopback origins on other ports are refused (`403`), and non-empty bodies typed `text/plain`/form-urlencoded/missing (`415`). Both run outermost. See [Security model](../user_guide/configuration.md#security-model).
- **Read-path sandbox** — opt-in (`MEMDIVER_ALLOWED_ROOTS`). A router-level dependency (`api/path_policy.enforce_request_read_paths`) on every router taking read paths.
- **Token auth** — `ApiTokenAuthMiddleware` is a no-op unless `MEMDIVER_API_TOKEN` is set. Then every `/api`, `/ws` and `/notebook` route requires the token (`Authorization: Bearer …` or `X-API-Key: …`, and WebSockets can pass `?token=…`). `/health`, `/docs`, `/redoc`, `/openapi.json` and the static bundle stay open. `memdiver web` refuses a non-loopback `MEMDIVER_HOST` without a token unless `MEMDIVER_ALLOW_INSECURE` is set (`api/security.py`).

## Configuration

All settings come from `api/config.py` (`MEMDIVER_*` environment variables or `.env`). The full list, with defaults and effects, is in [](../user_guide/configuration.md).

## OpenAPI

`/docs` (Swagger), `/redoc` (ReDoc), `/openapi.json`.
