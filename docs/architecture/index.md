# Architecture

The Web UI talks to the FastAPI server. The FastAPI routers, the CLI, the
MCP server, the Marimo notebook and the Python library all call the same
`app/` producers. The producers call the analysis packages, and those read
dumps through `core/` and `msl/`. The figure shows these layers from top to
bottom.

:::{figure} ../_static/figures/architecture/arch_layers.svg
:alt: A layered stack of five grey bands, numbered 1 to 5 from top to bottom. Band 1, Surfaces, holds the React SPA (frontend/), the Marimo notebook served at /notebook, the memdiver CLI (which also starts web, mcp and ui), the MCP server (mcp_server/) and the Python library (services.py). Band 2, Transport (web only), holds the FastAPI app in api/main.py with 31 routers in six families (data and dumps 8, analysis and consensus 6, pipeline and tasks 3, image, Vol3 and ISF 3, keys, oracles and rules 7, case, settings and agent 4), the WebSockets /ws/tasks/{id} and /ws/agent/{chat_id}, and the TaskManager with its progress_bus for background jobs. The SPA sends HTTP/JSON to FastAPI and gets progress back over a WebSocket; FastAPI hands background jobs to the TaskManager, and the TaskManager feeds the WebSockets. Band 3, app/ producers, holds app/pipeline/ with pipeline_runner and the task runners, app/agent_chat/ (the in-UI agent, an MCP client), and the shared producers app/tools_*.py and ToolSession, which return ServiceResult and raise CapabilityError (both defined in core/). The FastAPI routers call the shared producers; the Marimo notebook, the CLI, the MCP server and the library join one in-process line into the same producers; the TaskManager starts jobs in app/pipeline/. Both app/pipeline/ and the producers call band 4, Analysis packages: engine/ (consensus, the oracle that loads a BYO .py file, candidates and brute force, project_db, session_store, vol3_runner and vol3_subproc) on top, then heap/ (allocator detection, chunk walk, byte roles), architect/ (YARA, JSON and Vol3 emit; a dashed two-way arrow says engine/ and architect/ import each other), algorithms/ (registered algorithms and keyfinders/), oracles/ (format verifiers in oracles/formats/), isf/ (ISF drafts, struct walk) and analysis/ (case, record and fixture stores). An arrow labelled DumpSource leads to band 5, Core and IO: core/ (open_dump returns a DumpSource with raw, va and vas views), core/image/ (full-RAM images and .mdview views), msl/ (reader, writer, import_dump), and a faded harvester/ box marked standalone, not used by the pipeline. On the left, inputs from outside MemDiver: pcap or keylog files and a BYO oracle .py feed engine/; .msl captures from memslicer, ELF cores, minidumps, raw dumps and full-RAM images feed core/. On the right, files on disk: the run artifact directory (consensus/, candidates.json, hits.json) written by the producers; the DuckDB ProjectDB and the .memdiver SessionStore written by engine/; the case directory of Parquet tables written by analysis/. Volatility 3 sits outside MemDiver on the right; engine/ runs it as a subprocess, and its msl_layer plugin reads .msl files.
:width: 100%
:align: center

MemDiver's layers: every surface reaches the analysis code through the same `app/` producers.
:::

The numbers in the figure match this list:

1. **Surfaces.** The React workspace ([frontend](frontend.md)), the
   `memdiver` CLI, the [MCP server](mcp_server.md), the Marimo notebook
   ([ui](ui.md)) and the Python library (`services.py`). The CLI also starts
   the `web`, `mcp` and `ui` servers.
2. **Transport (web only).** The [FastAPI server](api.md) in `api/main.py`
   mounts 31 routers. Data and dumps: `dataset`, `dumps`, `path`, `inspect`,
   `structures`, `strings`, `disasm`, `annotations`. Analysis and consensus:
   `analysis`, `algorithms`, `consensus`, `heap`, `semantic`, `experiment`.
   Pipeline and tasks: `pipeline`, `tasks`, `sessions`. Images: `image`,
   `vol3`, `isf`. Keys, oracles and rules: `oracles`, `pcaps`, `keyfinders`,
   `yara`, `scan`, `architect`, `detector_fixtures`. Case, settings and
   agent: `case`, `settings`, `docs`, `agent_chat`. The `TaskManager` runs
   background jobs, and `/ws/tasks/{id}` streams their progress.
   `/ws/agent/{chat_id}` carries the in-UI agent chat.
3. **[`app/` producers](app.md).** One shared function per operation. It
   returns a `ServiceResult` or raises a `CapabilityError`. `app/pipeline/`
   holds `pipeline_runner` and the background task runners.
4. **Analysis packages.** The [engine](engine.md), [heap/](heap.md),
   [algorithms](algorithms.md) and the [Pattern Architect](architect.md),
   plus `oracles/`, `isf/` and `analysis/`. `engine/` and `architect/`
   import each other.
5. **Core and IO.** [core/](core.md) opens every dump with `open_dump` and
   reads it through a `DumpSource`. [msl/](msl.md) reads, writes and imports
   Memory Slice files. [harvester/](harvester.md) is a standalone package.
   The pipeline does not use it.

The allocator layer parses heap chunks and free lists and classifies bytes by
role. The engine uses those roles when it builds consensus and reports
candidates. See [heap/](heap.md).

```{toctree}
:hidden:

core
app
engine
harvester
msl
architect
algorithms
api
mcp_server
heap
ui
frontend
```
