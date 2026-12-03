# Quick start

Choose the interface that fits your workflow. If you have a full memory image, start with [Memory images](image.md).

::::{grid} 2
:gutter: 3

:::{grid-item-card} Web UI
:link: web
:link-type: doc

Launch the FastAPI + React dockable workspace on `http://127.0.0.1:8080` with a single command.
:::

:::{grid-item-card} Command line
:link: cli
:link-type: doc

Run one-shot analysis, batch jobs, and pipeline stages from the terminal.
:::

:::{grid-item-card} MCP server
:link: mcp
:link-type: doc

Connect an MCP client to MemDiver. Use `memdiver_start` to find the tools and prompts for your task.
:::

:::{grid-item-card} Experiment harness
:link: experiment
:link-type: doc

Spawn target processes and collect memory dumps via `memslicer`, `lldb`, or `fridump` backends.
:::

:::{grid-item-card} Python library
:link: library
:link-type: doc

Import `memdiver` to open dumps, convert captures to `.msl`, or run an analysis from Python.
:::
::::

## Install

Requires **Python 3.11 or later**.

```bash
pip install memdiver
memdiver
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). Running `memdiver` without arguments is equivalent to `memdiver web`. Use `memdiver web --port N` to choose a port.

The base installation includes the web UI, CLI, Python library, MCP server, and TLS packet-capture oracle.

### Optional integrations

| Capability | Install |
|---|---|
| Full memory images, Linux profile reconstruction, and Volatility 3 plugins | `pip install "memdiver[image]"` |
| Live capture with MemSlicer and Frida tools | `pip install "memdiver[capture]"` |
| Marimo sandbox and case notebooks | `pip install "memdiver[marimo]"` |
| Agent chat in the web UI | `pip install "memdiver[agent]"` |
| Disassembly | `pip install "memdiver[disasm]"` |
| Marimo, Volatility 3, disassembly, and agent chat together | `pip install "memdiver[all]"` |

Install `capture` and `marimo` in separate environments because their WebSocket dependencies conflict. The `all` extra contains Marimo and does not include `capture` or `image`.

Use the table to check requirements for native tools and libraries.

| Capability | Needs |
| --- | --- |
| ML-KEM / hybrid MSL encryption | the **liboqs C library**. Use a preinstalled liboqs 0.11.0 or later with the requested mechanism enabled. If no library is found, `liboqs-python` can download and build it into `~/_oqs` using Git, CMake, and a C compiler. |
| `memdiver experiment` (Frida) | The `capture` extra and permission to attach to the target process. |
| `memdiver experiment` (LLDB) | **LLDB from your OS** — Xcode Command Line Tools on macOS, `apt install lldb` on Debian/Ubuntu. |

LLDB is installed via the operating system (Xcode on macOS, `apt install lldb` on Debian/Ubuntu). `memdiver experiment` exits gracefully with an install hint when no backend is present.

```{toctree}
:hidden:

web
cli
mcp
experiment
library
image
```
