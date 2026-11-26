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

```bash
pip install memdiver                 # library, CLI, Web UI, MCP server, and pcap oracle
pip install "memdiver[marimo]"       # + Marimo sandbox and case notebook
pip install "memdiver[image]"        # + memory images and Linux ISF profiling
pip install "memdiver[all]"          # + Marimo, Volatility 3, disassembly, and agent chat
pip install "memdiver[docs]"         # + Sphinx toolchain for building this site
pip install "memdiver[dev]"          # + pytest and contributor tooling
```

The base installation includes the library, CLI, Web UI, MCP server,
and pcap oracle. The legacy extras `api`, `mcp`, `pcap`, `experiment`,
and `crypto` add no dependencies.

Use the table to check requirements for native tools and libraries.

| Capability | Needs |
| --- | --- |
| ML-KEM / hybrid MSL encryption | the **liboqs C library**. `liboqs-python` builds it into `~/_oqs` on first use, so **cmake + a C compiler** must be present. Without them, ML-KEM reports unavailable and only `KeyEncap=None` and X25519 are offered. |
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
