---
myst:
  html_meta:
    "description lang=en": "Interactive platform for identifying and analyzing data structures in memory dumps."
---

# MemDiver

```{image} _static/logo_simple.svg
:alt: MemDiver logo
:width: 200px
:align: center
```

**Interactive platform for identifying and analyzing data structures in memory dumps.**

:::{note}
MemDiver compares memory dumps from separate runs of the same program to
locate, verify and extract cryptographic keys. The Memory Slice paper
(Baier and Lambertz, *Digital Threats: Research and Practice*, 2026,
[doi:10.1145/3848418](https://doi.org/10.1145/3848418)) describes the method.
:::

## What it does

Use MemDiver to inspect a memory dump or compare captures from multiple
runs. Search for known bytes, measure entropy, or compare regions for
changes. Use structure definitions and heap analysis to put a match in
context.

The browser workspace displays the bytes and the evidence from each analysis.
Use the optional Marimo sandbox for notebook workflows. The MCP server gives
tool clients access to the same analysis engine.

## Get started

::::{grid} 2
:gutter: 3

:::{grid-item-card} 🚀 Quick start
:link: quickstart/index
:link-type: doc

Install MemDiver and run the web UI, CLI, MCP server, or experiment harness in under five minutes.
:::

:::{grid-item-card} 🧭 User guide
:link: user_guide/web_ui_tour
:link-type: doc

Tour the workspace, learn the CLI and the MCP server, export keys, run Volatility 3 plugins, and configure the server.
:::

:::{grid-item-card} 🏗️ Architecture
:link: architecture/index
:link-type: doc

Walk through the twelve subsystems: `core`, `app`, `engine`, `harvester`, `msl`, `architect`, `algorithms`, `api`, `mcp_server`, `heap`, `ui`, `frontend`.
:::

:::{grid-item-card} 🔬 Algorithms &amp; views
:link: algorithms/index
:link-type: doc

Reference pages for the detection algorithms and the nine visualization views.
:::

::::

## At a glance

| Surface | Count | Location |
|---|---|---|
| Detection algorithms | **15** (8 generic + 7 key finders) | `algorithms/` |
| CLI subcommands | **57** | `cli/` |
| FastAPI routers | **31** + 2 WebSockets | `api/routers/` |
| MCP server | **139** tools · **8** prompts · **4** resource templates | `mcp_server/` |
| Exporters | YARA · JSON · Volatility3 | `architect/` |
| Dump backends | `memslicer` · `lldb` · `fridump` | `core/dump_driver.py` |
| Visualization views | **9**: 5 in the web UI, 4 in the Marimo app | `frontend/` + `ui/` |

See [Architecture](architecture/index.md) for how MemDiver stores cases and runs analyses, and [Plugin synthesis](vol3/SYNTHESIS.md) for how it generates Volatility 3 plugins.

```{toctree}
:maxdepth: 2
:caption: Getting started
:hidden:

quickstart/index
```

```{toctree}
:maxdepth: 2
:caption: User guide
:hidden:

user_guide/index
```

```{toctree}
:maxdepth: 2
:caption: Heap analysis
:hidden:

heap/index
```

```{toctree}
:maxdepth: 2
:caption: Volatility 3 plugins
:hidden:

vol3/index
```

```{toctree}
:maxdepth: 2
:caption: Architecture
:hidden:

architecture/index
```

```{toctree}
:maxdepth: 1
:caption: Design notes
:hidden:

design/large_dumps_and_memory
design/capture-workflow-visual-review
```

```{toctree}
:maxdepth: 1
:caption: Reference
:hidden:

algorithms/index
visualizations/index
file_formats/index
oracle/index
api_reference/index
```

```{toctree}
:maxdepth: 1
:caption: Project
:hidden:

contributing/index
release_notes
languages/index
```
