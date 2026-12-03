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

The figure shows the workflow in four steps: capture, normalise to `.msl`,
find candidates, then verify and export them. For the layers of the code
behind each step, see [](architecture/index.md).

:::{figure} _static/figures/overview/how_it_works.svg
:alt: Four grey columns, read left to right. Column 1, Capture, holds two inputs from outside MemDiver: N captures of one process (from memslicer, lldb or fridump, or an ELF core, minidump or raw dump) and a full RAM image (LiME, AVML or raw). Column 2, Normalise, holds one .msl file, the common format. The process captures reach it through the capture, experiment or import commands; the RAM image reaches it through image extract, once per process. Under the .msl file a note says that open_dump gives raw, va and vas views. Column 3, Find, holds five methods. The .msl file feeds four of them: differential consensus (variance over N dumps), the heap block methods scudo, go_heap and windows_heap (tinted as allocator-specific), keyfinders on one dump (keys), and locate-key (known key to where it lives). The RAM image feeds the fifth, image sibling-diff, which compares processes of one program in one image. All five send candidates to column 4, Verify and export, where an oracle (your own .py file, the pcap oracle or the format verifiers) checks them. A verified key goes to four output files: an NSS keylog for Wireshark, a YARA or JSON key pattern, a Volatility 3 plugin, and case tables in Parquet. A band across the bottom says that the same producers stand behind every surface: the web UI, the CLI, the MCP server and the Python library all call app/. A legend explains the stadium shape (outside MemDiver), the white box (MemDiver step), the yellow tint (allocator-specific) and the heavy box with a folded corner (file on disk).
:width: 100%
:align: center

How MemDiver turns memory captures into a verified key and files you can use in other tools.
:::

The browser workspace displays the bytes and the evidence from each analysis.
Use the optional Marimo sandbox for notebook workflows. The MCP server gives
tool clients access to the same analysis engine.

## Start with the evidence you have

| What you have | Your question | First step | What you get |
|---|---|---|---|
| A full memory image | Which process should I examine? | [List processes and open a process view](quickstart/image.md#the-path). | A process table in your case and a view of the selected process. You can also save its captured pages to an `.msl` file. |
| One process dump | Which bytes can contain key material? | [Run a key finder](user_guide/keyfinders.md#the-finders). | Candidate hits with their locations and information about scan coverage. |
| Comparable dumps or processes from the same program | Which memory regions differ between instances? | [Compare several dumps](user_guide/keyfinders.md#key-hunt-pipeline) or [compare sibling processes in one image](vol3/SIBLINGS.md). | The key hunt gives candidate regions for verification. The sibling comparison gives ranked regions for review. |
| A known byte sequence | Where does this value occur in process memory? | [Locate the known value](user_guide/locate_key.md). | Locations for exact matches and a verdict for the set of dumps. |

## Get started

::::{grid} 2
:gutter: 3

:::{grid-item-card} 🚀 Quick start
:link: quickstart/index
:link-type: doc

Install MemDiver and run the web UI, CLI, MCP server, or experiment harness in under five minutes.
:::

:::{grid-item-card} 🧭 User guide
:link: user_guide/index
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
| MCP server | **141** tools · **8** prompts · **4** resource templates | `mcp_server/` |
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
