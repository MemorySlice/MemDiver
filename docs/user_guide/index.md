# User guide

Use the [evidence table](../index.md#start-with-the-evidence-you-have) to choose
a workflow for your capture. Use the web UI tour to learn the workspace.
The pages below explain tasks on the web UI, the CLI, and the MCP server.

| Page | What it covers |
|---|---|
| [Web UI tour](web_ui_tour.md) | Open a capture, inspect its bytes, and follow an analysis to its results in the browser. |
| [CLI reference](cli_reference.md) | The `memdiver` subcommands and their common flags, generated from the argparse parser. |
| [Auto-floor](auto_floor.md) | Test candidates across a range of variance floors and see which candidate the oracle verifies. |
| [MCP server](mcp_reference.md) | The MCP hub: what the server is, how to start and connect it, the tool families, the prompts and the resource templates. |
| [Agent chat panel](agent_chat.md) | Ask a model about the active case, capture or finding through the MemDiver MCP tools. |
| [Key-log export](keylog_export.md) | Export recovered TLS secrets in the NSS key-log format for Wireshark or tshark. |
| [Locating a known key](locate_key.md) | Search one or more dumps for an exact byte sequence and get one verdict for the set. |
| [Heap analysis and heap consensus](../heap/index.md) | Allocators, heap methods and block consensus. This section has its own pages. |
| [Volatility 3 inside MemDiver](vol3.md) | Read a full memory image through Volatility 3 and keep each result as a table in a case. |
| [Learning plugins: synthesis](../vol3/SYNTHESIS.md) | Learn a Volatility 3 plugin from N dumps with a byte anchor or a [pointer path](../vol3/POINTER_PATHS.md), and prove it on a held-out dump or [sibling process](../vol3/SIBLINGS.md). This section has its own pages. |
| [The ISF workbench](isf_workbench.md) | Make and check the kernel profile (ISF) that Volatility 3 needs to read kernel structures. |
| [The case explorer notebook](notebook.md) | Inspect a case in a Marimo notebook with `memdiver notebook`. |
| [Key finders](keyfinders.md) | What each key finder detects, the traps that give wrong answers, and the path to a verified key. |
| [Object model](object_model.md) | Learn the memory layout around a verified value from N dumps, then find it in one dump. |
| [Path sandbox](sandbox.md) | Limit the paths that the CLI, the MCP server and the REST API can read. |
| [Configuration](configuration.md) | Server settings, analysis settings and environment variables. |

```{toctree}
:maxdepth: 1

web_ui_tour
cli_reference
auto_floor
mcp_reference
agent_chat
keylog_export
locate_key
vol3
isf_workbench
notebook
keyfinders
object_model
sandbox
configuration
```
