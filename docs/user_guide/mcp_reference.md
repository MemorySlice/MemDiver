# MCP server

MemDiver includes a Model Context Protocol (MCP) server.
An AI agent in an MCP client (for example Claude Code or Claude Desktop) uses it to analyze dumps.
The tools use the same services as the CLI and the Web API.
The server has 141 tools in 23 tool families, 8 prompts and 4 resource templates.

This page is the start point for MCP. The other MCP pages have one role each:

| Page | Role |
|---|---|
| [MCP quickstart](../quickstart/mcp.md) | Start the server and connect a client in 5 minutes. |
| [MCP tool reference](../api_reference/mcp_tools.md) | Each tool with its purpose and its main parameters, and the conventions that many tools share (error body, region filter, memory budget, heap awareness). |
| [MCP server internals](../architecture/mcp_server.md) | Module layout, tool registration, result presentation, path checks. |

## Start the server

The MCP server is part of the base install. Start it with this command:

```bash
memdiver mcp
```

| Option | Effect |
|---|---|
| (none) | Use the stdio transport. This is the default and the correct transport for Claude Code and Claude Desktop. |
| `--sse` | Use the Server-Sent Events (SSE) transport. The listener binds to `127.0.0.1`. |
| `--port PORT` | Set the SSE port (default `8080`). |
| `-v`, `--verbose` | Show more log output. |

```bash
memdiver mcp --sse --port 8080
```

## Connect a client

The client starts `memdiver mcp` as a child process and talks to it over stdio.

For Claude Code, add the server with this command:

```bash
claude mcp add memdiver -- memdiver mcp
```

For Claude Desktop, add this block to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or to the equivalent file on your operating system or editor:

```json
{
  "mcpServers": {
    "memdiver": {
      "command": "memdiver",
      "args": ["mcp"]
    }
  }
}
```

Restart the MCP client. The MemDiver tools then show in the tool picker of the client.
To list the tools, use the tool picker or a `tools/list` request.

The web UI Assistant also uses these tools. See [](agent_chat.md).

## Security

- The MCP server is for local use only. It does no authentication. Do not expose the SSE port to networks that you do not trust.
- Set `MEMDIVER_ALLOWED_ROOTS` to enable the path policy. Reads use the admitted roots. Writes use the MemDiver home and the upload directory. See the [path sandbox](sandbox.md).
- `brute_force` and `n_sweep` load user Python oracles through `engine.oracle.load_oracle`. This function refuses group-writable and world-writable paths. It logs the sha256 fingerprint of the loaded oracle.
- `vol3_run` and `vol3_check` run a `source` plugin in-process without a sandbox. The server logs its SHA-256.

## Tool families

The server registers the tools in families, in this order. Each link goes to the table of that family in the tool reference.

| Family | Tools | Use it to | Reference |
|---|---|---|---|
| `dataset` | 6 | List a dataset, its phases and protocols. Set the session region filter. Run library analysis. | [Dataset and session](../api_reference/mcp_tools.md#dataset-and-session) |
| `dump_inspect` | 9 | Read hex, entropy, strings and MSL session metadata (processes, modules, handles). | [Dump inspection](../api_reference/mcp_tools.md#dump-inspection) |
| `heap` | 6 | Detect the allocator and examine heap blocks, free lists and byte roles. | [Heap analysis](../api_reference/mcp_tools.md#heap-analysis) |
| `annotations` | 4 | Record, correct and withdraw conclusions about a capture. | [Annotations](../api_reference/mcp_tools.md#annotations) |
| `case` | 7 | Create a case, export dumps into Parquet tables and query them with SQL. | [Case data lake](../api_reference/mcp_tools.md#case-data-lake) |
| `keyfinders_yara` | 8 | Scan dumps with key finders and YARA rules. Store YARA rules. | [Key finders and YARA rules](../api_reference/mcp_tools.md#key-finders-and-yara-rules) |
| `isf` | 13 | Build and test an ISF kernel profile by hand. | [ISF profile workbench](../api_reference/mcp_tools.md#isf-profile-workbench) |
| `code_strings` | 6 | Disassemble code, make a strings table and run detector fixtures. | [Code, strings and detector fixtures](../api_reference/mcp_tools.md#code-strings-and-detector-fixtures) |
| `image` | 8 | Open views of a full memory image, list processes, translate addresses and compare sibling processes. | [Memory images](../api_reference/mcp_tools.md#memory-images) |
| `vol3` | 18 | Run, write, store and test Volatility 3 plugins. Synthesize and discover plugins. | [Volatility 3 plugins](../api_reference/mcp_tools.md#volatility-3-plugins) |
| `format_oracles` | 3 | Select and configure a shipped format oracle. | [Format oracles](../api_reference/mcp_tools.md#format-oracles) |
| `vol3_dev` | 3 | Run a plugin with the stock `vol` launcher, on an image or on a view, and score it against ground truth. | [Volatility 3 launcher and referee](../api_reference/mcp_tools.md#volatility-3-launcher-and-referee) |
| `structure` | 7 | Read MSL blocks, connections, module index, import provenance and structure overlays. | [MSL structure](../api_reference/mcp_tools.md#msl-structure) |
| `dump_import` | 2 | Convert a dump to `.msl` and preview the import. | [Format conversion](../api_reference/mcp_tools.md#format-conversion) |
| `pipeline_stages` | 10 | Run the key-hunt pipeline stages or the full pipeline. | [Pipeline stages](../api_reference/mcp_tools.md#pipeline-stages) |
| `dump_inspect_raw` | 4 | Read raw bytes, translate addresses, search bytes and read page states. | [Raw reads and address translation](../api_reference/mcp_tools.md#raw-reads-and-address-translation) |
| `consensus` | 6 | Build a consensus over N dumps and read aligned windows. | [Consensus](../api_reference/mcp_tools.md#consensus) |
| `artifact_model` | 5 | Learn an object layout and export it as a plugin. | [Object models](../api_reference/mcp_tools.md#object-models) |
| `export` | 4 | Select the variance floor and export patterns and key logs. | [Floor selection and export](../api_reference/mcp_tools.md#floor-selection-and-export) |
| `locate` | 2 | Find a secret that you already have across N dumps. | [Known secret search](../api_reference/mcp_tools.md#known-secret-search) |
| `detectors` | 4 | Make, run and score detectors for a known secret. | [Detectors](../api_reference/mcp_tools.md#detectors) |
| `pcap` | 3 | Read a packet capture and verify a candidate key against it. | [Packet captures](../api_reference/mcp_tools.md#packet-captures) |
| `experiment` | 3 | Verify a key, run a full experiment and capture a dump. | [Verification, experiments and capture](../api_reference/mcp_tools.md#verification-experiments-and-capture) |

## Prompts (playbooks)

The server registers 8 MCP prompts. Each prompt gives a numbered procedure.
The procedure names the tools and parameters, the checks to do on each result, and the problems found on real data.
All arguments are optional. The prompt puts the values that you supply into the steps.
Get `memdiver_start` first.

| Prompt | Arguments | For |
|---|---|---|
| `memdiver_start` | none | What MemDiver is, the playbook list, the resources and the conventions. Get this first. |
| `vol3_inside_memdiver` | `image_path`, `case` | Open an image, find a profile, run Volatility 3 plugins, query and annotate rows. |
| `vol3_plugin_dev` | `case`, `view_path` | Make, store, check, run and test a Volatility 3 plugin with fixtures. |
| `isf_workbench` | `image_path`, `case`, `draft` | Build an ISF kernel profile by hand when the automatic search fails. |
| `image_to_process_keys` | `image_path`, `case`, `pid` | Process, `.msl`, heap, key finders, oracle verification. |
| `n_image_variance` | `corpus_dir` | Cohorts, consensus and anchor consensus across N dumps. |
| `object_model_from_keylog` | `corpus_dir`, `keylog` | Key log, layout, artifact model, exported plugin, held-out validation. |
| `code_evidence` | `image_path`, `function` | Which struct fields a kernel function touches, joined to an ISF. |

## Resources

Four read-only resource templates serve case state as JSON. URL-encode the case directory.
The resources use the same read sandbox as the tools ([](sandbox.md)). A denial returns the same structured JSON error.

| URI | Content |
|---|---|
| `memdiver://case/{case_dir}/manifest` | Inventory of a case (as `case_manifest`). |
| `memdiver://case/{case_dir}/schema` | Schema of a case (as `case_schema`). |
| `memdiver://case/{case_dir}/annotations/{capture}` | Current annotations of one capture. |
| `memdiver://case/{case_dir}/isf/{capture}/{draft}` | Materialized summary of one ISF draft. |

## Result budget (opt-in)

Set `MEMDIVER_MCP_RESULT_BUDGET=<bytes>` to limit the size of each tool result in UTF-8 bytes.
The server raises a smaller positive value to 1024. No value or `0` turns the budget off. When the budget is off, the results do not change.

The server makes a larger result smaller in a fixed sequence:

1. It keeps the scalar keys.
2. Each list keeps its first K items and gets `<key>__truncated: {"kept", "total"}`.
3. It applies the same steps one level into nested objects.
4. If the result is still too large, the largest values become `{"omitted_bytes": n}`.

A truncated result always has a top-level `_result_budget` object (`budget`, `original_bytes`, `returned_bytes`, `hint`).
When the tool has its own `limit` and `offset` parameters, the hint names them.
The server cuts text that is not JSON and adds a marker line.
For a structured error that is too large, the server first shortens its strings. The budget applies after the read sandbox ([](sandbox.md)).

## Where to go next

- For a full memory image in place of a process dump, see [](../quickstart/image.md), [](vol3.md), [](isf_workbench.md), [](keyfinders.md) and [](object_model.md).
- For a known key, see [](locate_key.md). For heap analysis, see the [heap section](../heap/index.md).
- For the tool code, see `mcp_server/tool_families/`. Each module has one `register(mcp, ctx)` function. [MCP server internals](../architecture/mcp_server.md) explains the layout.
