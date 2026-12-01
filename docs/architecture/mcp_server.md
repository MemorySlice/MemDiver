# mcp_server/

This page explains how the MCP server works inside.
For the start command, the client setup and the tool families, see the [MCP server hub](../user_guide/mcp_reference.md).
For each tool, see the [MCP tool reference](../api_reference/mcp_tools.md).

The server uses `MCPServer` from the MCP Python SDK. It registers tools, playbook prompts and case resources.
The tool bodies call the producers of the [`app/`](app.md) layer, which do not depend on a surface.

## Module layout

| Module | Role |
|---|---|
| `server.py` | `create_server()` makes the server, wraps each tool and calls the registration functions. `main()` runs the transport. |
| `tool_families/` | One module per tool family. Each module has a `register(mcp, ctx)` function. `__init__.py` holds the `FAMILIES` order. |
| `tool_families/_context.py` | `ToolContext`: the server session and the region filter resolver that each family gets. |
| `tool_families/_limits.py` | Default row limits and time limits for MCP tools. These limits are smaller than in the CLI and REST because the rows go into the context window of the model. |
| `presenters.py` | The MCP presenter. It turns a producer `ServiceResult` or a `CapabilityError` into the tool response. |
| `path_guard.py` | Checks the path arguments of each tool against the path sandbox. |
| `result_budget.py` | Applies the opt-in result budget (`MEMDIVER_MCP_RESULT_BUDGET`). |
| `prompts.py` | Registers the 8 playbook prompts. |
| `resources.py` | Registers the 4 case resource templates. |
| `tool_policy.py` | Classifies each tool as read or write for the approval step of the web UI Assistant. Tools that run supplied code need an approval for each call. |
| `session.py`, `key_material.py`, `tools.py`, `tools_inspect.py`, `tools_xref.py`, `tools_pipeline.py` | Deprecated aliases for the modules of the same name in `memdiver.app`. They keep old imports working. Use `memdiver.app` or the public `memdiver.services` interface in new code. |

## Registration

`create_server()` replaces `mcp.add_tool` with a wrapper. Then it calls `register_tool_families()`.
This function calls `register(mcp, ctx)` of each family in the `FAMILIES` order.
Do not change this order: `list_tools` returns the tools in registration order.

The wrapper does these steps for each tool:

1. It fills the allocator placeholders in the docstring (`@ALLOCATORS@`, `@ALLOCATOR_CHOICES@`, `@USER_DATA_ALLOCATORS@`) from the heap allocator registry.
2. It wraps the tool in the presenter.
3. It wraps the presented tool in the path guard.
4. It wraps the guarded tool in the result budget, when the budget is on.

After the tools, `create_server()` registers the prompts and the resources.

## Result and error presentation

A tool body returns its result or raises a `CapabilityError`. No tool body encodes JSON or catches errors itself.
`present_mcp_tool()` encodes the result as JSON and renders a `CapabilityError` one time.

| Tools | Error body |
|---|---|
| All tools except the original inspect tools | `mcp_error_payload()`: `error`, `code`, `category`, and `details` when present. The memory estimate and budget values are also copied to the top level. A path-guard denial uses the same shape. |
| `LEGACY_ERROR_BODY_TOOLS` (the original inspect tools) | `CapabilityError.to_coded_error_body()`: the flat body with the details merged at the top level and `code` when available. |

For a locked encrypted dump, the inspect presenter returns the key hint and `tag_status`.
The hint names the MCP parameters `key_file`, `passphrase` and `kem_key_file`.
The [tool reference](../api_reference/mcp_tools.md#error-body) shows the bodies that a client receives.

## Transport and authentication

- The transport is stdio by default. `--sse --port` selects Server-Sent Events. `main()` gives the host `127.0.0.1` and the port to `MCPServer.run()`.
- The server does no authentication. It is for local use only.
- When `MEMDIVER_ALLOWED_ROOTS` is set, `guard_tool()` checks each path argument against the read roots and the write roots, as the REST API does. When the policy is off, the guard does nothing.
- Tools in `CASE_READ_ONLY_TOOLS` need only the read roots for `case_dir`. Every other tool that takes `case_dir` can write to it, so it needs the write roots.
- The resources apply the same read-root check as the tools.

## Shared state

The server shares the dump and Memory Slice reader cache of the process in `app.reader_cache`. The API also gives access to it through `api.services.reader_cache`.
