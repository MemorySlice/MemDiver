# MCP server quickstart

Start the MemDiver MCP server and connect a client in 5 minutes.
For the tool families, the prompts, the resources and the security notes, see the [MCP server hub](../user_guide/mcp_reference.md).

## 1. Start the server

Run this command to start the server on stdio:

```bash
memdiver mcp
```

Stdio is the default transport. Claude Code and Claude Desktop use it.
For the Server-Sent Events (SSE) transport, run `memdiver mcp --sse --port 8080`.

## 2. Connect a client

For Claude Code, run this command:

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

Restart the MCP client. The MemDiver tools show in the tool picker.

## 3. Get the first playbook

Ask the client to get the MCP prompt `memdiver_start`.
This prompt tells what MemDiver is and lists the other playbooks, the resources and the conventions.
Then select the playbook for your task. The [prompt table](../user_guide/mcp_reference.md#prompts-playbooks) lists them.
