"""Agent-facing row caps and budgets shared by the MCP tool families.

Moved verbatim out of ``create_server`` (H12 move-only split).
"""

# Agents get a smaller default row cap than the 1000 of CLI/REST: a SQL
# result lands in the model's context window.
MCP_CASE_QUERY_LIMIT = 200
# Rows land in the model's context window: a smaller default than REST/CLI.
MCP_KEYFINDER_LIMIT = 200
MCP_YARA_LIMIT = 200
MCP_STRINGS_LIMIT = 200
# An agent's vol3_run echoes few rows (they land in its context) and has a
# bounded budget: there is no TaskManager in this stdio process.
MCP_VOL3_MAX_ROWS = 200
MCP_VOL3_ROW_LIMIT = 10_000
MCP_VOL3_TIMEOUT_S = 120.0
