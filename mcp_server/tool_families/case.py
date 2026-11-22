"""MCP tools: case.* data lake.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

from typing import Any, List, Optional

from memdiver.app import tools_case

from ..path_guard import _roots as _sandbox_roots
from ._limits import MCP_CASE_QUERY_LIMIT
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: case.* data lake."""
    _session = ctx.session

    # -- case.* : the case data lake (Parquet tables + read-only SQL) ---------
    @mcp.tool()
    def case_init(case: str) -> str:
        """Create (or re-open) a case. A bare name means ~/.memdiver/cases/<name>."""
        return tools_case.case_init_result(case)

    @mcp.tool()
    def case_status(case_dir: str) -> str:
        """Manifest, tables (runs, row counts) and annotation captures of a case."""
        return tools_case.case_status_result(case_dir)

    @mcp.tool()
    def case_manifest(case_dir: str) -> str:
        """Inventory of a case: views, images (exists/size), .msl captures, annotations, ISF drafts/exports, plugins, tables."""
        return tools_case.case_manifest_result(
            case_dir, read_roots=_sandbox_roots(getattr(_session, "dataset_root", None)))

    @mcp.tool()
    def case_schema(case_dir: str) -> str:
        """Columns, types, location mappings, runs and rows per table.

        Every table carries capture_id, image_sha256, pid, space, addr, size,
        run_id; analysis-record entries are queryable as ``annotations``.
        """
        return tools_case.case_schema_result(case_dir)

    @mcp.tool()
    def case_query(
        case_dir: str, sql: str, limit: int = MCP_CASE_QUERY_LIMIT,
        params: Optional[List[Any]] = None,
    ) -> str:
        """Run ONE read-only SELECT over the case tables (DuckDB SQL).

        Anything but a single SELECT is refused. Bind values with positional
        ``?`` placeholders via ``params`` rather than formatting them into the
        SQL. Rows are capped at ``limit``; ``truncated`` says whether more
        existed. Call ``case_schema`` first for table and column names.
        """
        return tools_case.case_query_result(case_dir, sql, limit, params)

    @mcp.tool()
    def context_at(
        case_dir: str, location: dict, length: int = 1,
        dump_path: Optional[str] = None, tables: Optional[List[str]] = None,
    ) -> str:
        """What contains this address? Table rows and annotations, outermost first.

        ``location`` is a dict like ``{"space": "kernel_va", "value": 4096,
        "capture_id": "<id>", "pid": 1}``; ``capture_id`` is required. One
        range-containment query over every case table (VMAs, modules, heap
        chunks, ...) plus the current annotations. With ``dump_path`` the
        result also reports how much of ``[value, value+length)`` the capture
        holds, when the dump supports it.
        """
        return tools_case.context_at_result(
            case_dir, location, length, dump_path, tables)

    @mcp.tool()
    def case_export(case_dir: str, dump_path: str, what: Optional[List[str]] = None,
                    run_id: Optional[str] = None) -> str:
        """Export a dump's tables into a case (so ``case_query``/``context_at`` see them).

        ``dump_path`` is an ``.mdview`` image view or an ``.msl``. ``what`` is
        ``["auto"]`` (default: view regions for a view; regions, page states and
        heap chunks for an ``.msl``, heap skipped when no allocator is found) or any
        of ``view_regions``, ``msl_regions``, ``page_states``, ``heap_chunks``.
        Runs inline and blocks on a large image. Returns the registered tables
        (``table``, ``run_id``, ``rows``, ``path``) and a ``skipped`` list.
        """
        return tools_case.case_export_result(
            case_dir, dump_path, tuple(what or ("auto",)), run_id)
