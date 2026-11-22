"""MCP tools: structure, xref and format tools.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

from typing import Optional

from .. import tools_inspect, tools_xref
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: structure, xref and format tools."""
    _session = ctx.session

    # The case_schema resource moved to mcp_server/resources.py (T6.1): resources
    # bypass guard_tool, so it now runs behind the read sandbox with its siblings.
    # @mcp.resource("memdiver://case/{case_dir}/schema",
    #               name="case_schema", mime_type="application/json",
    #               description="Schema of a case; URL-encode the case directory.",
    #               security=ResourceSecurity(reject_absolute_paths=False))
    # def case_schema_resource(case_dir: str) -> str:
    #     return json.dumps(tools_case.case_schema_result(case_dir).payload)

    @mcp.tool()
    def get_connections(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """List network connections in an MSL file (pid/family/protocol/addrs)."""
        return tools_inspect.connections_result(
            _session, msl_path, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def get_module_index(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """List MODULE_LIST_INDEX entries in an MSL file (uuid/base/size/path)."""
        return tools_inspect.module_index_result(
            _session, msl_path, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def get_import_provenance(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """List IMPORT_PROVENANCE records of an MSL file with the note parsed.

        Each record has source format/tool/size/hash, the raw note, the kept
        region categories, excluded region/byte totals and, for a materialized
        copy, materialized=true plus the original EoC hash. Empty for non-.msl.
        """
        return tools_inspect.import_provenance_result(
            _session, msl_path, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def get_blocks(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """List all blocks in an MSL file grouped by category."""
        return tools_inspect.blocks_result(
            _session, msl_path, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def detect_format(
        dump_path: str, offset: int = 0,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Detect the binary format at an offset in a dump's raw container."""
        return tools_inspect.detect_format_result(
            _session, dump_path, offset, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def get_cross_references(msl_path: str) -> str:
        """Resolve cross-references for an MSL file in its directory."""
        return tools_xref.get_cross_references_result(_session, msl_path)

    @mcp.tool()
    def identify_structure(
        dump_path: str, offset: int = 0, protocol: str = "",
    ) -> str:
        """Identify data structure at offset in a dump file."""
        return tools_xref.identify_structure_result(_session, dump_path, offset, protocol)
