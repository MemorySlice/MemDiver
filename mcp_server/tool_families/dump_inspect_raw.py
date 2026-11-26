"""Expose byte reads, searches, and page coverage through MCP."""

from typing import Optional

from .. import tools_inspect
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register additional byte and address inspection tools."""
    _session = ctx.session
    _session_region_filter = ctx.session_region_filter

    # ------------------------------------------------------------------
    # Additional inspect tools
    # ------------------------------------------------------------------

    @mcp.tool()
    def read_hex_raw(
        dump_path: str, offset: int = 0, length: int = 8192, view: str = "raw",
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        region_filter: Optional[str] = None,
    ) -> str:
        """Read bytes in the selected dump view and return Base64.

        For Memory Slice, set the region filter to select which
        regions contribute to the packed view. Use offsets in that
        filtered view. Omit the filter to use the session value, or
        use all regions to clear it for this read.
        """
        return tools_inspect.read_hex_raw_result(
            _session, dump_path, offset, length, view,
            key_file, passphrase, kem_key_file,
            region_filter=_session_region_filter(region_filter),
        )

    @mcp.tool()
    def resolve_va(
        dump_path: str, va: int, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """Translate a virtual address to file and VAS offsets for an MSL dump."""
        return tools_inspect.resolve_va_result(
            _session, dump_path, va, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def search_bytes(
        dump_path: str, pattern_hex: str, view: str = "raw",
        max_results: int = 500, cursor: int = 0,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None, pattern_format: str = "hex",
    ) -> str:
        """Search the selected byte view and return a page of matching offsets.

        The historical ``pattern_hex`` field carries the input text.
        Choose its encoding with ``pattern_format``, including hex,
        UTF-8, UTF-16LE, Base64, or one of the integer encodings.
        The result echoes the decoded pattern as hexadecimal.
        Use ``cursor`` and ``max_results`` to page through results.
        """
        return tools_inspect.search_bytes_result(
            _session, dump_path, pattern_hex, view, max_results, cursor,
            key_file, passphrase, kem_key_file, pattern_format,
        )

    @mcp.tool()
    def get_page_states(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
        view: str = "va",
    ) -> str:
        """Report captured and unavailable memory ranges for a dump or image view.

        Select the sparse virtual view or the virtual-address to
        packed-offset mapping. A kernel image view can require the
        packed mapping for navigation.
        """
        return tools_inspect.page_states_result(
            _session, msl_path, key_file, passphrase, kem_key_file, view=view,
        )
