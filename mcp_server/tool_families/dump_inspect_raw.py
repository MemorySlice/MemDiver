"""MCP tools: additional inspect tools.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

from typing import Optional

from .. import tools_inspect
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: additional inspect tools."""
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
        """Read raw bytes from a dump file, returned base64-encoded.

        ``region_filter`` (``.msl`` only; e.g. ``"heap,stack"``) reads through
        the region VIEW filter, so ``offset`` is a filtered-view offset;
        omitted, the session's filter applies and ``"all"`` disables it.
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
        """Search a dump for every occurrence of a byte pattern.

        ``pattern_hex`` is the raw pattern TEXT (the name is historical) and
        ``pattern_format`` says how to read it: ``hex`` (default), ``text``
        (UTF-8), ``utf16le`` for wide strings, ``base64``, or ``u32le`` /
        ``u32be`` / ``u64le`` / ``u64be`` for a numeric value or pointer.
        ``auto`` resolves to hex for unambiguous whole-byte hex and to text
        otherwise. The result echoes the resolved bytes as ``pattern_hex``.

        ``view`` selects the MSL byte source: ``raw``, ``vas``, or ``va``
        (the sparse full VA span, captured bytes only).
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
        """Surface the MSL three-state page model (CAPTURED/FAILED/UNMAPPED).

        ``view`` is ``"va"`` (default) or ``"vas"`` (only the VA -> packed-offset
        map; what a kernel ``.mdview`` offers for navigation).
        """
        return tools_inspect.page_states_result(
            _session, msl_path, key_file, passphrase, kem_key_file, view=view,
        )
