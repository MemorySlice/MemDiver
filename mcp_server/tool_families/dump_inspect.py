"""MCP tools: single-dump inspection (hex, entropy, strings, MSL session tables).

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

from typing import Optional

from .. import tools_inspect
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: single-dump inspection (hex, entropy, strings, MSL session tables)."""
    _session = ctx.session
    _session_region_filter = ctx.session_region_filter

    @mcp.tool()
    def read_hex(
        dump_path: str, offset: int = 0, length: int = 256, view: str = "raw",
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        region_filter: Optional[str] = None,
    ) -> str:
        """Read raw bytes from a dump file. Returns hex + ASCII representation.

        For ``.msl`` files, ``view="raw"`` (default) reads the container
        bytes; ``view="vas"`` reads the flattened captured-memory projection.
        Encrypted ``.msl`` inputs are decrypted when key material is supplied.

        ``region_filter`` (``.msl`` only; e.g. ``"heap,stack"``) reads through
        the region VIEW filter, so ``offset`` is a filtered-view offset;
        omitted, the session's filter applies and ``"all"`` disables it.
        """
        return tools_inspect.read_hex_result(
            _session, dump_path, offset, length, view,
            key_file, passphrase, kem_key_file,
            region_filter=_session_region_filter(region_filter),
        )

    @mcp.tool()
    def get_entropy(
        dump_path: str, offset: int = 0, length: int = 0,
        window: int = 32, step: int = 16, threshold: Optional[float] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None, view: Optional[str] = None,
        resolution: str = "auto", buckets: Optional[int] = None,
    ) -> str:
        """Compute sliding-window entropy profile for a dump file region.

        ``view`` ("raw" / "vas" / "va") profiles that byte view; omitted = the
        dump's flat view. The response's ``view`` names the view used.
        ``threshold`` omitted = window-aware default (4.5 at window 32).
        ``resolution``: "full" (every window, exact regions + min/max envelope),
        "sampled" (bounded step), "auto" (full for inputs up to 8 MiB).
        """
        return tools_inspect.entropy_result(
            _session, dump_path, offset, length, window, step, threshold,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
            view=view, buckets=buckets, resolution=resolution,
        )

    @mcp.tool()
    def analyze_region(
        dump_path: str, offset: int, window: int = 64, view: str = "raw",
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Investigate one offset: byte value, local entropy band, strings.

        The agent-facing "what is at this offset?" probe — the natural
        follow-up to a byte-search or entropy hit. Only the ``window``-sized
        neighbourhood is read, so it is cheap on multi-GB dumps.
        """
        return tools_inspect.analyze_region_result(
            _session, dump_path, offset, window, view,
            key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def extract_strings(
        dump_path: str, offset: int = 0, length: int = 0,
        min_length: int = 4, encoding: str = "ascii", max_results: int = 500,
        cursor: int = 0, chunk_size: int = 8 * 1024 * 1024,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Extract printable strings from a dump file."""
        return tools_inspect.strings_result(
            _session, dump_path, offset, length, min_length, encoding, max_results,
            cursor, chunk_size, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def get_session_info(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """Extract session metadata from an MSL file (process, modules, VAS)."""
        return tools_inspect.session_info_result(
            _session, msl_path, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def vas_regions(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """List the per-dump VAS region layout from an MSL file.

        Emits the full five-field entries (base_addr/region_size/region_type/
        protection/mapped_path) the VasChart frontend consumes.
        """
        return tools_inspect.vas_regions_result(
            _session, msl_path, key_file=key_file, passphrase=passphrase,
            kem_key_file=kem_key_file,
        )

    @mcp.tool()
    def get_processes(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """List processes captured in an MSL file (pid/ppid/uid/exe/cmdline)."""
        return tools_inspect.processes_result(
            _session, msl_path, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def get_modules(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """List loaded modules in an MSL file (path/base_addr/size/version)."""
        return tools_inspect.modules_result(
            _session, msl_path, key_file, passphrase, kem_key_file,
        )

    @mcp.tool()
    def get_handles(
        msl_path: str, key_file: Optional[str] = None,
        passphrase: Optional[str] = None, kem_key_file: Optional[str] = None,
    ) -> str:
        """List open handles/fds in an MSL file (pid/fd/type/path)."""
        return tools_inspect.handles_result(
            _session, msl_path, key_file, passphrase, kem_key_file,
        )
