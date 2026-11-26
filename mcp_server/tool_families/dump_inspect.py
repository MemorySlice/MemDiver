"""Register MCP tools for byte inspection and Memory Slice metadata."""

from typing import Optional

from .. import tools_inspect
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the inspection tools with the current session."""
    _session = ctx.session
    _session_region_filter = ctx.session_region_filter

    @mcp.tool()
    def read_hex(
        dump_path: str, offset: int = 0, length: int = 256, view: str = "raw",
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        region_filter: Optional[str] = None,
    ) -> str:
        """Read bytes in a selected view and return hexadecimal and ASCII rows.

        For Memory Slice, ``raw`` reads the container and ``vas`` reads packed
        capture bytes. Supply key material to open encrypted data.
        A region filter changes the offsets of the packed view. Omit it to
        use the session filter or supply ``all`` to disable filtering.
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
        """Compute sliding-window entropy for a range in the selected view.

        Omit *view* for the capture's default flat view. The default entropy
        threshold depends on the window size. Full resolution checks every
        window and returns an envelope. Sampled resolution uses a larger step.
        Automatic resolution uses full resolution on small inputs.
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
        """Report the byte value, local entropy, and strings near one offset.

        The tool only reads the selected neighborhood.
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
        """Extract a page of printable strings.

        Use ``next_cursor`` to continue a truncated result. A zero *length*
        extends the search window to the end of the source.
        """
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
        """List regions from the effective virtual address map.

        Rows include address, size, type, protection, and mapped path.
        When region headers are readable, rows also indicate overlap with
        a stored memory region.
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
