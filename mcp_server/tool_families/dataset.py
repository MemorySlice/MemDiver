"""MCP tools: dataset scanning, protocols, the session region filter, analyze_library.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

import json
from typing import List, Optional

from .. import tools
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: dataset scanning, protocols, the session region filter, analyze_library."""
    _session = ctx.session

    @mcp.tool()
    def scan_dataset(
        dataset_root: str,
        keylog_filename: str = "keylog.csv",
        protocols: Optional[List[str]] = None,
    ) -> str:
        """Scan a dataset directory for available protocols, libraries, and phases."""
        return json.dumps(tools.scan_dataset(_session, dataset_root, keylog_filename, protocols))

    @mcp.tool()
    def list_phases(library_dir: str) -> str:
        """List available lifecycle phases for a library directory."""
        return json.dumps(tools.list_phases(_session, library_dir))

    @mcp.tool()
    def list_protocols() -> str:
        """List all registered protocol descriptors with versions and secret types."""
        return json.dumps(tools.list_protocols(_session))

    @mcp.tool()
    def set_region_filter(region_filter: Optional[str] = None) -> str:
        """Set the session's analysis-time region view filter.

        ``region_filter`` is a comma list of region categories (``"heap,stack"``;
        categories as for ``import_raw_dump``'s ``region_types``) or a
        ``"regions=..."`` note; ``"all"`` or omitting it clears the filter.
        Tools that take ``region_filter`` use this value when their own is
        omitted (``.msl`` inputs only). Returns the normalised
        ``region_filter`` (``null`` = every region) and ``active``.
        """
        return json.dumps(tools.set_region_filter(_session, region_filter))

    @mcp.tool()
    def get_region_filter() -> str:
        """Return the session's region view filter (``null`` = every region)."""
        return json.dumps(tools.get_region_filter(_session))

    @mcp.tool()
    def analyze_library(
        library_dirs: List[str],
        phase: str,
        protocol_version: str,
        keylog_filename: str = "keylog.csv",
        template_name: str = "Auto-detect",
        max_runs: int = 10,
        normalize: bool = False,
        expand_keys: bool = True,
        algorithms: Optional[List[str]] = None,
        force_memory: bool = False,
    ) -> str:
        """Run the full analysis pipeline on library directories at a specific phase.

        ``force_memory`` overrides the memory-budget guard: an over-budget
        consensus build is refused with code ``memory_budget_exceeded``
        (``estimate_bytes`` / ``budget_bytes`` in the error) unless
        ``force_memory=true``.
        """
        return json.dumps(tools.analyze_library(
            _session, library_dirs, phase, protocol_version,
            keylog_filename, template_name, max_runs, normalize, expand_keys,
            algorithms, force=force_memory,
        ))
