"""MCP tools: auto floor + pattern / keylog export.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used. Every default is
imported from its producer, never re-literalled, so this surface cannot
drift from the library.
"""

import json
from typing import Any, Dict, List, Optional

# The pinned per-side neighborhood width, imported (never re-literalled) so
# the MCP surface's default cannot drift from the engine's.
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD

from .. import tools_pipeline
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: auto floor + pattern / keylog export."""
    @mcp.tool()
    def auto_floor(
        variance_path: str, reference_path: str, oracle_path: str,
        output_dir: str, num_dumps: int,
        oracle_config_path: Optional[str] = None,
        oracle_config: Optional[Dict[str, Any]] = None,
        key_sizes: Optional[List[int]] = None, stride: int = 1,
        reduce_kwargs: Optional[dict] = None,
        coverage: Optional[float] = None, correspondence: Optional[float] = None,
        filter_recall: Optional[float] = None, min_coverage: float = 0.80,
        positive_control_hex: Optional[str] = None,
        phi0_method: str = "pmin", p_min: float = 0.35,
        self_test_trials: int = 8, oracle_budget: Optional[int] = None,
        alignment_quality: Optional[float] = None, min_alignment: float = 0.5,
        managed_region: bool = False,
        neighborhood_pad: int = DEFAULT_NEIGHBORHOOD_PAD,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Automated oracle-arbitrated variance-floor selection → verdict.

        The oracle's configuration comes from ``oracle_config_path`` (a TOML
        file) or inline as ``oracle_config``; the inline mapping wins when both
        are given.

        ``neighborhood_pad`` (default 64 bytes per side) is the context width
        attached to a recovered hit; it reaches every emitted artifact.

        ``region_filter`` (``.msl`` only) overrides the view filter the
        upstream stage recorded in its artifact; omitted, the recorded filter
        is reused so offsets stay consistent, and ``"all"`` disables it.
        """
        return json.dumps(tools_pipeline.auto_floor(
            variance_path=variance_path, reference_path=reference_path,
            oracle_path=oracle_path, output_dir=output_dir, num_dumps=num_dumps,
            oracle_config_path=oracle_config_path,
            oracle_config=oracle_config,
            key_sizes=tuple(key_sizes or [32]), stride=stride,
            reduce_kwargs=reduce_kwargs, coverage=coverage,
            correspondence=correspondence, filter_recall=filter_recall,
            min_coverage=min_coverage, positive_control_hex=positive_control_hex,
            phi0_method=phi0_method, p_min=p_min,
            self_test_trials=self_test_trials, oracle_budget=oracle_budget,
            alignment_quality=alignment_quality, min_alignment=min_alignment,
            managed_region=managed_region, neighborhood_pad=neighborhood_pad,
            region_filter=region_filter,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        ))

    @mcp.tool()
    def export_pattern(
        dump_paths: List[str], output_dir: Optional[str] = None,
        fmt: str = "volatility3", name: str = "memdiver_pattern",
        align: bool = True, context: int = 32, min_static_ratio: float = 0.3,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        force_memory: bool = False,
    ) -> str:
        """Auto-detect a volatile region and export a YARA/JSON/Vol3 pattern.

        ``force_memory`` overrides the memory-budget guard: an over-budget
        consensus build is refused with code ``memory_budget_exceeded``
        (``estimate_bytes`` / ``budget_bytes`` in the error) unless
        ``force_memory=true``.
        """
        return json.dumps(tools_pipeline.export_pattern(
            dump_paths=dump_paths, output_dir=output_dir, fmt=fmt, name=name,
            align=align, context=context, min_static_ratio=min_static_ratio,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
            force=force_memory,
        ))

    @mcp.tool()
    def manual_export_pattern(
        dump_paths: List[str], offset: int, length: int,
        output_dir: Optional[str] = None,
        fmt: str = "volatility3", name: str = "memdiver_pattern",
        min_static_ratio: float = 0.3,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Export a YARA/JSON/Vol3 pattern from a KNOWN offset + length.

        The manual counterpart to ``export_pattern``: use it when the region is
        already known — from ``analyze_candidates``, from a previous run, or
        from a reverse-engineering session — so no consensus/auto-detect pass is
        needed (hence no ``align`` / ``context``). ``offset`` is memory-relative
        for ``.msl`` inputs, the same space every other offset this server
        reports is in.
        """
        return json.dumps(tools_pipeline.manual_export_pattern(
            dump_paths=dump_paths, offset=offset, length=length,
            output_dir=output_dir, fmt=fmt, name=name,
            min_static_ratio=min_static_ratio,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
        ))

    @mcp.tool()
    def export_keylog(
        secrets: List[dict], output_path: Optional[str] = None,
    ) -> str:
        """Emit a Wireshark-loadable NSS key log from recovered TLS secrets.

        Each item in ``secrets`` is a dict with ``secret_type`` (str),
        ``client_random`` (hex) and ``secret`` (hex). Returns the rendered
        key-log text + line ``count``; also writes it to ``output_path`` when
        given. Loadable via ``tshark -o tls.keylog_file=<path>``.
        """
        return json.dumps(tools_pipeline.keylog_result(
            secrets=secrets, output_path=output_path,
        ))
