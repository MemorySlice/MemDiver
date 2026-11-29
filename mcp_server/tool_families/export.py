"""Register MCP tools for variance-floor selection and pattern or key log export."""

import json
from typing import Any, Dict, List, Optional

# The pinned per-side neighborhood width, imported (never re-literalled) so
# the MCP surface's default cannot drift from the engine's.
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD

from .. import tools_pipeline
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the tools on the MCP server."""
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
        known_keys_hex: Optional[List[str]] = None, max_hits: int = 1,
        expected_keys: Optional[int] = None,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Use an oracle to select a variance floor and report the verdict.

        An inline ``oracle_config`` takes precedence over a TOML configuration
        file. Set ``neighborhood_pad`` to control the width on either side of a
        verified hit. Set ``max_hits`` to collect that many distinct keys instead
        of stopping at the first; ``known_keys_hex`` lists keys already verified,
        which the sweep skips so it reports only additional keys.
        ``expected_keys`` (a minimum) decides whether a memory-proof oracle's
        screen-dropped windows are re-tested unscreened within ``oracle_budget``.

        A supplied ``region_filter`` overrides the filter recorded by the
        previous stage. Omit it to reuse that filter. Set it to ``all`` to
        disable filtering.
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
            known_keys_hex=known_keys_hex, max_hits=max_hits,
            expected_keys=expected_keys,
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
        """Export a YARA, JSON, or Volatility 3 pattern from a specified byte range.

        The supplied offset is relative to the capture's memory view for
        Memory Slice inputs.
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
        """Format supplied TLS secrets as an NSS key log.

        Each item requires ``secret_type`` and hexadecimal ``client_random``
        and ``secret`` values. Return the text and line count. Write the log
        file if ``output_path`` is supplied.
        """
        return json.dumps(tools_pipeline.keylog_result(
            secrets=secrets, output_path=output_path,
        ))
