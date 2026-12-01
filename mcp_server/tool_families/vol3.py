"""Register MCP tools for Volatility 3 analysis and plugin management."""

import json
from typing import Any, List, Optional, Union

from memdiver.app import (
    tools_discover,
    tools_vol3,
    tools_vol3_dev,
    tools_vol3_fixtures,
    tools_vol3_sources,
)
# ``vol3_discover``'s defaults are the producer's (top, sources, per-member budget).
from memdiver.app.tools_discover import (
    DEFAULT_TOP as DISCOVER_DEFAULT_TOP,
    SOURCES as DISCOVER_SOURCES,
)
from memdiver.app.tools_pipeline import SYNTH_DEFAULT_CONTEXT, SYNTH_VERIFY_TARGETS
from memdiver.app.vol3_surface_limits import (
    FieldProofTarget,
    NegativeProofTarget,
    check_synth_request,
    synth_verification_targets,
)
# ``vol3_discover``'s defaults are the producer's (top, sources, per-member budget).
from memdiver.engine.candidate_oracle import DEFAULT_BUDGET_S as DISCOVER_DEFAULT_BUDGET_S

from .. import tools_pipeline
from ._limits import MCP_CASE_QUERY_LIMIT, MCP_VOL3_MAX_ROWS, MCP_VOL3_ROW_LIMIT, MCP_VOL3_TIMEOUT_S
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the Volatility 3 tools on the MCP server."""
    # -- vol3.* : Volatility 3 plugins over a .mdview. Runs inline and blocks
    # (no TaskManager in this stdio process). A ``source`` plugin runs
    # UNSANDBOXED in this process (D7); its sha256 is logged.
    @mcp.tool()
    def vol3_plugins(os_family: str = "linux") -> str:
        """List the bundled Volatility 3 plugins of an OS family (name, description, version)."""
        return tools_vol3.vol3_plugins_result(os_family)

    @mcp.tool()
    def vol3_describe(plugin: str = "", source: Optional[str] = None,
                      source_name: Optional[str] = None,
                      case_dir: Optional[str] = None) -> str:
        """Report the plugin arguments accepted by ``vol3_run``.

        Supply a bundled name, inline source, or a stored source name and case.
        Loading user source executes Python in the server process.
        """
        return tools_vol3.vol3_describe_result(
            plugin, source, source_name=source_name, case_dir=case_dir)

    @mcp.tool()
    def vol3_run(
        view_path: str, plugin: str = "", args: Optional[dict] = None,
        case_dir: Optional[str] = None, limit: int = MCP_VOL3_ROW_LIMIT,
        timeout_s: float = MCP_VOL3_TIMEOUT_S, max_rows: int = MCP_VOL3_MAX_ROWS,
        column_map: Optional[dict] = None, source: Optional[str] = None,
        out_dir: Optional[str] = None, source_name: Optional[str] = None,
    ) -> str:
        """Run a plugin on a memory image view.

        Use ``vol3_describe`` to inspect its arguments. A process view can
        supply the default PID. Set ``limit`` to cap collection and
        ``max_rows`` to cap returned rows. Use the stop reason and
        truncation fields to interpret an incomplete run.

        With ``case_dir``, a non-cancelled run can register its case table.
        Loading inline or stored user source executes Python in the server
        process.
        """
        return tools_vol3.vol3_run_result(
            view_path, plugin, args, case_dir=case_dir, limit=limit,
            timeout_s=timeout_s, max_rows=max_rows, column_map=column_map,
            source=source, out_dir=out_dir, source_name=source_name)

    @mcp.tool()
    def vol3_query(
        case_dir: str, sql: Optional[str] = None, saved: Optional[str] = None,
        params: Optional[List[Any]] = None, limit: int = MCP_CASE_QUERY_LIMIT,
    ) -> str:
        """Run read-only SQL or a saved query against a case.

        Omit both query inputs to list the saved queries. A saved query
        can require tables and complete runs.
        """
        return tools_vol3.vol3_query_result(case_dir, sql, saved, params, limit)

    @mcp.tool()
    def vol3_annotate(
        case_dir: str, table: str, run_id: str, column: str,
        rows: Optional[List[int]] = None, label_column: Optional[str] = None,
        author: str = "agent",
    ) -> str:
        """Append an annotation for each selected plugin row with a location.

        Select a table location column. Omit ``rows`` to use every row.
        Rows without a valid location are skipped.
        """
        return tools_vol3.vol3_annotate_result(
            case_dir, table, run_id, column, rows=rows,
            label_column=label_column, author=author)

    @mcp.tool()
    def vol3_scaffold(name: str, os_family: str = "linux", description: str = "",
                      per_process: bool = True) -> str:
        """Source text of a new Volatility 3 plugin (kernel module, optional ``pid`` filter)."""
        return tools_vol3_dev.vol3_scaffold_result(
            name, os_family=os_family, description=description,
            per_process=per_process)

    @mcp.tool()
    def vol3_check(source: Optional[str] = None, view_path: Optional[str] = None,
                   source_name: Optional[str] = None,
                   case_dir: Optional[str] = None) -> str:
        """Load and describe inline or stored plugin source.

        Loading the source executes Python in the server process. Supply a
        view descriptor to check the plugin's requirements against it.
        """
        return tools_vol3_dev.vol3_check_result(
            source, view_path, source_name=source_name, case_dir=case_dir)

    @mcp.tool()
    def vol3_import(
        case_dir: str, path: str, table: str, capture_id: str,
        image_sha256: Optional[str] = None, locations: Optional[dict] = None,
        format: str = "auto",  # noqa: A002
    ) -> str:
        """Import Parquet, CSV, or JSON plugin output as a case run.

        Use a table name that starts with ``vol3__``. Supply location column
        mappings to avoid relying on inferred locations.
        """
        return tools_vol3_dev.vol3_import_parquet_result(
            case_dir, path, table=table, capture_id=capture_id,
            image_sha256=image_sha256, locations=locations, format=format)

    @mcp.tool()
    def vol3_write_config(view_path: str, out_path: str,
                          plugin: str = "linux.pslist.PsList",
                          source: Optional[str] = None,
                          source_name: Optional[str] = None,
                          case_dir: Optional[str] = None) -> str:
        """Write a Volatility configuration for the view and plugin.

        Loading inline or stored user source executes Python in the server
        process.
        """
        return tools_vol3_dev.vol3_write_config_result(
            view_path, out_path, plugin, source=source, source_name=source_name,
            case_dir=case_dir)

    @mcp.tool()
    def vol3_source_list(case_dir: str) -> str:
        """List the user plugin sources stored in a case (name, sha256, size, updated, version)."""
        return tools_vol3_sources.vol3_source_list_result(case_dir)

    @mcp.tool()
    def vol3_source_get(case_dir: str, name: str, origin: Optional[str] = None) -> str:
        """Return a stored plugin source and its metadata.

        If names collide, choose the origin explicitly. The default
        prefers a user source over a synthesized source.
        """
        return tools_vol3_sources.vol3_source_get_result(case_dir, name, origin)

    @mcp.tool()
    def vol3_source_put(case_dir: str, name: str, source: str,
                        view_path: Optional[str] = None) -> str:
        """Store a user plugin source and return its check result.

        Save the source before checking it. A check failure leaves the
        source saved. Loading the source executes Python in the server
        process.
        """
        return tools_vol3_sources.vol3_source_put_result(
            case_dir, name, source, view_path)

    @mcp.tool()
    def vol3_fixture_put(
        case_dir: str, name: str, view_path: str, expect: List[dict],
        plugin: str = "", source_name: Optional[str] = None, args: Optional[dict] = None,
    ) -> str:
        """Store a plugin fixture: a plugin (bundled ``plugin`` or stored ``source_name``),
        a view and row predicates in ``expect``.

        Predicates: ``{"min_rows": N}``, ``{"max_rows": N}``,
        ``{"row_where": {"COMM": "sshd", "PID": 22176}, "count_at_least": 1}``,
        ``{"column_all": {"column": "PID", "op": ">=", "value": 0}}`` (also ``column_any``).
        """
        return tools_vol3_fixtures.vol3_fixture_put_result(
            case_dir, name, view_path=view_path, expect=expect, plugin=plugin,
            source_name=source_name, args=args)

    @mcp.tool()
    def vol3_fixture_list(case_dir: str) -> str:
        """List the plugin fixtures stored in a case."""
        return tools_vol3_fixtures.vol3_fixture_list_result(case_dir)

    @mcp.tool()
    def vol3_fixture_run(
        case_dir: str, name: str, view_path: Optional[str] = None,
        limit: int = MCP_VOL3_ROW_LIMIT, timeout_s: float = MCP_VOL3_TIMEOUT_S,
        register_run: bool = False,
    ) -> str:
        """Run the fixture and report its predicate outcomes and verdict.

        An incomplete or unevaluable run is indeterminate. Save the verdict
        if the capture ID is available. Set ``register_run`` to save the table
        and link its run to the verdict.
        """
        return tools_vol3_fixtures.vol3_fixture_run_result(
            case_dir, name, view_path=view_path, limit=limit, timeout_s=timeout_s,
            register_run=register_run)

    @mcp.tool()
    def vol3_plugin_dir() -> str:
        """The installed ``memdiver/vol3plugins`` directory: the ``vol -p`` dir for ``.msl`` + secrets plugins."""
        return json.dumps(tools_pipeline.vol3_plugin_dir())

    @mcp.tool()
    def synthesize_vol3_plugin(
        dump_paths: List[str], name: str, oracle_kind: str = "",
        key_hex: Union[str, List[str]] = "", hit: Optional[dict] = None,
        oracle_sample_path: Union[str, List[str]] = "",
        oracle_params: Optional[dict] = None, context: int = SYNTH_DEFAULT_CONTEXT,
        case_dir: Optional[str] = None,
        verify_on: List[str] = list(SYNTH_VERIFY_TARGETS),  # noqa: B006 - never mutated
        full_image: Optional[str] = None, pid: Optional[int] = None,
        vol_bin: Optional[str] = None, vol_python: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None, allow_high_entropy_context: bool = False,
        full_image_sample: Optional[str] = None, full_image_key_hex: str = "",
        symbol_dirs: Optional[List[str]] = None, prove_pids: Optional[List[int]] = None,
        prove_paths: Optional[List[str]] = None,
        locator: str = "auto", key_label: Optional[str] = None,
        keys: Optional[List[dict]] = None, keys_kind: Optional[str] = None,
        field_views: Optional[List[FieldProofTarget]] = None,
        negative_control: Optional[NegativeProofTarget] = None,
    ) -> str:
        """Build and validate a Volatility 3 plugin from located findings.

        Supply one key or hit for single-key synthesis, or labeled entries
        for multi-key synthesis. A locator can use an anchor or a pointer
        path. The oracle and available evidence determine whether a hit
        is proven.

        Inspect each target's verdict and the aggregate proof status.
        A held-out process is one excluded from learning. An empty
        ``verify_on`` list skips the configured verification targets.
        Use an existing case to save the plugin with case artifacts.
        For single-key synthesis, each ``field_views`` entry supplies a
        ``view_path`` and a ``sample_path``. A ``negative_control`` supplies
        the ``dump_path`` of a separate Memory Slice capture. Each of
        ``prove_paths`` is a held-out capture the plugin did not learn from;
        it is run there with stock Volatility and judged by its oracle alone.
        """
        from memdiver.analysis.case import existing_case_dir
        from memdiver.core.path_sandbox import admit
        from memdiver.core.sandbox_roots import sandbox_roots

        check_synth_request(dump_paths, full_image, full_image_sample)
        roots = sandbox_roots(ctx.session.dataset_root)
        targets = synth_verification_targets(
            field_views=field_views or [],
            negative_control=negative_control,
            dump_paths=dump_paths,
            keys=keys,
            full_image=full_image,
            full_image_sample=full_image_sample,
            admit_read=lambda path: admit(path, roots),
        )
        return json.dumps(tools_pipeline.synthesize_vol3_plugin(
            dump_paths=dump_paths, name=name, key_hex=key_hex, hit=hit,
            oracle_kind=oracle_kind, oracle_sample_path=oracle_sample_path or None,
            oracle_params=oracle_params, context=context,
            case_dir=existing_case_dir(case_dir), verify_on=tuple(verify_on),
            full_image=full_image, pid=pid, vol_bin=vol_bin, vol_python=vol_python,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
            allow_high_entropy_context=allow_high_entropy_context,
            full_image_sample=full_image_sample, full_image_key_hex=full_image_key_hex,
            symbol_dirs=list(symbol_dirs or []), prove_pids=prove_pids,
            prove_paths=[str(admit(path, roots)) for path in prove_paths or ()] or None,
            locator=locator, key_label=key_label, keys=keys, keys_kind=keys_kind,
            **targets))

    @mcp.tool()
    def vol3_discover(
        image_path: Optional[str] = None, isf: Optional[str] = None,
        comm: Optional[str] = None, pids: Optional[List[int]] = None,
        group: Optional[int] = None, include_parent: bool = False,
        dump_paths: Optional[List[str]] = None, top: int = DISCOVER_DEFAULT_TOP,
        align_by: str = "auto", propagate: bool = True, case_dir: Optional[str] = None,
        sources: List[str] = list(DISCOVER_SOURCES),  # noqa: B006 - never mutated
        oracle_kind: str = "", oracle_params: Optional[dict] = None,
        oracle_sample_path: Optional[str] = None, image_sample: Optional[bool] = None,
        residue: Optional[bool] = None, unaligned: bool = False,
        lengths: Optional[List[int]] = None, budget_s: Optional[float] = DISCOVER_DEFAULT_BUDGET_S,
        max_regions: Optional[int] = None, include_keys: bool = False,
        synthesize: bool = False, synth_name: str = "memdiver_discovered",
        hold_out: Optional[int] = None, synth_options: Optional[dict] = None,
    ) -> str:
        """Analyze a sibling group or a set of capture files and verify candidates.

        Select a group from one image or supply at least two Memory Slice or
        image-view inputs. Candidate sources are differential analysis and
        keyscan. Use the verdict and per-member evidence to distinguish
        proven results from incomplete analysis.

        The default response identifies proven keys by ID and fingerprint.
        Set ``include_keys`` to include their bytes. Optional synthesis holds
        one member out of learning and reports the emitted plugin path.
        """
        from memdiver.app.discover_surface import check_discover_dumps, checked_synth_options
        check_discover_dumps(dump_paths)
        return tools_discover.discover_keys_result(
            image_path=image_path, isf=isf, comm=comm, pids=pids, group=group,
            include_parent=include_parent, dump_paths=dump_paths, top=top,
            align_by=align_by, propagate=propagate, case_dir=case_dir, sources=sources,
            oracle_kind=oracle_kind, oracle_params=oracle_params,
            oracle_sample_path=oracle_sample_path, image_sample=image_sample,
            residue=residue, unaligned=unaligned, lengths=lengths, budget_s=budget_s,
            max_regions=max_regions, include_keys=include_keys, synthesize=synthesize,
            synth_name=synth_name, hold_out=hold_out,
            synth_options=checked_synth_options(synth_options) or None)
