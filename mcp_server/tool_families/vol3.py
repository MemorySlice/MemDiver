"""MCP tools: vol3.* Volatility 3 plugins, sources, fixtures, synth, discover.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used. Every default is
imported from its producer, never re-literalled, so this surface cannot
drift from the library.
"""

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
# ``vol3_discover``'s defaults are the producer's (top, sources, per-member budget).
from memdiver.engine.candidate_oracle import DEFAULT_BUDGET_S as DISCOVER_DEFAULT_BUDGET_S

from .. import tools_pipeline
from ._limits import MCP_CASE_QUERY_LIMIT, MCP_VOL3_MAX_ROWS, MCP_VOL3_ROW_LIMIT, MCP_VOL3_TIMEOUT_S
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: vol3.* Volatility 3 plugins, sources, fixtures, synth, discover."""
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
        """A plugin's user requirements (``args`` for ``vol3_run``).

        ``plugin`` names a bundled plugin (``linux.pslist``); ``source`` is the
        text of a user plugin, which is EXECUTED unsandboxed in this process;
        ``source_name`` (with ``case_dir``) names one stored by ``vol3_source_put``.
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
        """Run a Volatility 3 plugin over a ``.mdview`` view; blocks until done.

        ``args`` maps plugin argument names to values (see ``vol3_describe``); a
        process view scopes ``pid`` automatically. With ``case_dir`` the rows
        are registered as the case table ``vol3__<os>_<plugin>`` (standard
        columns ``addr``/``size``/``space``), queryable with ``vol3_query`` /
        ``case_query``. ``limit`` caps rows collected, ``max_rows`` the rows
        echoed; ``timeout_s`` stops the run (``truncated``/``stop_reason``).
        ``source`` is a user plugin (EXECUTED unsandboxed in-process);
        ``source_name`` runs one stored in ``case_dir`` (``vol3_source_put``).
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
        """Run read-only ``sql`` or a built-in ``saved`` query over a case.

        With neither, returns the list of saved queries (name, description, SQL,
        and the plugin tables each needs). A saved query whose tables are missing
        fails naming the plugin to run.
        """
        return tools_vol3.vol3_query_result(case_dir, sql, saved, params, limit)

    @mcp.tool()
    def vol3_annotate(
        case_dir: str, table: str, run_id: str, column: str,
        rows: Optional[List[int]] = None, label_column: Optional[str] = None,
        author: str = "agent",
    ) -> str:
        """File one ``plugin_row`` annotation per row of a registered run.

        ``column`` must be a location column of ``table`` (see ``case_schema``);
        ``rows`` are row indexes (default: all). Rows with no address are skipped.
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
        """Load plugin ``source`` or a stored ``source_name`` (EXECUTED unsandboxed) and report it.

        Returns ``ok`` with the plugin description, or a structured failure
        (error type, line). With ``view_path`` also lists the requirements the
        view leaves unsatisfied.
        """
        return tools_vol3_dev.vol3_check_result(
            source, view_path, source_name=source_name, case_dir=case_dir)

    @mcp.tool()
    def vol3_import(
        case_dir: str, path: str, table: str, capture_id: str,
        image_sha256: Optional[str] = None, locations: Optional[dict] = None,
        format: str = "auto",  # noqa: A002
    ) -> str:
        """Register an external vol3 output (Parquet/CSV/JSON) as a run of ``table``.

        ``table`` must start with ``vol3__``. ``locations`` maps address columns
        to spaces; omitted, they are guessed (``locations_guessed``).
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
        """Write a ``vol`` ``config.json`` reproducing the view's layer stack for ``plugin``.

        ``source`` (plugin text) or ``source_name`` (stored in ``case_dir``) writes it for a
        user plugin instead — UNSANDBOXED, sha256 logged — so stock ``vol -c`` can run it.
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
        """One stored plugin source with its metadata; ``modified_externally`` flags a hand edit.

        ``origin`` ("user" / "synthesized") picks one when a user source and a
        synthesized plugin share ``name``; omitted, the user source wins.
        """
        return tools_vol3_sources.vol3_source_get_result(case_dir, name, origin)

    @mcp.tool()
    def vol3_source_put(case_dir: str, name: str, source: str,
                        view_path: Optional[str] = None) -> str:
        """Store plugin ``source`` as ``name`` in the case, then check it (EXECUTED unsandboxed).

        An overwrite keeps the previous version under ``plugins/history``. The
        reply carries the ``vol3_check`` outcome; a plugin that fails to load is
        still saved. Run it later with ``vol3_run(source_name=name, case_dir=...)``.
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
        """Run a fixture: verdict ``pass`` / ``fail`` / ``indeterminate`` with per-predicate results.

        ``indeterminate`` means nothing was proven (truncated or timed-out run, view
        unreadable). The verdict is filed as a ``fixture_verdict`` annotation of the
        view's capture; ``register_run`` also files the plugin table and links it.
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
        locator: str = "auto", key_label: Optional[str] = None,
        keys: Optional[List[dict]] = None, keys_kind: Optional[str] = None,
    ) -> str:
        """A key located in N dumps -> a standalone Volatility 3 plugin, RUN and judged by ``Proven``.

        Locates the key (``key_hex``: one for all dumps or one per dump; or a
        located ``hit``), builds a recipe, emits the plugin with the
        ``oracle_kind`` oracle inlined (evidence: ``oracle_sample_path``, e.g. a
        gocryptfs cipher dir, one for all or one per dump) and runs it on every
        ``verify_on`` target (``"msl"`` = in-process on each ``.msl``; ``[]``
        skips). ``full_image`` (+ ``pid``, ``symbol_dirs``, the image's own
        ``full_image_sample`` / ground-truth ``full_image_key_hex``) also runs it
        under stock ``vol``. ``case_dir`` must be an EXISTING case (name or
        path); the plugin is stored in ``<case>/vol3/plugins``.

        Read ``proven`` (every target proved the key) and each verdict's
        ``status``; ``vol_command`` is the copy-pasteable stock ``vol`` line
        (run it with ``vol3_exec``), and each verdict's ``exec`` holds the same
        command as ``vol3_exec`` arguments (``plugin``, ``image_path``,
        ``plugin_dirs``, ``symbol_dirs``, ``args``). The key never appears in the reply.
        ``key_file`` / ``passphrase`` / ``kem_key_file`` decrypt encrypted ``.msl``.
        ``.mdview`` sources are proven in their image (``--pid`` + the view's ISF).
        ``prove_pids`` (held-out mode): also prove on these pids of ``full_image``
        (else the one image the ``.mdview`` sources view); each verdict's
        ``held_out`` is True only when that process was not learned from.
        ``locator``: ``"anchor_regex"`` (bytes around the key), ``"pointer_path"``
        (the pointer chain from a module global, identical in every process view)
        or ``"auto"``; ``key_label`` names the key's role on pointer-path rows.
        ``keys`` (multi-key, replaces key_hex/hit/key_label/full_image_key_hex):
        ONE plugin for several labelled keys, ``[{label, key_hex | hit,
        oracles? [{kind, params?, sample_path?}] | oracle_kind? + oracle_params?,
        full_image_key_hex?}]``; one pointer path per label, an ordered oracle
        list per label (``keys_kind="ssh"`` fills enc_*/mac_* defaults; then
        ``oracle_kind`` may be empty). Verdicts carry ``labels``; a label with no
        common path is listed in ``keys.refused``.
        """
        from memdiver.analysis.case import existing_case_dir
        from memdiver.app.vol3_surface_limits import check_synth_request

        check_synth_request(dump_paths, full_image, full_image_sample)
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
            locator=locator, key_label=key_label, keys=keys, keys_kind=keys_kind))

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
        """Blind run: sibling group / N dumps -> differential -> PROVEN keys -> optional plugin.

        Input: ``image_path`` + a group selector (``comm`` / ``pids`` / ``group``, see
        ``image_sibling_diff``; ``isf``, ``include_parent``, ``case_dir``, ``align_by``,
        ``propagate``), or ``dump_paths`` (>= 2 ``.msl`` / ``.mdview``). Candidates come from
        ``sources`` (``differential`` and/or ``keyscan``); every window is checked ONLY
        against the memory of its own member by a memory-only oracle (``oracle_kind`` +
        ``oracle_params`` + ``oracle_sample_path``, else the suggestion; ``residue``,
        ``image_sample`` steer it). ``budget_s`` is seconds per member (<= 0 unlimited).
        Read ``verdict`` (``recovered`` / ``none_proven`` / ``inconclusive``), each member's
        ``proven`` rows (VA, chain, role) and ``key_slots`` (the same key across members).
        Rows carry ``key_id`` / ``fingerprint``; ``include_keys`` adds the key bytes.
        ``synthesize`` also emits plugin ``synth_name`` from the proven keys of every member
        but ``hold_out`` (a member id: the dump index with ``dump_paths``, the pid with
        ``image_path``; else the process pid of exactly one member; default the last)
        (``synth_options``: ``case_dir``, ``symbol_dirs``, ``verify_on``, ``context``
        only). ``synthesis.plugin_path`` is the emitted plugin: in a temp dir unless
        ``synth_options.case_dir`` stores it. Writes one ``.mdview`` per member; seconds to
        minutes.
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
