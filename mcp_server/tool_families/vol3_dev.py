"""Expose Volatility plugin execution and corpus evaluation through MCP."""

from typing import Any, Dict, List, Optional, Union

from memdiver.app import tools_vol3_dev, tools_vol3_referee
from memdiver.app.tools_vol3_dev import DEFAULT_EXEC_MAX_ROWS, DEFAULT_EXEC_TIMEOUT_S

from ._context import ToolContext


def _admitted_case(case_dir: Optional[str], roots: List[Any]) -> Optional[str]:
    """The case directory *case_dir* names (bare name or path), admitted under the read
    sandbox like the REST route's read-path check: its plugins are IMPORTED by ``vol -p``."""
    from memdiver.analysis.case import existing_case_dir
    from memdiver.core.path_sandbox import admit, is_bare_case_name

    if not case_dir or not case_dir.strip():
        return None
    # A path is admitted BEFORE it is opened, so a refusal never tells whether it is a case.
    given = case_dir if is_bare_case_name(case_dir) else str(admit(case_dir, roots))
    found = existing_case_dir(given)
    return str(admit(found, roots)) if found else None


def register(mcp, ctx: ToolContext) -> None:
    """Register the plugin execution and referee tools."""
    @mcp.tool()
    def vol3_exec(
        plugin: str, image_path: str, plugin_dirs: Optional[List[str]] = None,
        symbol_dirs: Optional[List[str]] = None, args: Optional[List[str]] = None,
        include_memdiver_plugins: bool = True, timeout_s: int = DEFAULT_EXEC_TIMEOUT_S,
        max_rows: int = DEFAULT_EXEC_MAX_ROWS, vol_bin: Optional[str] = None,
        vol_python: Optional[str] = None, out_dir: Optional[str] = None,
    ) -> str:
        """Run a Volatility 3 plugin by NAME under the stock ``vol`` launcher (a subprocess).

        ``vol -q -r json [-s symbol_dirs --offline] -p <memdiver/vol3plugins;plugin_dirs>
        -f image_path plugin args...``: e.g. ``plugin="msl.info"`` over an ``.msl``,
        or a synthesized plugin (``plugin_dirs=["<case>/vol3/plugins"]``). ``args``
        go after the plugin name (``["--pid", "42"]``). Code in every ``-p``
        directory is IMPORTED by vol; a directory holding ``vol3/history`` and
        ``;`` in any path are refused. A failing plugin is ``ok: false`` with
        ``returncode`` and ``stderr_tail``; ``rows`` holds at most ``max_rows``
        (``row_count`` is the total). ``out_dir`` keeps files a plugin writes.
        ``timeout_s`` is 1..900. vol GLOBAL options in ``args`` (``-p -s -l -u -v
        --cache-path --clear-cache --offline --parallelism``, abbreviations, a bare
        ``--``) are refused; plugin flags like ``--output`` are allowed; path arguments a plugin itself takes
        are NOT checked against the read sandbox.
        """
        from memdiver.app.vol3_surface_limits import check_exec_timeout

        check_exec_timeout(timeout_s)
        return tools_vol3_dev.vol3_exec_result(
            plugin, image_path, plugin_dirs=plugin_dirs or [], symbol_dirs=symbol_dirs or [],
            args=args, include_memdiver_plugins=include_memdiver_plugins,
            timeout_s=timeout_s, max_rows=max_rows, vol_bin=vol_bin, vol_python=vol_python,
            out_dir=out_dir)

    @mcp.tool()
    def vol3_exec_view(
        plugin: str, view_path: str, args: Optional[List[str]] = None,
        symbol_dirs: Optional[List[str]] = None, plugin_dirs: Optional[List[str]] = None,
        timeout_s: int = DEFAULT_EXEC_TIMEOUT_S, max_rows: int = DEFAULT_EXEC_MAX_ROWS,
        vol_bin: Optional[str] = None, vol_python: Optional[str] = None,
        out_dir: Optional[str] = None, case_dir: Optional[str] = None,
    ) -> str:
        """Run a Volatility 3 plugin by NAME on the image behind a kernel, process or image ``.mdview``.

        Like ``vol3_exec`` with ``-f`` = the view's image and ``-s`` = a server-owned
        directory holding the view's ISF profile (``symbol_dirs`` overrides it). An image
        view (``image_open_view(view="image")``, e.g. a Windows image with its kernel ISF)
        is read ONLY this way: any plugin of its OS runs on it. ``case_dir`` (a case name or
        directory inside the read sandbox) adds that case's registered plugins
        (``<case>/vol3/plugins``, e.g. one ``vol3_discover`` synthesized) to ``-p``. For a
        process view ``--pid <pid>`` is added when the plugin declares a pid argument and
        ``args`` hold none (e.g. ``memdiver.ssh`` gets it, ``linux.dmcrypt`` does not).
        The image and ISF the view names are checked against the read sandbox. Refusals:
        ``vol3.exec_view.not_a_view``, ``vol3.exec_view.no_profile``, ``image_not_found``,
        ``isf_not_found``, ``path.outside_sandbox``. The result is ``vol3_exec``'s plus
        ``view: {view_path, image_path, isf, os_family, symbol_source, pid, pid_flag}``.
        """
        from memdiver.app.vol3_surface_limits import check_exec_timeout
        from memdiver.app.vol3_view_exec import vol3_exec_view_result
        from memdiver.core.sandbox_roots import sandbox_roots

        check_exec_timeout(timeout_s)
        roots = sandbox_roots(ctx.session.dataset_root)
        return vol3_exec_view_result(
            plugin, view_path, args=args, symbol_dirs=symbol_dirs or [],
            plugin_dirs=plugin_dirs or [], timeout_s=timeout_s, max_rows=max_rows,
            vol_bin=vol_bin, vol_python=vol_python, out_dir=out_dir,
            read_roots=roots, case_dir=_admitted_case(case_dir, roots))

    @mcp.tool()
    def vol3_referee(
        plugin: str, corpus: str, spec: Union[str, Dict[str, Any]] = "",
        pid_filter: Optional[List[int]] = None, capture_filter: Optional[List[str]] = None,
        timeout_s: int = 900,
    ) -> str:
        """Score a Volatility 3 plugin NAME against a corpus's ground-truth sidecars.

        Runs ``plugin`` (e.g. ``linux.dmcrypt``, ``memdiver.ssh``) over every capture in
        ``corpus`` (a directory of captures with ``<stem>.secrets.json`` sidecars) under
        the stock vol (and ``MEMDIVER_VOL3_ALT_VOL_PY`` when set) and reports per capture
        x vol tree: ``recall`` (proven rows found / expected), ``false_rows`` (proven rows
        no ground truth explains), ``seconds`` and ``exit_status``. ``spec`` is the column
        spec mapping rows to the sidecar: omit it for the plugin's built-in, or pass a
        spec object (``claims`` of ``secret_path``, ``match`` hex_equal|contains|pid_va,
        ``row_key_column``, ``proven_column``/``proven_values``) or a built-in plugin name.
        ``pid_filter`` adds ``--pid``; ``capture_filter`` keeps stems containing any
        string; at most 4 captures per call; ``timeout_s`` is per run, 1..900. Plugin
        FILES, plugin directories, launcher paths and spec files are CLI-only.
        """
        from memdiver.app.vol3_surface_limits import REFEREE_MAX_CAPTURES, check_referee_request

        # "" = the plugin's built-in spec; a non-null default keeps the tool schema free of
        # {"type": "null"} branches, which strict tool-calling backends reject.
        spec = spec or None
        check_referee_request(spec, timeout_s)
        return tools_vol3_referee.referee_result(
            plugin, corpus, spec, pid_filter=pid_filter, timeout=timeout_s,
            capture_filter=capture_filter, max_captures=REFEREE_MAX_CAPTURES,
            allow_plugin_files=False)
