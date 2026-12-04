"""Volatility 3 CLI: ``memdiver vol3 {list,describe,run,query,annotate,scaffold,check,import,write-config,source,fixture,plugin-dir,synthesize,discover,exec,referee}``.

Thin adapters over the ``vol3.*`` producers in :mod:`memdiver.app.tools_vol3` and
:mod:`memdiver.app.tools_vol3_dev` (the same functions behind the REST routes and
the MCP tools). Unlike REST, ``run`` always executes inline. A user plugin is given
as a FILE (``--source``) and runs UNSANDBOXED in this process; its SHA-256 is
logged. Output is the producer payload as JSON (stdout, or ``-o FILE``); a
:class:`CapabilityError` propagates to the CLI backstop.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ._shared import _decrypt_parent_parser, _warn_tag_status, emit, output_parent_parser


def _json_or_string(text: str) -> Any:
    """A ``--arg``/``--param`` value: JSON when it parses (``[1,2]``, ``7``), else text."""
    try:
        return json.loads(text)
    except ValueError:
        return text


def _key_value(text: str) -> "tuple[str, Any]":
    key, sep, value = text.partition("=")
    if not sep or not key:
        raise argparse.ArgumentTypeError(f"expected key=value, got {text!r}")
    return key, _json_or_string(value)


def _json_object(text: str) -> Dict[str, Any]:
    try:
        value = json.loads(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise argparse.ArgumentTypeError("expected a JSON object")
    return value


def _add_source(p: argparse.ArgumentParser) -> None:
    p.add_argument("--source", metavar="FILE",
                   help="Plugin source file (runs UNSANDBOXED in this process; sha256 logged)")
    p.add_argument("--source-name", dest="source_name", metavar="NAME",
                   help="Plugin source stored in --case (see `vol3 source put`)")


def add_vol3_parser(sub) -> None:
    """Register the ``vol3 <action>`` group on the top-level subparsers."""
    group = sub.add_parser(
        "vol3", help="Volatility 3: run plugins over a .mdview into a case, query, scaffold")
    actions = group.add_subparsers(dest="vol3_action")
    _add_list_describe(actions)
    _add_run(actions)
    _add_query_annotate(actions)
    _add_dev(actions)
    _add_source_fixture(actions)
    _add_synth_exec(actions)
    from .vol3_discover import add_discover_parser
    from .image import _pid_list
    add_discover_parser(actions, _key_value, _pid_list)
    _add_referee(actions)


def _add_list_describe(actions) -> None:
    lst = actions.add_parser("list", parents=[output_parent_parser()],
                             help="Bundled plugins of an OS family")
    lst.add_argument("--os", dest="os_family", default="linux", help="OS family (default: linux)")
    desc = actions.add_parser("describe", parents=[output_parent_parser()],
                              help="A plugin's user requirements")
    desc.add_argument("--plugin", default="", help="Bundled plugin, e.g. linux.pslist")
    desc.add_argument("--case", dest="case_dir", help="Case holding --source-name")
    _add_source(desc)


def _add_run(actions) -> None:
    run = actions.add_parser("run", parents=[output_parent_parser()],
                             help="Run a plugin over a .mdview (inline); --case files the table")
    run.add_argument("--view", required=True, help=".mdview descriptor")
    run.add_argument("--plugin", default="", help="Bundled plugin, e.g. linux.pslist")
    _add_source(run)
    run.add_argument("--arg", action="append", type=_key_value, dest="plugin_args",
                     metavar="KEY=VALUE",
                     help="Plugin argument (repeatable; JSON values, e.g. pid=[1,2])")
    run.add_argument("--case", dest="case_dir", help="Case directory or bare name to register into")
    run.add_argument("--limit", type=int, default=100_000, help="Row cap while running")
    run.add_argument("--timeout", type=float, default=300.0, help="Seconds before stopping")
    run.add_argument("--max-rows", type=int, default=1000, help="Rows echoed in the output")
    run.add_argument("--column-map", type=_json_object, dest="column_map",
                     help='JSON {"Column": "space"|null} overriding address-column detection')
    run.add_argument("--out-dir", dest="out_dir", help="Directory for plugin file outputs")


def _add_query_annotate(actions) -> None:
    q = actions.add_parser("query", parents=[output_parent_parser()],
                           help="SQL or a saved query over a case (neither lists saved queries)")
    q.add_argument("--case", required=True, dest="case_dir", help="Case directory")
    q.add_argument("--sql", help="Read-only SELECT")
    q.add_argument("--saved", help="Built-in saved query name")
    q.add_argument("--param", action="append", type=_json_or_string, dest="params",
                   help="Positional ? binding (repeatable; JSON values)")
    q.add_argument("--limit", type=int, default=1000, help="Row cap (default: 1000)")
    ann = actions.add_parser("annotate", parents=[output_parent_parser()],
                             help="File plugin_row annotations for a registered run")
    ann.add_argument("--case", required=True, dest="case_dir")
    ann.add_argument("--table", required=True)
    ann.add_argument("--run-id", required=True, dest="run_id")
    ann.add_argument("--column", required=True, help="Location column to annotate")
    ann.add_argument("--rows", type=int, nargs="+", help="Row indexes (default: all)")
    ann.add_argument("--label-column", dest="label_column")
    ann.add_argument("--author", default="tool:vol3")


def _add_dev(actions) -> None:
    sc = actions.add_parser("scaffold", parents=[output_parent_parser()],
                            help="Source text of a new plugin")
    sc.add_argument("name")
    sc.add_argument("--os", dest="os_family", default="linux")
    sc.add_argument("--description", default="")
    sc.add_argument("--kernel-only", action="store_true", help="No per-process pid filter")
    chk = actions.add_parser("check", parents=[output_parent_parser()],
                             help="Load a plugin source file; optionally test it against a view")
    _add_source(chk)
    chk.add_argument("--case", dest="case_dir", help="Case holding --source-name")
    chk.add_argument("--view", help=".mdview to test the requirements against")
    imp = actions.add_parser("import", parents=[output_parent_parser()],
                             help="Register an external vol3 output file as a case table")
    imp.add_argument("file", metavar="FILE", help="Parquet / CSV / JSON output file")
    imp.add_argument("--case", required=True, dest="case_dir")
    imp.add_argument("--table", required=True, help="Table name, vol3__<os>_<plugin>")
    imp.add_argument("--capture-id", required=True, dest="capture_id")
    imp.add_argument("--image-sha256", dest="image_sha256")
    imp.add_argument("--locations", type=_json_object, help='JSON {"Column": "space"}')
    imp.add_argument("--format", default="auto")
    wc = actions.add_parser("write-config", parents=[output_parent_parser()],
                            help="Write a vol config.json reproducing a view's stack")
    wc.add_argument("--view", required=True)
    wc.add_argument("--out", required=True, dest="out_path")
    wc.add_argument("--plugin", default="linux.pslist.PsList")
    wc.add_argument("--case", dest="case_dir", help="Case holding --source-name")
    _add_source(wc)


def _add_source_fixture(actions) -> None:
    src = actions.add_parser("source", help="Stored plugin sources of a case: put|get|list")
    src_actions = src.add_subparsers(dest="source_action")
    put = src_actions.add_parser("put", parents=[output_parent_parser()],
                                 help="Store a plugin source file in the case and check it")
    put.add_argument("name")
    put.add_argument("--case", required=True, dest="case_dir")
    put.add_argument("--file", required=True, metavar="FILE", help="Plugin source file")
    put.add_argument("--view", help=".mdview to test the requirements against")
    get = src_actions.add_parser("get", parents=[output_parent_parser()], help="One stored source")
    get.add_argument("name")
    get.add_argument("--case", required=True, dest="case_dir")
    get.add_argument("--origin", choices=("user", "synthesized"),
                     help="Pick the user source or the synthesized plugin when both share NAME")
    lst = src_actions.add_parser("list", parents=[output_parent_parser()], help="Stored sources")
    lst.add_argument("--case", required=True, dest="case_dir")
    fix = actions.add_parser("fixture", help="Plugin fixtures of a case: put|list|run")
    fix_actions = fix.add_subparsers(dest="fixture_action")
    fput = fix_actions.add_parser("put", parents=[output_parent_parser()],
                                  help="Store a fixture: plugin + view + row predicates")
    fput.add_argument("name")
    fput.add_argument("--case", required=True, dest="case_dir")
    fput.add_argument("--view", required=True, help=".mdview descriptor")
    fput.add_argument("--plugin", default="", help="Bundled plugin, e.g. linux.pslist")
    fput.add_argument("--source-name", dest="source_name", help="Stored plugin source")
    fput.add_argument("--arg", action="append", type=_key_value, dest="plugin_args",
                      metavar="KEY=VALUE", help="Plugin argument (repeatable; JSON values)")
    fput.add_argument("--expect", action="append", type=_json_object, required=True,
                      help='Predicate JSON, e.g. \'{"min_rows": 1}\' (repeatable)')
    flst = fix_actions.add_parser("list", parents=[output_parent_parser()], help="Stored fixtures")
    flst.add_argument("--case", required=True, dest="case_dir")
    frun = fix_actions.add_parser("run", parents=[output_parent_parser()],
                                  help="Run a fixture and file its verdict")
    frun.add_argument("name")
    frun.add_argument("--case", required=True, dest="case_dir")
    frun.add_argument("--view", help="Override the stored view")
    frun.add_argument("--limit", type=int, default=100_000)
    frun.add_argument("--timeout", type=float, default=300.0)
    frun.add_argument("--register-run", action="store_true", dest="register_run",
                      help="Also file the plugin table and link the verdict to it")


def _read_source(path: Optional[str]) -> Optional[str]:
    return Path(path).expanduser().read_text(encoding="utf-8") if path else None


def _cmd_vol3_list(args: argparse.Namespace) -> int:
    from memdiver.app.tools_vol3 import vol3_plugins_result
    return emit(args, vol3_plugins_result(args.os_family).payload)


def _cmd_vol3_describe(args: argparse.Namespace) -> int:
    from memdiver.app.tools_vol3 import vol3_describe_result
    return emit(args, vol3_describe_result(
        args.plugin, _read_source(args.source), source_name=args.source_name,
        case_dir=args.case_dir).payload)


def _cmd_vol3_run(args: argparse.Namespace) -> int:
    """Run a plugin on a saved image view and write the result as JSON.

    A case directory records the run when it finishes without cancellation.
    Source supplied on the command line executes in the CLI process.
    """
    from memdiver.app.tools_vol3 import vol3_run_result
    return emit(args, vol3_run_result(
        args.view, args.plugin, dict(args.plugin_args or []), case_dir=args.case_dir,
        limit=args.limit, timeout_s=args.timeout, max_rows=args.max_rows,
        column_map=args.column_map, source=_read_source(args.source),
        out_dir=args.out_dir, source_name=args.source_name).payload)


def _cmd_vol3_query(args: argparse.Namespace) -> int:
    from memdiver.app.tools_vol3 import vol3_query_result
    return emit(args, vol3_query_result(
        args.case_dir, args.sql, args.saved, args.params, args.limit).payload)


def _cmd_vol3_annotate(args: argparse.Namespace) -> int:
    from memdiver.app.tools_vol3 import vol3_annotate_result
    return emit(args, vol3_annotate_result(
        args.case_dir, args.table, args.run_id, args.column, rows=args.rows,
        label_column=args.label_column, author=args.author).payload)


def _cmd_vol3_scaffold(args: argparse.Namespace) -> int:
    from memdiver.app.tools_vol3_dev import vol3_scaffold_result
    return emit(args, vol3_scaffold_result(
        args.name, os_family=args.os_family, description=args.description,
        per_process=not args.kernel_only).payload)


def _cmd_vol3_check(args: argparse.Namespace) -> int:
    from memdiver.app.tools_vol3_dev import vol3_check_result
    return emit(args, vol3_check_result(
        _read_source(args.source), args.view, source_name=args.source_name,
        case_dir=args.case_dir).payload)


def _cmd_vol3_import(args: argparse.Namespace) -> int:
    from memdiver.app.tools_vol3_dev import vol3_import_parquet_result
    return emit(args, vol3_import_parquet_result(
        args.case_dir, args.file, table=args.table, capture_id=args.capture_id,
        image_sha256=args.image_sha256, locations=args.locations,
        format=args.format).payload)


def _cmd_vol3_write_config(args: argparse.Namespace) -> int:
    from memdiver.app.tools_vol3_dev import vol3_write_config_result
    return emit(args, vol3_write_config_result(
        args.view, args.out_path, args.plugin, source=_read_source(args.source),
        source_name=args.source_name, case_dir=args.case_dir).payload)


def _cmd_vol3_source(args: argparse.Namespace) -> int:
    """Store, load, or list plugin source in a case."""
    from memdiver.app import tools_vol3_sources as sources
    action = getattr(args, "source_action", None)
    if action == "put":
        return emit(args, sources.vol3_source_put_result(
            args.case_dir, args.name, _read_source(args.file) or "", args.view).payload)
    if action == "get":
        return emit(args, sources.vol3_source_get_result(
            args.case_dir, args.name, getattr(args, "origin", None)).payload)
    if action == "list":
        return emit(args, sources.vol3_source_list_result(args.case_dir).payload)
    print("memdiver vol3 source: pick an action: put, get, list", file=sys.stderr)
    return 1


def _cmd_vol3_fixture(args: argparse.Namespace) -> int:
    """Store, list, or run a case fixture and report the result as JSON."""
    from memdiver.app import tools_vol3_fixtures as fixtures
    action = getattr(args, "fixture_action", None)
    if action == "put":
        return emit(args, fixtures.vol3_fixture_put_result(
            args.case_dir, args.name, view_path=args.view, expect=args.expect,
            plugin=args.plugin, source_name=args.source_name,
            args=dict(args.plugin_args or [])).payload)
    if action == "list":
        return emit(args, fixtures.vol3_fixture_list_result(args.case_dir).payload)
    if action == "run":
        return emit(args, fixtures.vol3_fixture_run_result(
            args.case_dir, args.name, view_path=args.view, limit=args.limit,
            timeout_s=args.timeout, register_run=args.register_run).payload)
    print("memdiver vol3 fixture: pick an action: put, list, run", file=sys.stderr)
    return 1


def _add_synth_exec(actions) -> None:
    pdir = actions.add_parser(
        "plugin-dir", parents=[output_parent_parser()],
        help="Print the installed memdiver/vol3plugins directory (for vol -p)",
        description="Prints the bare absolute path, so "
                    "`vol -p \"$(memdiver vol3 plugin-dir)\" ...` works; "
                    "--json (or -o FILE) gives the JSON payload instead.")
    pdir.add_argument("--json", action="store_true",
                      help="Print the JSON payload instead of the bare path")
    _add_synthesize(actions)
    exe = actions.add_parser(
        "exec", parents=[output_parent_parser()],
        help="Run a plugin by NAME under the stock vol launcher (a subprocess)",
        description="Options go BEFORE the plugin name; everything after it is "
                    "passed to the plugin, e.g. `vol3 exec --image x.msl msl.info` "
                    "or `vol3 exec --image img.lime -p <case>/vol3/plugins "
                    "mymod.MyPlugin --pid 42` or `vol3 exec --view-path kernel.mdview "
                    "linux.dmcrypt`. vol GLOBAL options after the name "
                    "(-p -s -l -u -v --cache-path --clear-cache --offline --parallelism, "
                    "their abbreviations and short clusters, a bare --) are refused; "
                    "plugin flags such as --output/--filter/--save are fine; path arguments "
                    "the plugin itself takes are passed through unchecked.")
    target = exe.add_mutually_exclusive_group(required=True)
    target.add_argument("--image", "-f", dest="image_path",
                        help="Memory image / .msl for vol -f")
    target.add_argument("--view-path", dest="view_path", metavar="X.mdview",
                        help="Kernel, process or image view (image: e.g. a Windows image + "
                             "its ISF): vol -f its image, -s its ISF profile (unless -s is "
                             "given) and, for a process view, --pid when the plugin takes one")
    exe.add_argument("-p", "--plugin-dir", action="append", dest="plugin_dirs", default=[],
                     metavar="DIR", help="Extra vol -p directory (repeatable; no ';', "
                                         "never one holding vol3/history)")
    exe.add_argument("-s", "--symbol-dir", action="append", dest="symbol_dirs", default=[],
                     metavar="DIR", help="ISF directory for vol -s (repeatable; adds --offline)")
    exe.add_argument("--no-memdiver-plugins", action="store_false",
                     dest="include_memdiver_plugins",
                     help="Do not put memdiver/vol3plugins first on -p")
    exe.add_argument("--timeout", type=int, default=900, help="Seconds before stopping")
    exe.add_argument("--max-rows", type=int, default=1000, help="Rows echoed in the output")
    exe.add_argument("--out-dir", dest="out_dir",
                     help="Directory for files the plugin writes (default: discarded)")
    _add_launcher(exe)
    exe.add_argument("plugin", help="vol plugin name, e.g. msl.info or linux.pslist.PsList")
    exe.add_argument("plugin_args", nargs=argparse.REMAINDER,
                     help="Arguments passed to the plugin (after its name)")


def _add_referee(actions) -> None:
    ref = actions.add_parser(
        "referee", parents=[output_parent_parser()],
        help="Score ANY vol3 plugin against a corpus's ground-truth sidecars",
        description="Runs the plugin over every capture of --corpus that has a "
                    "<stem>.secrets.json sidecar, under the stock vol (and --alt-vol), and "
                    "prints per capture x tree: recall, false rows, runtime, exit status. "
                    "The rows are mapped to the sidecar by a column spec: a built-in for our "
                    "own plugins, or --spec FILE (.json/.toml). Exit 0 when every run exited "
                    "ok, 1 otherwise. The plugin FILE is imported and run by vol.")
    ref.add_argument("--plugin", required=True,
                     help="vol plugin name (linux.dmcrypt) or a plugin .py file")
    ref.add_argument("--corpus", required=True, help="Directory of captures + .secrets.json sidecars")
    ref.add_argument("--spec", help="Column spec: .json/.toml file or a built-in plugin name "
                                    "(default: the plugin's built-in spec)")
    ref.add_argument("--alt-vol", dest="alt_vol",
                     help="A second vol tree (vol.py) scored beside the stock one "
                          "(default: MEMDIVER_VOL3_ALT_VOL_PY)")
    ref.add_argument("--pid", type=int, action="append", dest="pid_filter", default=[],
                     help="Pass --pid N to the plugin (repeatable)")
    ref.add_argument("--capture", action="append", dest="capture_filter", default=[],
                     metavar="TEXT", help="Only captures whose stem contains TEXT (repeatable)")
    ref.add_argument("-p", "--plugin-dir", action="append", dest="plugin_dirs", default=[],
                     metavar="DIR", help="Extra vol -p directory (repeatable)")
    ref.add_argument("--timeout", type=float, default=900, help="Seconds per run (default 900)")
    ref.add_argument("--workers", type=int, default=None,
                     help="Parallel (capture x tree) runs (default min(2, cpu count))")
    _add_launcher(ref)


def _add_launcher(p: argparse.ArgumentParser) -> None:
    p.add_argument("--vol-bin", dest="vol_bin",
                   help="vol / vol.py launcher (default: MEMDIVER_VOL3_BIN, else PATH)")
    p.add_argument("--vol-python", dest="vol_python",
                   help="Interpreter owning that launcher's volatility3")


def _add_synthesize(actions) -> None:
    syn = actions.add_parser(
        "synthesize", parents=[output_parent_parser(), _decrypt_parent_parser()],
        help="Located key in N dumps -> a standalone vol3 plugin, verified by its oracle",
        description="Keys are secrets: prefer --key-hex-file FILE (or '-' for stdin, "
                    "one hex key per line, one per dump or one for all) over --key-hex, "
                    "which is visible in the process list. No key is echoed. Exit 0 "
                    "when every verify target proved the key (or none ran), 3 otherwise.")
    syn.add_argument("dumps", nargs="+", help="Captures holding the key (.msl or raw)")
    syn.add_argument("--name", required=True, help="Plugin name (a Python identifier)")
    syn.add_argument("--oracle-kind", dest="oracle_kind", default="",
                     help="memdiver.oracles format that decides Proven, e.g. gocryptfs-gcm "
                          "(required unless --keys-file gives every label its oracles)")
    form = syn.add_mutually_exclusive_group(required=True)
    form.add_argument("--key-hex", action="append", dest="key_hex", metavar="HEX",
                      help="The key as hex (repeatable: one per dump)")
    form.add_argument("--key-hex-file", dest="key_hex_file", metavar="FILE",
                      help="File ('-' = stdin) with one hex key per line")
    form.add_argument("--hit", type=_json_object,
                      help='A located key: {"offset", "length"} or {"key_hex"} (+ dump_path)')
    form.add_argument("--keys-file", dest="keys_file", metavar="FILE",
                      help="Multi-key: JSON file ('-' = stdin) with a list of "
                           "{label, key_hex | hit, oracles?, oracle_kind?, oracle_params?, "
                           "full_image_key_hex?}; ONE plugin finds and proves every label")
    syn.add_argument("--keys-kind", dest="keys_kind", metavar="KIND",
                     help="Default per-label oracle lists for --keys-file (ssh: enc_* -> "
                          "derived-state aes, packet-residue; mac_* -> derived-state "
                          "hmac-sha256, packet-residue)")
    syn.add_argument("--oracle-sample", action="append", dest="oracle_samples", default=[],
                     metavar="PATH", help="Oracle evidence, e.g. a gocryptfs cipher dir "
                                          "(once for all dumps, or once per dump)")
    syn.add_argument("--oracle-param", action="append", type=_key_value, dest="oracle_params",
                     metavar="KEY=VALUE", help="Oracle parameter (repeatable; JSON values)")
    syn.add_argument("--context", type=int, default=None,
                     help="Bytes either side of the key the anchor is measured over")
    syn.add_argument("--case", dest="case_dir",
                     help="Existing case (name or directory) to store the plugin in")
    syn.add_argument("--verify-on", action="append", dest="verify_on", metavar="TARGET",
                     help="Verify target (repeatable; default: msl)")
    syn.add_argument("--no-verify", action="store_true", dest="no_verify",
                     help="Skip the in-process verification")
    syn.add_argument("--allow-high-entropy-context", action="store_true",
                     dest="allow_high_entropy_context")
    from memdiver.app.vol3_synth_locator import SYNTH_LOCATORS

    syn.add_argument("--locator", choices=SYNTH_LOCATORS,
                     default="auto", help="How the plugin finds the key: the bytes around it "
                     "(anchor_regex), the pointer chain from a module global (pointer_path: "
                     "process views), or auto (anchor, else pointer path for sibling views)")
    syn.add_argument("--key-label", dest="key_label", metavar="LABEL",
                     help="The key's role (e.g. enc_c2s), shown on rows a pointer path found")
    img = syn.add_argument_group("full-image verification under stock vol")
    img.add_argument("--full-image", dest="full_image", help="Full memory image to run it on")
    img.add_argument("--pid", type=int, help="Process the plugin is narrowed to (--pid)")
    img.add_argument("--full-image-sample", dest="full_image_sample", metavar="PATH",
                     help="The image's OWN oracle evidence (another session's vault)")
    img_key = img.add_mutually_exclusive_group()
    img_key.add_argument("--full-image-key-hex", dest="full_image_key_hex", metavar="HEX",
                         help="Ground-truth key of the image (never echoed)")
    img_key.add_argument("--full-image-key-hex-file", dest="full_image_key_hex_file",
                         metavar="FILE", help="File ('-' = stdin) holding that key")
    img.add_argument("-s", "--symbol-dir", action="append", dest="symbol_dirs", default=[],
                     metavar="DIR", help="ISF directory for the image (repeatable)")
    img.add_argument("--prove-pid", type=int, action="append", dest="prove_pids", default=[],
                     metavar="PID", help="Held-out mode: also prove on this pid of the image "
                     "(--full-image, else the .mdview sources' image); repeatable")
    img.add_argument("--prove-path", action="append", dest="prove_paths", default=[],
                     metavar="DUMP", help="Held-out mode: also run the plugin on this capture "
                     "it did not learn from, judged by its oracle alone; repeatable")
    _add_launcher(syn)


def _cli_invalid(message: str) -> Exception:
    from memdiver.core.service_errors import CapabilityError, ErrorCategory
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT,
                           code="synth.vol3_plugin.cli_key_input")


def _read_secret_lines(path: str) -> List[str]:
    """Non-empty, stripped lines of FILE or stdin (``-``); never echoed."""
    text = sys.stdin.read() if path == "-" else Path(path).expanduser().read_text(
        encoding="utf-8")
    return [line.strip() for line in text.splitlines() if line.strip()]


def _synth_key_hex(args: argparse.Namespace) -> Any:
    keys = _read_secret_lines(args.key_hex_file) if args.key_hex_file else (args.key_hex or [])
    if args.key_hex_file and not keys:
        raise _cli_invalid("--key-hex-file holds no key")
    if len(keys) > 1 and len(keys) != len(args.dumps):
        _refuse_key_count(args, len(keys))
    return keys[0] if len(keys) == 1 else keys


def _refuse_key_count(args: argparse.Namespace, count: int) -> None:
    """Refuse *count* keys that match neither one-for-all nor one-per-dump.

    A missing dump is named first: several dumps passed as ONE argument (a quoted list,
    or an unquoted ``$VAR`` in zsh, which does not word-split) is one missing path, and
    "N keys for 1 dumps" would hide that."""
    from memdiver.core.service_errors import FileNotFoundServiceError

    missing = [d for d in args.dumps if not Path(d).expanduser().exists()]
    if missing:
        hint = (" (one argument per dump: is this several dumps passed as one quoted "
                "argument?)" if any(any(c.isspace() for c in d) for d in missing) else "")
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}{hint}",
                                       code="synth.vol3_plugin.cli_dump_not_found")
    given = "--key-hex-file holds" if args.key_hex_file else "--key-hex is given"
    raise _cli_invalid(f"{given} {count} keys for {len(args.dumps)} dump(s): give one key "
                       f"for all dumps, or one per dump in dump order (one per line)")


def _synth_keys(args: argparse.Namespace) -> Any:
    """The ``keys`` list of ``--keys-file`` (never echoed: it holds key material), or None."""
    if not args.keys_file:
        return None
    if args.keys_file == "-" and args.full_image_key_hex_file == "-":
        raise _cli_invalid("only one of --keys-file / --full-image-key-hex-file can be '-'")
    text = sys.stdin.read() if args.keys_file == "-" else Path(args.keys_file).expanduser(
    ).read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except ValueError:
        raise _cli_invalid("--keys-file is not JSON (a list of key entries)") from None


def _synth_image_key_hex(args: argparse.Namespace) -> str:
    if not args.full_image_key_hex_file:
        return args.full_image_key_hex or ""
    if args.full_image_key_hex_file == "-" and args.key_hex_file == "-":
        raise _cli_invalid("only one of --key-hex-file / --full-image-key-hex-file can be '-'")
    lines = _read_secret_lines(args.full_image_key_hex_file)
    return lines[0] if lines else ""


def _synth_kwargs(args: argparse.Namespace) -> Dict[str, Any]:
    """Producer kwargs; the producer's defaults stay where a flag was not given."""
    from memdiver.analysis.case import existing_case_dir

    samples = args.oracle_samples
    kwargs: Dict[str, Any] = {
        "dump_paths": list(args.dumps), "name": args.name, "oracle_kind": args.oracle_kind,
        "key_hex": "" if args.hit or args.keys_file else _synth_key_hex(args),
        "hit": args.hit, "keys": _synth_keys(args), "keys_kind": args.keys_kind,
        "oracle_sample_path": samples[0] if len(samples) == 1 else (samples or None),
        "oracle_params": dict(args.oracle_params) if args.oracle_params else None,
        "case_dir": existing_case_dir(args.case_dir),
        "full_image": args.full_image, "pid": args.pid,
        "full_image_sample": args.full_image_sample,
        "full_image_key_hex": _synth_image_key_hex(args),
        "symbol_dirs": list(args.symbol_dirs), "vol_bin": args.vol_bin,
        "prove_pids": list(args.prove_pids) or None,
        "prove_paths": list(args.prove_paths) or None,
        "locator": args.locator, "key_label": args.key_label,
        "vol_python": args.vol_python, "key_file": args.key_file,
        "passphrase": args.passphrase, "kem_key_file": args.kem_key_file,
        "allow_high_entropy_context": args.allow_high_entropy_context,
        "on_source": _warn_tag_status,
    }
    if args.context is not None:
        kwargs["context"] = args.context
    if args.no_verify:
        kwargs["verify_on"] = ()
    elif args.verify_on:
        kwargs["verify_on"] = tuple(args.verify_on)
    return kwargs


def _cmd_vol3_plugin_dir(args: argparse.Namespace) -> int:
    from memdiver.app.tools_pipeline import vol3_plugin_dir
    payload = vol3_plugin_dir()
    if args.json or args.output:
        return emit(args, payload)
    print(payload["path"])  # the bare path is the documented `vol -p "$(...)"` contract
    return 0


def _cmd_vol3_synthesize(args: argparse.Namespace) -> int:
    """Write synthesis and verification results. Return 3 for a failed proof."""
    from memdiver.app.tools_pipeline import synthesize_vol3_plugin
    payload = synthesize_vol3_plugin(**_synth_kwargs(args))
    verdicts = payload["verdicts"]
    prove_paths = {Path(path).expanduser().resolve() for path in args.prove_paths}
    targets = []
    for verdict in verdicts:
        target = verdict["target"]
        if prove_paths and Path(verdict["dump_path"]).resolve() in prove_paths:
            target = verdict["name"]
        targets.append(f"{target}:{verdict['status']}")
    print(f"memdiver: proven={payload['proven']} proven_hits={payload['proven_hits']} "
          f"targets={targets}", file=sys.stderr)
    for diagnostic in payload["diagnostics"]:
        print(f"memdiver: {diagnostic.get('message', diagnostic)}", file=sys.stderr)
    emit(args, payload)
    return 0 if payload["proven"] or not verdicts else 3


def _cmd_vol3_discover(args: argparse.Namespace) -> int:
    from .vol3_discover import cmd_vol3_discover
    return cmd_vol3_discover(args)


def _exec_view_payload(args: argparse.Namespace) -> Dict[str, Any]:
    """Run the plugin on the image behind ``--view`` (the shared view resolver)."""
    from memdiver.app.vol3_view_exec import vol3_exec_view_result
    return vol3_exec_view_result(
        args.plugin, args.view_path, args=list(args.plugin_args or []),
        symbol_dirs=args.symbol_dirs, plugin_dirs=args.plugin_dirs, timeout_s=args.timeout,
        max_rows=args.max_rows, vol_bin=args.vol_bin, vol_python=args.vol_python,
        out_dir=args.out_dir, include_memdiver_plugins=args.include_memdiver_plugins).payload


def _cmd_vol3_exec(args: argparse.Namespace) -> int:
    """Run the external Volatility launcher and report its exit result."""
    from memdiver.app.tools_vol3_dev import vol3_exec_result
    if getattr(args, "view_path", None):
        payload = _exec_view_payload(args)
    else:
        payload = vol3_exec_result(
            args.plugin, args.image_path, plugin_dirs=args.plugin_dirs,
            symbol_dirs=args.symbol_dirs, args=list(args.plugin_args or []),
            include_memdiver_plugins=args.include_memdiver_plugins, timeout_s=args.timeout,
            max_rows=args.max_rows, vol_bin=args.vol_bin, vol_python=args.vol_python,
            out_dir=args.out_dir).payload
    if not payload["ok"]:
        print(f"memdiver: vol exited {payload['returncode']}: "
              f"{payload['stderr_tail'].strip()[-2000:]}", file=sys.stderr)
    emit(args, payload)
    return 0 if payload["ok"] else 1


def _cmd_vol3_referee(args: argparse.Namespace) -> int:
    """Write the corpus check as JSON and print its score table to stderr."""
    from memdiver.app.tools_vol3_referee import referee_result
    payload = referee_result(
        args.plugin, args.corpus, args.spec, [args.vol_bin] if args.vol_bin else None,
        args.pid_filter or None, args.timeout, capture_filter=args.capture_filter,
        plugin_dirs=args.plugin_dirs, alt_vol=args.alt_vol, vol_python=args.vol_python,
        allow_plugin_files=True, workers=args.workers).payload
    print(payload["table"], file=sys.stderr)
    emit(args, payload)
    return 0 if payload["ok"] else 1


_VOL3_HANDLERS: Dict[str, Callable[[argparse.Namespace], int]] = {
    "list": _cmd_vol3_list, "describe": _cmd_vol3_describe, "run": _cmd_vol3_run,
    "query": _cmd_vol3_query, "annotate": _cmd_vol3_annotate,
    "scaffold": _cmd_vol3_scaffold, "check": _cmd_vol3_check,
    "import": _cmd_vol3_import, "write-config": _cmd_vol3_write_config,
    "source": _cmd_vol3_source, "fixture": _cmd_vol3_fixture,
    "plugin-dir": _cmd_vol3_plugin_dir, "synthesize": _cmd_vol3_synthesize,
    "discover": _cmd_vol3_discover,
    "exec": _cmd_vol3_exec, "referee": _cmd_vol3_referee,
}


def _cmd_vol3(args: argparse.Namespace) -> int:
    """Dispatch a ``vol3 <action>`` subcommand to its handler."""
    handler: Optional[Callable] = _VOL3_HANDLERS.get(
        getattr(args, "vol3_action", None) or "")
    if handler is None:
        print("memdiver vol3: pick an action: " + ", ".join(_VOL3_HANDLERS),
              file=sys.stderr)
        return 1
    return handler(args)
