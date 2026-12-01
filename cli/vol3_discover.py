"""``memdiver vol3 discover``: the blind run (``discover_keys_result``) from a shell.

Thin adapter: a sibling group of one image (``--image`` + ``--comm`` / ``--pids`` /
``--group``) or N positional dumps -> differential -> memory-only oracle -> proven keys
-> (``--synthesize NAME``) a plugin. Runs inline. Output is the producer payload as JSON
(stdout, or ``-o FILE``); key bytes only with ``--include-keys``. Exit 0 when the group
verdict is ``recovered``, 3 otherwise (``none_proven`` / ``inconclusive``).
"""

import argparse
import sys
from typing import Any, Dict

from ._shared import emit, output_parent_parser

EXIT_NOT_RECOVERED = 3


def add_discover_parser(actions, key_value, pid_list) -> None:
    """Register ``vol3 discover`` (*key_value* / *pid_list*: the argparse type callables)."""
    from memdiver.app.tools_discover import DEFAULT_TOP, SOURCES
    from memdiver.core.image.sibling_diff import ALIGN_BY_AUTO, ALIGN_BY_CHOICES
    from memdiver.engine.candidate_oracle import DEFAULT_BUDGET_S
    d = actions.add_parser(
        "discover", parents=[output_parent_parser()],
        help="Blind run: sibling group / N dumps -> proven keys (no ground truth) -> plugin",
        description="Differential over a sibling group of IMAGE (--image + --comm/--pids/"
                    "--group) or over N positional dumps (.msl/.mdview), candidates checked "
                    "by a memory-only oracle against the memory of the member each came "
                    "from. Prints the proven keys (key_id/fingerprint, VA, chain), the "
                    "key slots shared by members and a verdict; --synthesize NAME also "
                    "emits a plugin from the proven keys (held-out member proves it). "
                    "Exit 0 when recovered, 3 otherwise.")
    d.add_argument("dumps", nargs="*", help="N dumps (.msl/.mdview) instead of --image")
    d.add_argument("--image", dest="image_path", help="Memory image holding the sibling group")
    d.add_argument("--isf", help="Use this ISF file instead of the cached profile")
    d.add_argument("--comm", help="The only sibling group of this comm (>= 2 members)")
    d.add_argument("--pids", type=pid_list, help="Members to compare, e.g. 11642,11653")
    d.add_argument("--group", type=int, help="Index into the groups 'image siblings' lists")
    d.add_argument("--include-parent", action="store_true", dest="include_parent",
                   help="Also compare the listener / intermediates (default: sessions)")
    d.add_argument("--top", type=int, default=DEFAULT_TOP, help="Ranked regions taken")
    d.add_argument("--align-by", choices=ALIGN_BY_CHOICES, default=ALIGN_BY_AUTO,
                   dest="align_by", help="Override the regime the group's shape chooses")
    d.add_argument("--no-propagate", action="store_true", dest="no_propagate",
                   help="Skip pointer propagation of heap objects (dumps that cannot "
                        "propagate, e.g. native .msl, skip it anyway, with a warning)")
    d.add_argument("--case", dest="case_dir",
                   help="Case directory or bare name for the member .mdview files")
    d.add_argument("--source", action="append", choices=SOURCES, dest="sources",
                   help="Candidate source (repeatable; default: both)")
    d.add_argument("--oracle-kind", dest="oracle_kind", default="",
                   help="memdiver.oracles format (default: suggested from the first member)")
    d.add_argument("--oracle-param", action="append", type=key_value, dest="oracle_params",
                   metavar="KEY=VALUE", help="Oracle parameter (repeatable; JSON values)")
    d.add_argument("--oracle-sample", dest="oracle_sample_path", metavar="PATH",
                   help="Oracle evidence, e.g. a gocryptfs cipher dir")
    d.add_argument("--image-sample", action=argparse.BooleanOptionalAction, default=None,
                   dest="image_sample",
                   help="Recover a page-cache vault sample (default: vault daemons only)")
    d.add_argument("--residue", action=argparse.BooleanOptionalAction, default=None,
                   help="Packet-residue oracle on/off (default: as suggested)")
    d.add_argument("--unaligned", action="store_true", help="Also test unaligned windows")
    d.add_argument("--length", type=int, action="append", dest="lengths", metavar="BYTES",
                   help="Candidate key length (repeatable; default: the oracle's)")
    d.add_argument("--budget", type=float, default=DEFAULT_BUDGET_S, dest="budget_s",
                   metavar="SECONDS", help="Wall-clock deadline per member, keyscan and the "
                                           "differential sweep together (<= 0: unlimited)")
    d.add_argument("--max-regions", type=int, dest="max_regions", help="Regions swept per member")
    d.add_argument("--include-keys", action="store_true", dest="include_keys",
                   help="Add key_hex to the proven rows (secrets: off by default)")
    d.add_argument("--synthesize", metavar="NAME", dest="synth_name",
                   help="Also emit plugin NAME from the proven keys; it is written to a "
                        "temp dir (path printed) unless --synth-case is given -- move it "
                        "out of the temp dir when it was derived from private data")
    d.add_argument("--hold-out", type=int, dest="hold_out", metavar="MEMBER",
                   help="Member that proves the plugin without teaching it (default: "
                        "last): its member id -- the dump index (0-based) with N dumps, "
                        "the pid with --image -- or else the process pid of exactly one "
                        "member (.mdview/.msl)")
    d.add_argument("--synth-case", dest="synth_case", help="Existing case to store the plugin in")
    d.add_argument("-s", "--symbol-dir", action="append", dest="symbol_dirs", default=[],
                   metavar="DIR", help="ISF directory for the plugin's image proof (repeatable)")
    d.add_argument("--vol-bin", dest="vol_bin", help="vol launcher for the plugin's proof")
    d.add_argument("--vol-python", dest="vol_python", help="Interpreter of that launcher")
    d.add_argument("--json", action="store_true",
                   help="Print only the JSON payload (no summary on stderr)")


def _synth_options(args: argparse.Namespace) -> Dict[str, Any]:
    from memdiver.analysis.case import existing_case_dir
    options: Dict[str, Any] = {}
    if args.synth_case:
        options["case_dir"] = existing_case_dir(args.synth_case)
    if args.symbol_dirs:
        options["symbol_dirs"] = list(args.symbol_dirs)
    for name in ("vol_bin", "vol_python"):
        if getattr(args, name):
            options[name] = getattr(args, name)
    return options


def discover_kwargs(args: argparse.Namespace) -> Dict[str, Any]:
    """Producer kwargs; the producer's defaults stay where a flag was not given."""
    kwargs: Dict[str, Any] = {
        "image_path": args.image_path, "isf": args.isf, "comm": args.comm,
        "pids": args.pids, "group": args.group, "include_parent": args.include_parent,
        "dump_paths": list(args.dumps) or None, "top": args.top, "align_by": args.align_by,
        "propagate": not args.no_propagate, "case_dir": args.case_dir,
        "oracle_kind": args.oracle_kind,
        "oracle_params": dict(args.oracle_params) if args.oracle_params else None,
        "oracle_sample_path": args.oracle_sample_path, "image_sample": args.image_sample,
        "residue": args.residue, "unaligned": args.unaligned, "lengths": args.lengths,
        "budget_s": args.budget_s, "max_regions": args.max_regions,
        "include_keys": args.include_keys, "hold_out": args.hold_out,
        "synthesize": bool(args.synth_name), "synth_options": _synth_options(args) or None,
    }
    if args.sources:
        kwargs["sources"] = tuple(args.sources)
    if args.synth_name:
        kwargs["synth_name"] = args.synth_name
    return kwargs


def _print_plugin_path(synthesis: Dict[str, Any]) -> None:
    """The emitted plugin's full path on stderr, and a move hint when it is in a temp dir."""
    path = synthesis.get("plugin_path")
    if not path:
        return
    print(f"memdiver: plugin written to {path}", file=sys.stderr)
    if not (synthesis.get("result") or {}).get("stored"):
        print("memdiver: that is a temp dir; move the plugin out of it (or pass --synth-case) "
              "when it was derived from private data", file=sys.stderr)


def cmd_vol3_discover(args: argparse.Namespace) -> int:
    """Run the discovery command and return the status of the group verdict."""
    from memdiver.app.tools_discover import discover_keys_result
    payload = dict(discover_keys_result(**discover_kwargs(args)).payload)
    if not args.json:
        for warning in payload.get("warnings") or ():
            print(f"memdiver: warning {warning['code']}: {warning['message']}", file=sys.stderr)
        keys = sum(len(m["proven"]) for m in payload["members"])
        print(f"memdiver: verdict={payload['verdict']} proven_rows={keys} "
              f"slots={len(payload['key_slots'])} ({payload['verdict_reason']})",
              file=sys.stderr)
        synthesis = payload.get("synthesis") or {}
        if synthesis:
            print(f"memdiver: synthesis={synthesis.get('status')} "
                  f"{synthesis.get('code') or 'pairing=%s' % synthesis.get('pairing')} "
                  f"labels={len(synthesis.get('labels') or [])}", file=sys.stderr)
            _print_plugin_path(synthesis)
    emit(args, payload)
    return 0 if payload["verdict"] == "recovered" else EXIT_NOT_RECOVERED
