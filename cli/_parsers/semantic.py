"""CLI parsers: propose-layout / model-build / model-export / model-validate / xref-pointers.

Moved verbatim out of ``cli.main._build_parser`` (H12 move-only split);
``add_semantic_parsers`` adds them to the top-level subparsers in their
historical order.
"""

from .._shared import add_keylog_anchor_arguments, add_mixed_ok_argument


def add_semantic_parsers(sub) -> None:
    """Add this family's subcommands to *sub*, in their historical order."""
    # propose-layout / model-build — semantic producers (app.tools_semantic)
    for cmd, help_text in (
            ("propose-layout", "Propose field boundaries around a verified anchor (N dumps)"),
            ("model-build", "Build an artifact model from the proposal; writes a NEW .json")):
        sp = sub.add_parser(cmd, help=help_text)
        sp.add_argument("dumps", nargs="+", help="Dump file paths or directories")
        sp.add_argument("--needle", help="Hex needle searched in EVERY dump")
        sp.add_argument("--needles-file", help="JSON {dump_path: hex} (one needle per dump)")
        sp.add_argument("--anchor", action="append", metavar="PATH=VA",
                        help="Explicit anchor (absolute VA); repeatable")
        sp.add_argument("--related-file", help="JSON {name: {dump_path: hex}}")
        sp.add_argument("--occurrence", type=int, default=0)
        sp.add_argument("--delta-start", type=int, default=-2048)
        sp.add_argument("--length", type=int, default=6144)
        sp.add_argument("--anchor-length", type=int, default=None,
                        help="Anchor bytes (default: needle length; required with --anchor)")
        sp.add_argument("--pointer-quorum", type=int, default=None)
        sp.add_argument("--no-heap", action="store_true",
                        help="Skip allocator-chunk object bounds")
        sp.add_argument("--case-dir", help="File one structure_proposal entry per capture")
        sp.add_argument("--detail", choices=("summary", "full"), default="summary",
                        help="summary (default) omits bulky keys; full is the complete payload")
        sp.add_argument("-o", "--output", help="Output JSON file")
        sp.add_argument("-v", "--verbose", action="store_true")
        add_mixed_ok_argument(sp)
        add_keylog_anchor_arguments(sp)
        if cmd == "model-build":
            sp.add_argument("--name", required=True, help="Model name")
            sp.add_argument("--spec-file",
                            help="JSON {meanings, relationships, applicability}")
            sp.add_argument("--prefilter-length", type=int, default=64)
            sp.add_argument("--out-path", required=True,
                            help="NEW .json file the model is written to")
    # model-export / model-validate — plugin from a model; held-out scoring
    me = sub.add_parser("model-export",
                        help="Export an artifact model as a Volatility3 plugin (NEW .py)")
    me.add_argument("model", help="Artifact model JSON")
    me.add_argument("--out-path", required=True, help="NEW .py file the plugin is written to")
    me.add_argument("--plugin-name", help="Plugin class name")
    me.add_argument("-o", "--output", help="Output JSON file")
    me.add_argument("-v", "--verbose", action="store_true")
    mv = sub.add_parser("model-validate",
                        help="Score a model's plugin on held-out captures (needs volatility3)")
    mv.add_argument("model", help="Artifact model JSON")
    mv.add_argument("--held-out-file",
                    help="JSON [{dump_path, keylog_path | expected:[{label,owner_hex,value_hex}]}]")
    mv.add_argument("--keylog-run-dir", nargs="+", metavar="DIR",
                    help="Run dirs pairing DIR/dumps/msl/*.msl with DIR/keylog.csv")
    mv.add_argument("--held-out-dumps", nargs="+", metavar="DUMP",
                    help="Held-out dumps scored against the shared --keylog")
    mv.add_argument("--labels", nargs="+", help="Labels to score (default: the model's)")
    mv.add_argument("--plugin", help="Use this exported plugin instead of exporting in memory")
    mv.add_argument("--out-path", help="NEW .json: the model with its validation recorded")
    mv.add_argument("--min-run", type=int, default=64)
    add_keylog_anchor_arguments(mv, shared_only=True)
    mv.add_argument("-o", "--output", help="Output JSON file")
    mv.add_argument("-v", "--verbose", action="store_true")
    # xref-pointers — which captured words point into a target VA span
    xp = sub.add_parser(
        "xref-pointers",
        help="Who points here: captured words holding a pointer into a target VA",
    )
    xp.add_argument("dump_path", metavar="DUMP", help=".msl / core dump (needs VAs)")
    xp.add_argument("--target", type=lambda x: int(x, 0), required=True,
                    help="Target VA (hex or decimal)")
    xp.add_argument("--before", type=lambda x: int(x, 0), default=0,
                    help="Bytes below the target included in the interval")
    xp.add_argument("--after", type=lambda x: int(x, 0), default=1,
                    help="Bytes from the target up (exclusive end; default: 1)")
    xp.add_argument("--word-size", type=int, choices=(4, 8), default=8)
    xp.add_argument("--alignment", type=int, default=8)
    xp.add_argument("--max-refs", type=int, default=1000)
    xp.add_argument("--exclude-target", action="store_true",
                    help="Skip holders lying inside the target interval itself")
    xp.add_argument("-o", "--output", help="Output JSON file")
    xp.add_argument("-v", "--verbose", action="store_true")
