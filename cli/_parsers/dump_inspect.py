"""CLI parsers: the nested inspect <action> group.

Moved verbatim out of ``cli.main._build_parser`` (H12 move-only split);
``add_inspect_parsers`` adds them to the top-level subparsers in their
historical order.
"""

from memdiver.core.needle import NEEDLE_FORMATS

from .._shared import VA_VIEW_CHOICES, VIEW_CHOICES, _decrypt_parent_parser


def add_inspect_parsers(sub) -> None:
    """Add this family's subcommands to *sub*, in their historical order."""
    # inspect — low-level dump / structured-MSL inspection views. Nested
    # `inspect <action>` group reusing the pure tools_inspect / tools_xref
    # functions behind the HTTP `/api/inspect` endpoints and the MCP server.
    dp = _decrypt_parent_parser()
    insp = sub.add_parser(
        "inspect",
        help="Low-level dump / structured-MSL inspection views (hex, entropy, "
             "region, strings, byte-search, page-states, session-info, vas, "
             "processes, modules, handles, xref, structure)",
    )
    insp_sub = insp.add_subparsers(dest="inspect_action")
    # inspect hex
    ih = insp_sub.add_parser("hex", parents=[dp],
                             help="Hex + ASCII dump of a byte range")
    ih.add_argument("dump_path", help="Dump (.dump/.core) or .msl file path")
    ih.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                    help="Start offset (hex or decimal, default: 0)")
    ih.add_argument("--length", type=int, default=256,
                    help="Bytes to read (default: 256)")
    ih.add_argument("--view", choices=VIEW_CHOICES, default="raw",
                    help="MSL byte source: raw container, flattened VAS, or the sparse full VA span (captured bytes only)")
    ih.add_argument("-o", "--output", help="Output JSON file")
    ih.add_argument("-v", "--verbose", action="store_true")
    # inspect entropy
    ie = insp_sub.add_parser("entropy", parents=[dp],
                             help="Shannon entropy profile of a region")
    ie.add_argument("dump_path", help="Dump or .msl file path")
    ie.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                    help="Start offset (hex or decimal, default: 0)")
    ie.add_argument("--length", type=int, default=0,
                    help="Region length (0 = whole file)")
    ie.add_argument("--window", type=int, default=32,
                    help="Sliding window size (default: 32)")
    ie.add_argument("--step", type=int, default=16,
                    help="Window step (default: 16)")
    ie.add_argument("--threshold", type=float, default=None,
                    help="High-entropy region threshold in bits/byte (default: "
                         "window-aware, 4.5 at --window 32; the maximum a "
                         "window can reach is log2(min(window, 256)))")
    ie.add_argument("--resolution", choices=("auto", "sampled", "full"),
                    default="auto",
                    help="full = every window (step 1, exact regions + min/max "
                         "envelope); sampled = bounded --step; auto (default) = "
                         "full up to 8 MiB, sampled above")
    ie.add_argument("--buckets", type=int, default=None,
                    help="Envelope buckets (default 1500, max 4096)")
    ie.add_argument("-o", "--output", help="Output JSON file")
    ie.add_argument("-v", "--verbose", action="store_true")
    # inspect region — the per-offset investigation view. Sibling of `entropy`
    # (which profiles a whole range); this answers "what is at THIS offset?".
    ireg = insp_sub.add_parser("region", parents=[dp],
                               help="Investigate one offset: byte value, "
                                    "entropy band, neighbourhood strings")
    ireg.add_argument("dump_path", help="Dump or .msl file path")
    ireg.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                      help="Offset to investigate (hex or decimal, default: 0)")
    ireg.add_argument("--window", type=int, default=64,
                      help="Neighbourhood window size (default: 64)")
    ireg.add_argument("--view", choices=VIEW_CHOICES, default="raw",
                      help="MSL byte source: raw container, flattened VAS, or the sparse full VA span (captured bytes only)")
    ireg.add_argument("-o", "--output", help="Output JSON file")
    ireg.add_argument("-v", "--verbose", action="store_true")
    # inspect strings
    istr = insp_sub.add_parser("strings", parents=[dp],
                               help="Extract printable strings")
    istr.add_argument("dump_path", help="Dump or .msl file path")
    istr.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                      help="Start offset (hex or decimal, default: 0)")
    istr.add_argument("--length", type=int, default=0,
                      help="Scan window length (0 = to end of file)")
    istr.add_argument("--min-length", type=int, default=4,
                      help="Minimum string length (default: 4)")
    istr.add_argument("--encoding", default="ascii",
                      help="String encoding (default: ascii)")
    istr.add_argument("--max-results", type=int, default=500,
                      help="Maximum strings to return (default: 500)")
    istr.add_argument("-o", "--output", help="Output JSON file")
    istr.add_argument("-v", "--verbose", action="store_true")
    # inspect byte-search
    ibs = insp_sub.add_parser("byte-search", parents=[dp],
                              help="Find all occurrences of a byte pattern "
                                   "(hex, text, utf16le, base64 or integer)")
    ibs.add_argument("dump_path", help="Dump or .msl file path")
    ibs.add_argument("--pattern", required=True,
                     help="The pattern text; --format says how to read it")
    ibs.add_argument("--format", choices=list(NEEDLE_FORMATS), default="hex",
                     help="How to read --pattern: hex (default, optional "
                          "leading 0x), text (UTF-8), utf16le for wide "
                          "strings, base64, or u32le/u32be/u64le/u64be for a "
                          "value or pointer. auto picks hex for unambiguous "
                          "whole-byte hex and text otherwise")
    ibs.add_argument("--view", choices=VIEW_CHOICES, default="raw",
                     help="MSL byte source: raw container, flattened VAS, or the sparse full VA span (captured bytes only)")
    ibs.add_argument("--max-results", type=int, default=500,
                     help="Maximum matches to return (default: 500)")
    ibs.add_argument("-o", "--output", help="Output JSON file")
    ibs.add_argument("-v", "--verbose", action="store_true")
    # inspect page-states
    ips = insp_sub.add_parser("page-states", parents=[dp],
                              help="MSL three-state page model (MSL only)")
    ips.add_argument("msl_path", help=".msl file path (or .mdview image view)")
    ips.add_argument("--view", choices=VA_VIEW_CHOICES, default="va",
                     help="'vas' = only the VA -> packed-offset map (kernel image views)")
    ips.add_argument("-o", "--output", help="Output JSON file")
    ips.add_argument("-v", "--verbose", action="store_true")
    # inspect session-info
    isi = insp_sub.add_parser("session-info", parents=[dp],
                              help="MSL session metadata (MSL only)")
    isi.add_argument("msl_path", help=".msl file path")
    isi.add_argument("-o", "--output", help="Output JSON file")
    isi.add_argument("-v", "--verbose", action="store_true")
    # inspect vas
    iva = insp_sub.add_parser("vas", parents=[dp],
                              help="Per-dump VAS region layout (MSL only)")
    iva.add_argument("msl_path", help=".msl file path")
    iva.add_argument("-o", "--output", help="Output JSON file")
    iva.add_argument("-v", "--verbose", action="store_true")
    # inspect processes
    ipr = insp_sub.add_parser("processes", parents=[dp],
                              help="List PROCESS_TABLE entries (MSL only)")
    ipr.add_argument("msl_path", help=".msl file path")
    ipr.add_argument("-o", "--output", help="Output JSON file")
    ipr.add_argument("-v", "--verbose", action="store_true")
    # inspect modules
    imo = insp_sub.add_parser("modules", parents=[dp],
                              help="List loaded modules from MSL metadata (MSL only)")
    imo.add_argument("msl_path", help=".msl file path")
    imo.add_argument("-o", "--output", help="Output JSON file")
    imo.add_argument("-v", "--verbose", action="store_true")
    # inspect handles
    ihn = insp_sub.add_parser("handles", parents=[dp],
                              help="List HANDLE_TABLE entries (MSL only)")
    ihn.add_argument("msl_path", help=".msl file path")
    ihn.add_argument("-o", "--output", help="Output JSON file")
    ihn.add_argument("-v", "--verbose", action="store_true")
    # inspect provenance
    ipv = insp_sub.add_parser("provenance", parents=[dp],
                              help="Import provenance: source, kept/excluded "
                                   "regions, materialized copy (empty for "
                                   "non-.msl)")
    ipv.add_argument("msl_path", help=".msl file path")
    ipv.add_argument("--text", action="store_true",
                     help="Print a human-readable summary instead of JSON")
    ipv.add_argument("-o", "--output", help="Output JSON file")
    ipv.add_argument("-v", "--verbose", action="store_true")
    # inspect xref
    ixr = insp_sub.add_parser("xref", parents=[dp],
                              help="Resolve cross-references (MSL only)")
    ixr.add_argument("msl_path", help=".msl file path")
    ixr.add_argument("-o", "--output", help="Output JSON file")
    ixr.add_argument("-v", "--verbose", action="store_true")
    # inspect structure
    ist = insp_sub.add_parser("structure", parents=[dp],
                              help="Identify a data structure at an offset")
    ist.add_argument("dump_path", help="Dump or .msl file path")
    ist.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                     help="Offset to overlay structures at (hex or decimal)")
    ist.add_argument("--protocol", default="",
                     help="Restrict candidates to a protocol (default: all)")
    ist.add_argument("-o", "--output", help="Output JSON file")
    ist.add_argument("-v", "--verbose", action="store_true")
