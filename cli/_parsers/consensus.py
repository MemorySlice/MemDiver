"""Register the batch and incremental consensus commands."""

# The region-page defaults live with the producer, so `--limit`'s help text
# and its cap cannot drift from the page the producer actually serves.
from memdiver.app.tools_consensus import (
    DEFAULT_REGIONS_PER_PAGE,
    MAX_REGIONS_PER_PAGE,
    REGION_SORTS,
)

from .._consensus_options import add_consensus_build_arguments
from .._shared import (
    CONSENSUS_BEGIN_ALLOCATOR_CHOICES,
    SEARCH_REDUCE_ALLOCATOR_CHOICES,
    VIEW_CHOICES,
    _decrypt_parent_parser,
    add_allocator_argument,
    add_force_memory_argument,
    add_keylog_anchor_arguments,
    add_mixed_ok_argument,
)
from ..consensus import add_region_filter_arguments


def add_consensus_parsers(sub) -> None:
    """Add these commands to *sub* in CLI help order."""
    # consensus
    cs = sub.add_parser("consensus", help="Build consensus matrix from dumps",
                        parents=[_decrypt_parent_parser()])
    cs.add_argument("dumps", nargs="+", help="Dump file paths or directories")
    cs.add_argument("--normalize", action="store_true", help="ASLR-aware normalization")
    cs.add_argument("--min-length", type=int, default=16,
                    help="Minimum region length (default: 16)")
    cs.add_argument("--align", action="store_true",
                    help="Apply alignment filtering to KEY_CANDIDATE regions")
    cs.add_argument("--block-size", type=int, default=32,
                    help="Alignment block size (default: 32)")
    cs.add_argument("--alignment-bytes", type=int, default=16,
                    help="Memory alignment (default: 16)")
    cs.add_argument("--density", type=float, default=0.75,
                    help="Alignment density threshold (default: 0.75)")
    cs.add_argument("--convergence", action="store_true",
                    help="Run convergence sweep")
    cs.add_argument("--max-fp", type=int, default=0,
                    help="FP target for convergence (default: 0)")
    cs.add_argument("-o", "--output", help="Output JSON file")
    cs.add_argument("-v", "--verbose", action="store_true")
    add_region_filter_arguments(cs)
    add_force_memory_argument(cs)
    add_allocator_argument(cs)
    add_mixed_ok_argument(cs)
    add_consensus_build_arguments(cs)
    # incremental consensus (Welford-backed, persisted state)
    cb = sub.add_parser(
        "consensus-begin",
        help="Create a new consensus session on disk (generic Welford, or "
             "a heap collect session: auto-picked, Android Scudo, Windows "
             "heap or Go heap)",
    )
    cb.add_argument("--state", required=True, help="Path to session state JSON")
    cb.add_argument("--size", type=int, default=None,
                    help="Consensus width in bytes (generic/Welford pipeline). "
                         "Omit and pass --allocator auto to pick the heap "
                         "method (Windows heap, Go heap, or Scudo) from the "
                         "collected dumps at search-reduce time, --allocator "
                         "scudo for the Android Scudo pipeline, --allocator "
                         "windows_heap for the Windows heap pipeline or "
                         "--allocator go_heap for the Go heap pipeline; "
                         "mutually exclusive with --allocator scudo / "
                         "windows_heap / go_heap.")
    cb.add_argument("dumps", nargs="*",
                    help="Optional dumps the session will be fed: their "
                         "experiment cohort is recorded and enforced by "
                         "consensus-add")
    # None = flag omitted: _cmd_consensus_begin refuses a call with neither
    # --size nor --allocator, and a --size session then records heap roles as auto.
    add_allocator_argument(
        cb, choices=CONSENSUS_BEGIN_ALLOCATOR_CHOICES, default=None,
        help_text="With --size: heap allocator whose per-dump projections feed "
                  f"search-reduce ({', '.join(SEARCH_REDUCE_ALLOCATOR_CHOICES)}; "
                  "default auto). "
                  "Without --size: 'auto' picks the heap method (Windows heap, "
                  "Go heap, or Scudo) from the collected dumps at search-reduce "
                  "time; 'scudo' forces the Android Scudo pipeline; "
                  "'windows_heap' selects the Windows heap-block "
                  "pipeline (segment / NT heap blocks paired across processes); "
                  "'go_heap' selects the Go heap-slot pipeline (Go heap slots "
                  "paired by span across processes). 'scudo' / 'windows_heap' / "
                  "'go_heap' and --size are mutually exclusive.")
    add_mixed_ok_argument(cb)
    cb.add_argument("-v", "--verbose", action="store_true")
    ca = sub.add_parser(
        "consensus-add",
        help="Fold one dump into an existing incremental consensus session",
        parents=[_decrypt_parent_parser()],
    )
    ca.add_argument("--state", required=True, help="Path to session state JSON")
    ca.add_argument("dump", help="Path to a .dump or .msl file")
    add_mixed_ok_argument(ca)
    ca.add_argument("-v", "--verbose", action="store_true")
    cf = sub.add_parser(
        "consensus-finalize",
        help="Materialize variance + classifications from a session",
    )
    cf.add_argument("--state", required=True, help="Path to session state JSON")
    cf.add_argument("-o", "--output", help="Output JSON file")
    cf.add_argument("-v", "--verbose", action="store_true")
    # consensus-window — ONE window, read in every dump at the aligned address
    cw = sub.add_parser(
        "consensus-window",
        help="Read one window in every dump at the address the consensus aligned",
        parents=[_decrypt_parent_parser()],
    )
    cw.add_argument("dumps", nargs="+", help="Dump file paths or directories")
    cw.add_argument("--anchor-dump",
                    help="Dump whose view --offset is a coordinate in "
                         "(omit to anchor on the aligned slab)")
    cw.add_argument("--view", choices=VIEW_CHOICES, default="va",
                    help="Anchor's navigable view (default: va)")
    cw.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                    help="Window start in the anchor's view (hex or decimal)")
    cw.add_argument("--slab-offset", type=lambda x: int(x, 0), default=None,
                    help="Slab-coordinate anchor (mutually exclusive with "
                         "--anchor-dump)")
    cw.add_argument("--length", type=int, default=1024,
                    help="Window length in bytes (default: 1024)")
    cw.add_argument("--normalize", action="store_true",
                    help="ASLR-aware normalization for the build")
    cw.add_argument("--no-classify", dest="classify", action="store_false",
                    help="Skip the consensus build; serve the LABELLED "
                         "unclassified window (every class -1)")
    cw.add_argument("--no-bytes", action="store_true",
                    help="Return coordinates and classes without the bytes")
    cw.add_argument("-o", "--output", help="Output JSON file")
    cw.add_argument("-v", "--verbose", action="store_true")
    add_region_filter_arguments(cw)
    add_force_memory_argument(cw)
    add_allocator_argument(cw)
    add_mixed_ok_argument(cw)
    reference = sub.add_parser("consensus-reference", help="Check references across paired objects")
    reference_sub = reference.add_subparsers(dest="reference_command", required=True)
    for operation in ("rows", "check"):
        command = reference_sub.add_parser(operation, parents=[_decrypt_parent_parser()])
        command.add_argument("dumps", nargs="+", help="Dump paths in reference-first order")
        command.add_argument("--normalize", action="store_true")
        command.add_argument("-o", "--output", help="Output JSON file")
        add_consensus_build_arguments(command)
        add_region_filter_arguments(command)
        add_force_memory_argument(command)
        add_allocator_argument(command)
        add_mixed_ok_argument(command)
        if operation == "rows":
            command.add_argument("--after", type=lambda x: int(x, 0), default=-1)
            command.add_argument("--limit", type=int, default=100)
        else:
            command.add_argument("--build-id", required=True)
            for flag in ("--source-row", "--byte-offset", "--target-row"):
                command.add_argument(flag, type=lambda x: int(x, 0), required=True)

    # consensus-regions — EVERY occurrence of a class, paginated and jumpable
    cr = sub.add_parser(
        "consensus-regions",
        help="List every occurrence of a consensus class, with jump offsets",
        parents=[_decrypt_parent_parser()],
    )
    cr.add_argument("dumps", nargs="+", help="Dump file paths or directories")
    cr.add_argument("--classes", nargs="+", default=None,
                    help="Byte classes to list: invariant, structural, "
                         "pointer, key_candidate, or non_invariant (default: "
                         "the non_invariant union — real key material is "
                         "class-MIXED, so a per-class query shatters it)")
    cr.add_argument("--min-length", type=int, default=8,
                    help="Shortest region to report (default: 8)")
    cr.add_argument("--max-length", type=int, default=0,
                    help="Longest region to report; 0 = unbounded")
    cr.add_argument("--sort", choices=list(REGION_SORTS), default="offset",
                    help="Row order: offset (address order) or by region "
                         "length (default: offset)")
    cr.add_argument("--after", type=lambda x: int(x, 0), default=-1,
                    help="Exclusive cursor — the previous page's next_after. "
                         "An aligned-space offset when --sort=offset, a rank "
                         "index for the length sorts (default: -1)")
    cr.add_argument("--limit", type=int, default=DEFAULT_REGIONS_PER_PAGE,
                    help=f"Rows per page (default: {DEFAULT_REGIONS_PER_PAGE}, "
                         f"max {MAX_REGIONS_PER_PAGE})")
    cr.add_argument("--anchor-dump",
                    help="Dump whose coordinate the jump offsets are in "
                         "(omit for slab coordinates only)")
    cr.add_argument("--view", choices=VIEW_CHOICES, default="va",
                    help="Anchor's navigable view (default: va)")
    cr.add_argument("--no-anchor-offsets", action="store_true",
                    help="Skip opening the anchor entirely — no jump offsets")
    cr.add_argument("--normalize", action="store_true",
                    help="ASLR-aware normalization for the build")
    cr.add_argument("-o", "--output", help="Output JSON file")
    cr.add_argument("-v", "--verbose", action="store_true")
    add_region_filter_arguments(cr)
    add_force_memory_argument(cr)
    add_allocator_argument(cr)
    add_mixed_ok_argument(cr)
    # consensus-anchor — statistics keyed by delta from each dump's own anchor
    ca = sub.add_parser(
        "consensus-anchor",
        help="Consensus relative to each dump's own anchor (e.g. the key)",
    )
    ca.add_argument("dumps", nargs="+", help="Dump file paths or directories")
    ca.add_argument("--needle", help="Hex needle searched in EVERY dump")
    ca.add_argument("--needle-file",
                    help="JSON {dump_path: hex} (one needle per dump)")
    ca.add_argument("--anchor", action="append", metavar="PATH=VA",
                    help="Explicit anchor (absolute VA); repeatable")
    ca.add_argument("--occurrence", type=int, default=0,
                    help="Which needle occurrence per dump (default: 0)")
    ca.add_argument("--delta-start", type=int, default=-256,
                    help="Window start relative to the anchor (default: -256)")
    ca.add_argument("--length", type=int, default=768,
                    help="Window length in bytes (default: 768)")
    ca.add_argument("--min-instances", type=int, default=None,
                    help="Instances that must capture a delta (default: all)")
    ca.add_argument("--include-bytes", action="store_true",
                    help="Also emit per-delta classes and reference_hex")
    ca.add_argument("-o", "--output", help="Output JSON file")
    ca.add_argument("-v", "--verbose", action="store_true")
    add_mixed_ok_argument(ca)
    add_keylog_anchor_arguments(ca)
