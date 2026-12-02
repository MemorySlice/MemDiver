"""Inspect full memory images and extract process captures.

The CLI calls the shared image services and waits for the result. It writes
the result as JSON to stdout or to the path supplied with ``-o``. Profile
resolution writes progress to stderr. The top-level CLI handler reports
capability errors and maps them to exit statuses.
"""

import argparse
import json
import sys
from typing import Callable, Dict, Optional

from ._shared import emit, output_parent_parser


def add_image_parser(sub) -> None:
    """Register the ``image <action>`` group on the top-level subparsers."""
    group = sub.add_parser(
        "image", help="Memory images: probe, profile, .mdview views, processes, extract")
    actions = group.add_subparsers(dest="image_action")
    probe = actions.add_parser("probe", parents=[output_parent_parser()],
                               help="Size, layer chain and profile status of an image")
    probe.add_argument("image", metavar="IMAGE", help="Memory image file")
    probe.add_argument("--banners", action="store_true",
                       help="Also scan the image for Linux banners (may read it all)")
    probe.add_argument("--isf", help="ISF file to report as the explicit profile")
    prof = actions.add_parser("profile", parents=[output_parent_parser()],
                              help="Resolve the kernel profile (may run pakunoda, ~15 s)")
    prof.add_argument("image", metavar="IMAGE")
    prof.add_argument("--isf", help="Use this ISF file")
    prof.add_argument("--no-pakunoda", action="store_true",
                      help="Do not extract an ISF with pakunoda")
    op = actions.add_parser("open", parents=[output_parent_parser()],
                            help="Write a .mdview descriptor for one view of an image")
    op.add_argument("image", metavar="IMAGE")
    op.add_argument("--view", required=True, choices=("physical", "kernel", "process", "image"),
                    help="image: the image plus its ISF for vol plugin runs only "
                         "(any OS, e.g. Windows; no in-process paging)")
    op.add_argument("--pid", type=int, help="Process id (process view only)")
    op.add_argument("--isf", help="Use this ISF file instead of the cached profile")
    op.add_argument("--case", dest="case_dir",
                    help="Case directory or bare name; the view goes to <case>/views/")
    op.add_argument("--out", dest="out_path", help="Write the descriptor here")
    op.add_argument("--no-pakunoda", action="store_true",
                    help="Do not build a missing profile with pakunoda; use only --isf or the cache")
    op.add_argument("--no-profile", action="store_true",
                    help="Kernel view without any ISF (paging from --paging/--pgd or discovered)")
    op.add_argument("--paging", help="Paging spec as JSON, e.g. '{\"pgd_phys\": 4096, "
                                     "\"arch\": \"x86_64\"}'")
    op.add_argument("--pgd", type=lambda x: int(x, 0), help="Page-table root (physical)")
    op.add_argument("--arch", help="Paging arch (with --pgd / --va-bits)")
    op.add_argument("--va-bits", type=int, help="Virtual-address width (with --pgd)")
    op.add_argument("--draft", help="Use this ISF draft of --case as the profile")
    op.add_argument("--draft-version", help="Draft version (default: current)")
    procs = actions.add_parser("processes", parents=[output_parent_parser()],
                               help="List the tasks of a kernel or process .mdview")
    procs.add_argument("view", metavar="VIEW", help=".mdview descriptor")
    procs.add_argument("--limit", type=int, default=100_000, help="Row cap")
    tr = actions.add_parser("translate", parents=[output_parent_parser()],
                            help="Translate a view's virtual address to physical + image offset")
    tr.add_argument("view", metavar="VIEW", help=".mdview descriptor (process, kernel, physical)")
    tr.add_argument("va", metavar="VA", nargs="?", default=None,
                    help="Virtual address, e.g. 0x55d0c0de0000 (or --offset with --coordinate)")
    tr.add_argument("--offset", type=int, default=None,
                    help="Hex-view offset instead of VA (needs --coordinate)")
    tr.add_argument("--coordinate", choices=("va", "vas"), default=None,
                    help="Hex view the --offset is in: va (from the first mapped address) or vas (packed)")
    tr.add_argument("--len", dest="length", type=int, default=1,
                    help="Range length in bytes (default 1, max 1 MiB)")
    ext = actions.add_parser("extract", parents=[output_parent_parser()],
                             help="Extract a process .mdview into an .msl file")
    ext.add_argument("view", metavar="VIEW", help="process .mdview descriptor")
    ext.add_argument("--out", required=True, dest="out_path", help="Output .msl path")
    ext.add_argument("--share-pids", type=_pid_list, default=None, metavar="PIDS",
                     help="Classify the share-class block against this sibling group "
                          "(e.g. 11794,11848,11892,11948; the view's pid is added), so the "
                          ".msl files of the group support frames=private on their own")
    _add_siblings_parser(actions)
    _add_sibling_diff_parser(actions)


def _pid_list(text: str) -> list:
    """``--pids 1,2,3`` -> ``[1, 2, 3]``."""
    return [int(p) for p in text.split(",") if p.strip()]


def _add_sibling_diff_parser(actions) -> None:
    diff = actions.add_parser(
        "sibling-diff", parents=[output_parent_parser()],
        help="Differential over one sibling group: ranked candidates per member VA")
    diff.add_argument("image", metavar="IMAGE", help="Memory image file")
    diff.add_argument("--isf", help="Use this ISF file instead of the cached profile")
    diff.add_argument("--comm", help="The only sibling group of this comm (>= 2 members)")
    diff.add_argument("--pids", type=_pid_list, help="Members to compare, e.g. 11642,11653")
    diff.add_argument("--group", type=int,
                      help="Index into the groups 'image siblings' lists (same --comm)")
    diff.add_argument("--include-parent", action="store_true",
                      help="Also compare the listener / intermediates (default: sessions)")
    from memdiver.core.image.private_frames import FRAMES_CHOICES, FRAMES_PRIVATE
    from memdiver.core.image.sibling_diff import ALIGN_BY_AUTO, ALIGN_BY_CHOICES
    diff.add_argument("--frames", choices=FRAMES_CHOICES, default=FRAMES_PRIVATE,
                      help="Compare only frames private to one member (default) or all")
    diff.add_argument("--top", type=int, default=50, help="Candidates returned per list")
    diff.add_argument("--align-by", choices=ALIGN_BY_CHOICES, default=ALIGN_BY_AUTO,
                      help="Override the regime the group's shape chooses (default auto)")
    diff.add_argument("--no-propagate", action="store_true",
                      help="Skip pointer propagation of heap objects")
    diff.add_argument("--case", dest="case_dir",
                      help="Case directory or bare name for the member .mdview files")


def _add_siblings_parser(actions) -> None:
    sib = actions.add_parser(
        "siblings", parents=[output_parent_parser()],
        help="Sibling groups: processes of one binary in the image (N captures in one image)")
    sib.add_argument("image", metavar="IMAGE", help="Memory image file")
    sib.add_argument("--isf", help="Use this ISF file instead of the cached profile")
    sib.add_argument("--comm", help="Only tasks with this comm")
    sib.add_argument("--min-members", type=int, default=1,
                     help="Keep groups with at least this many analysed members")
    sib.add_argument("--include-parent", action="store_true",
                     help="Also analyse the listener (parent) of a forked group")
    sib.add_argument("--no-accounting", action="store_true",
                     help="Skip the per-member frame walk (grouping only)")
    sib.add_argument("--no-split-families", action="store_true",
                     help="One group per binary, not per lineage family")
    sib.add_argument("--open-views", action="store_true",
                     help="Write a process .mdview per analysed member")
    sib.add_argument("--case", dest="case_dir",
                     help="Case directory or bare name for --open-views")


def _cmd_image_probe(args: argparse.Namespace) -> int:
    from memdiver.app.tools_image import image_probe_result
    return emit(args, image_probe_result(args.image, args.banners, args.isf).payload)


def _print_stage(stage: str, elapsed: float) -> None:
    """pakunoda stage line on stderr so stdout stays the JSON payload."""
    print(f"[{elapsed:7.1f}s] {stage}", file=sys.stderr, flush=True)


def _cmd_image_profile(args: argparse.Namespace) -> int:
    from memdiver.app.tools_image import image_profile_result
    return emit(args, image_profile_result(
        args.image, args.isf, not args.no_pakunoda, progress=_print_stage).payload)


def _paging_arg(args: argparse.Namespace) -> Optional[dict]:
    """``--paging`` JSON, overlaid by the ``--pgd/--arch/--va-bits`` shorthands."""
    paging = json.loads(args.paging) if args.paging else {}
    for key, value in (("pgd_phys", args.pgd), ("arch", args.arch), ("va_bits", args.va_bits)):
        if value is not None:
            paging[key] = value
    return paging or None


def _may_build_profile(args: argparse.Namespace) -> bool:
    """Whether ``image open`` could build a kernel profile (a physical view, an explicit
    ISF, a draft or ``--no-profile`` never does)."""
    return not (args.no_pakunoda or args.view == "physical" or args.isf
                or args.draft or args.no_profile)


def _cmd_image_open(args: argparse.Namespace) -> int:
    from memdiver.app.tools_image import image_open_view_result
    if _may_build_profile(args):
        print("building the kernel profile with pakunoda if none is cached "
              "(can take ~1 min; --no-pakunoda skips)", file=sys.stderr, flush=True)
    return emit(args, image_open_view_result(
        args.image, args.view, args.pid, args.isf, args.case_dir, args.out_path,
        no_profile=args.no_profile, paging=_paging_arg(args), draft=args.draft,
        draft_version=args.draft_version, build_profile=not args.no_pakunoda,
        progress=_print_stage).payload)


def _cmd_image_processes(args: argparse.Namespace) -> int:
    from memdiver.app.tools_image import image_processes_result
    return emit(args, image_processes_result(args.view, args.limit).payload)


def _cmd_image_translate(args: argparse.Namespace) -> int:
    from memdiver.app.tools_image import image_translate_result
    return emit(args, image_translate_result(args.view, args.va, args.length, offset=args.offset,
                                             coordinate=args.coordinate).payload)


def _cmd_image_extract(args: argparse.Namespace) -> int:
    from memdiver.app.tools_image import image_extract_process_result
    share_pids = getattr(args, "share_pids", None)
    if share_pids:
        return emit(args, image_extract_process_result(args.view, args.out_path,
                                                       share_pids=share_pids).payload)
    return emit(args, image_extract_process_result(args.view, args.out_path).payload)


def _cmd_image_siblings(args: argparse.Namespace) -> int:
    from memdiver.app.tools_image import image_siblings_result
    return emit(args, image_siblings_result(
        args.image, args.isf, args.comm, args.min_members, args.include_parent,
        not args.no_accounting, args.open_views, args.case_dir,
        not args.no_split_families).payload)


def _cmd_image_sibling_diff(args: argparse.Namespace) -> int:
    from memdiver.app.tools_sibling_diff import sibling_diff_result
    return emit(args, sibling_diff_result(
        args.image, args.isf, args.comm, args.pids, args.group, args.include_parent,
        args.frames, args.top, args.align_by, not args.no_propagate, args.case_dir).payload)


_IMAGE_HANDLERS: Dict[str, Callable[[argparse.Namespace], int]] = {
    "probe": _cmd_image_probe, "profile": _cmd_image_profile, "open": _cmd_image_open,
    "processes": _cmd_image_processes, "translate": _cmd_image_translate,
    "extract": _cmd_image_extract,
    "siblings": _cmd_image_siblings, "sibling-diff": _cmd_image_sibling_diff,
}


def _cmd_image(args: argparse.Namespace) -> int:
    """Dispatch an ``image <action>`` subcommand to its handler."""
    handler: Optional[Callable] = _IMAGE_HANDLERS.get(
        getattr(args, "image_action", None) or "")
    if handler is None:
        print("memdiver image: pick an action: " + ", ".join(_IMAGE_HANDLERS),
              file=sys.stderr)
        return 1
    return handler(args)
