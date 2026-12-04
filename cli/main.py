"""CLI entry point for MemDiver — headless analysis and interactive UI."""

import argparse
import logging
import sys

from memdiver import __version__
from memdiver.core.service_errors import CapabilityError

from ._shared import _setup_logging, to_cli_exit
from .dataset import (
    _cmd_analyze,
    _cmd_batch,
    _cmd_import,
    _cmd_mcp,
    _cmd_notebook,
    _cmd_scan,
    _cmd_ui,
    _cmd_web,
)
from .consensus import (
    _cmd_consensus,
    _cmd_consensus_add,
    _cmd_consensus_anchor,
    _cmd_consensus_begin,
    _cmd_consensus_finalize,
    _cmd_consensus_reference,
    _cmd_consensus_regions,
    _cmd_consensus_window,
)
from .capture import _cmd_capture, add_capture_parser
from .heap import _cmd_heap, add_heap_parser
from .annotations import _cmd_annotations, add_annotations_parser
from .case import _cmd_case, add_case_parser
from .image import _cmd_image, add_image_parser
from .fixtures import _cmd_fixtures, add_fixtures_parser
from .keys import _cmd_keys, add_keys_parser
from .yara import _cmd_yara, add_yara_parser
from .isf import _cmd_isf, add_isf_parser
from .disasm import _cmd_disasm, add_disasm_parser
from .strings import _cmd_strings, add_strings_parser
from .oracle import _cmd_oracle, add_oracle_parser
from .ssh import _cmd_ssh, add_ssh_parser
from .wireguard import _cmd_wireguard, add_wireguard_parser
from .vol3 import _cmd_vol3, add_vol3_parser
from .pipeline_run import _cmd_pipeline, add_pipeline_parser
from .experiment import _cmd_experiment
from .pcap_capture import _cmd_inspect_pcap_protocols, _cmd_verify_pcap_candidate
from .pipeline import (
    _cmd_analyze_candidates,
    _cmd_auto_floor,
    _cmd_brute_force,
    _cmd_emit_plugin,
    _cmd_export,
    _cmd_export_key_pattern,
    _cmd_export_keylog,
    _cmd_gen_kem_key,
    _cmd_import_dir,
    _cmd_inspect_pcap,
    _cmd_locate_field_pairs,
    _cmd_locate_key,
    _cmd_n_sweep,
    _cmd_scan_yara,
    _cmd_score_detector,
    _cmd_verify_plugin,
    _cmd_search_reduce,
    _cmd_verify,
)

from .inspect import (
    _cmd_inspect,
    _cmd_xref_pointers,
)
from .semantic import (
    _cmd_model_build,
    _cmd_model_export,
    _cmd_model_validate,
    _cmd_propose_layout,
)
from ._parsers import (
    add_consensus_parsers,
    add_dataset_parsers,
    add_detector_parsers,
    add_import_verify_parsers,
    add_inspect_parsers,
    add_key_export_parsers,
    add_locate_parsers,
    add_pipeline_stage_parsers,
    add_semantic_parsers,
)

logger = logging.getLogger("memdiver.cli")


def _build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser.

    Each family's subcommands are added by its ``cli._parsers`` module (or its
    command module's ``add_*_parser``); the call order below IS the historical
    subcommand order of ``memdiver --help``.
    """
    parser = argparse.ArgumentParser(prog="memdiver", description="MemDiver — Memory dump analysis platform")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")
    add_dataset_parsers(sub)
    add_consensus_parsers(sub)
    add_semantic_parsers(sub)
    add_pipeline_stage_parsers(sub)
    add_locate_parsers(sub)
    add_detector_parsers(sub)
    add_key_export_parsers(sub)
    add_import_verify_parsers(sub)
    # capture — one dump of an existing process (pid/name, local/USB/remote)
    add_capture_parser(sub)
    # heap — allocator detection, summary, chunk table, chunk lookup, free
    # lists, byte roles over the app.tools_heap producers (same as /api/heap
    # and MCP).
    add_heap_parser(sub)
    # annotations — the versioned analysis record over app.tools_annotations
    # (same producers as /api/annotations and the MCP annotations_* tools).
    add_annotations_parser(sub)
    # case — the case data lake and locate_context over app.tools_case (same
    # producers as /api/case and the MCP case_* / context_at tools).
    add_case_parser(sub)

    # image — memory-image views over app.tools_image (same producers as
    # /api/image and the MCP image_* tools).
    add_image_parser(sub)

    # vol3 — Volatility 3 plugins over app.tools_vol3 / app.tools_vol3_dev (same
    # producers as /api/vol3 and the MCP vol3_* tools).
    add_vol3_parser(sub)

    # pipeline run — the whole differential pipeline in one call over
    # app.tools_pipeline_run (same producer as the MCP pipeline_run tool).
    add_pipeline_parser(sub)

    # keys — key finders over app.tools_keyfinders (same producers as
    # /api/keyfinders and the MCP keyfinders_* tools).
    add_keys_parser(sub)
    # yara — the YARA editor backend over app.tools_yara (same producers as
    # /api/yara and the MCP yara_* tools).
    add_yara_parser(sub)
    # isf / disasm — the ISF workbench and disassembly over app.tools_isf / app.tools_disasm
    # (same producers as /api/isf, /api/disasm and the MCP isf_* / disasm tools).
    add_isf_parser(sub)
    add_disasm_parser(sub)
    # fixtures — detector fixtures over app.tools_detector_fixtures.
    add_fixtures_parser(sub)
    # strings — the strings table over app.tools_strings (same producer as
    # /api/strings and the MCP strings_table tool).
    add_strings_parser(sub)
    # oracle — format oracles as a BYO-oracle source over app.tools_format_oracle
    # (same producers as /api/oracles/formats* and the MCP format_oracle* tools).
    add_oracle_parser(sub)
    # ssh — decrypt captured SSH sessions with the session keys that the
    # memdiver.ssh.SSHKeys vol3 plugin exports
    # (memdiver.core.decryption_helper.ssh_decrypt).
    add_ssh_parser(sub)
    # wireguard — decrypt captured WireGuard transport packets with the
    # transport keys that linux.wireguard / memdiver.wireguard_go export
    # (memdiver.core.decryption_helper.wireguard).
    add_wireguard_parser(sub)
    add_inspect_parsers(sub)
    return parser


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the CLI and its generated reference."""
    return _build_parser()


def main():
    """Parse arguments, run the selected command, and exit with its status."""
    parser = _build_parser()
    args = parser.parse_args()
    if args.command is None or args.command == "web":
        sys.exit(_cmd_web(args))
    if args.command in {"marimo", "ui"}:
        sys.exit(_cmd_ui(args))
    if args.command == "notebook":
        sys.exit(_cmd_notebook(args))
    _setup_logging(getattr(args, "verbose", False))
    handlers = {
        "analyze": _cmd_analyze, "scan": _cmd_scan, "batch": _cmd_batch,
        "mcp": _cmd_mcp, "import": _cmd_import, "import-dir": _cmd_import_dir,
        "consensus": _cmd_consensus, "export": _cmd_export,
        "verify": _cmd_verify, "experiment": _cmd_experiment,
        "capture": _cmd_capture,
        "consensus-begin": _cmd_consensus_begin,
        "consensus-add": _cmd_consensus_add,
        "consensus-finalize": _cmd_consensus_finalize,
        "consensus-window": _cmd_consensus_window,
        "consensus-regions": _cmd_consensus_regions,
        "consensus-reference": _cmd_consensus_reference,
        "consensus-anchor": _cmd_consensus_anchor,
        "xref-pointers": _cmd_xref_pointers,
        "propose-layout": _cmd_propose_layout,
        "model-build": _cmd_model_build,
        "model-export": _cmd_model_export,
        "model-validate": _cmd_model_validate,
        "search-reduce": _cmd_search_reduce,
        "analyze-candidates": _cmd_analyze_candidates,
        "brute-force": _cmd_brute_force,
        "n-sweep": _cmd_n_sweep,
        "auto-floor": _cmd_auto_floor,
        "emit-plugin": _cmd_emit_plugin,
        "export-keylog": _cmd_export_keylog,
        "locate-key": _cmd_locate_key,
        "locate-field-pairs": _cmd_locate_field_pairs,
        "export-key-pattern": _cmd_export_key_pattern,
        "inspect-pcap": _cmd_inspect_pcap,
        "inspect-pcap-protocols": _cmd_inspect_pcap_protocols,
        "verify-pcap-candidate": _cmd_verify_pcap_candidate,
        "scan-yara": _cmd_scan_yara,
        "score-detector": _cmd_score_detector,
        "verify-plugin": _cmd_verify_plugin,
        "gen-kem-key": _cmd_gen_kem_key,
        "inspect": _cmd_inspect,
        "heap": _cmd_heap,
        "annotations": _cmd_annotations,
        "case": _cmd_case,
        "image": _cmd_image,
        "vol3": _cmd_vol3,
        "pipeline": _cmd_pipeline,
        "keys": _cmd_keys,
        "yara": _cmd_yara,
        "isf": _cmd_isf,
        "disasm": _cmd_disasm,
        "fixtures": _cmd_fixtures,
        "strings": _cmd_strings,
        "oracle": _cmd_oracle,
        "ssh": _cmd_ssh,
        "wireguard": _cmd_wireguard,
    }
    handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        sys.exit(1)
    # BACKSTOP: a CapabilityError propagating out of ANY handler is translated
    # here into a single stderr line + category exit code, so it never escapes
    # as a traceback. Handlers that already present their own errors and return
    # an exit code (e.g. the inspect handlers, which catch CapabilityError in
    # _present_inspect_cli_call) never reach this except clause.
    try:
        sys.exit(handler(args))
    except CapabilityError as e:
        sys.exit(to_cli_exit(e))


if __name__ == "__main__":
    main()
