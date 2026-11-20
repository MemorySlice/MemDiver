"""CLI flags for the consensus regime options of ``analyze-candidates`` (R3).

``--align-by`` / ``--frames`` / ``--propagate`` / ``--entropy-from`` map 1:1 onto
the ``align_by`` / ``frames`` / ``propagate`` / ``entropy_from`` parameters of
``app.tools_pipeline.analyze_candidates``. Every default leaves the output
byte-identical. ``--align-by`` is the alignment REGIME; the existing
``--alignment`` stays the integer byte alignment of the reduction.

Choices come from the light ``memdiver.core`` constants so building the parser
does not import numpy; the entropy choices mirror
``engine.candidate_pipeline.ENTROPY_FROM_CHOICES`` (pinned by a test).
"""

import argparse
from typing import Any, Dict

from memdiver.core.image.private_frames import FRAMES_ALL, FRAMES_CHOICES
from memdiver.core.region_align import (
    ALIGNMENT_FILE_OFFSET,
    ALIGNMENT_MODULE_OFFSET,
    ALIGNMENT_MODULE_RELATIVE,
    ALIGNMENT_VIRTUAL_ADDRESS,
)

ALIGN_BY_AUTO = "auto"
ALIGN_BY_CHOICES = (ALIGN_BY_AUTO, ALIGNMENT_VIRTUAL_ADDRESS, ALIGNMENT_MODULE_RELATIVE,
                    ALIGNMENT_MODULE_OFFSET, ALIGNMENT_FILE_OFFSET)
ENTROPY_FROM_FIRST = "first"
ENTROPY_FROM_CHOICES = (ENTROPY_FROM_FIRST, "all")


def add_consensus_regime_arguments(parser: argparse.ArgumentParser) -> None:
    """Register ``--align-by``, ``--frames``, ``--propagate`` and ``--entropy-from``."""
    add_consensus_build_arguments(parser)
    parser.add_argument(
        "--entropy-from", choices=ENTROPY_FROM_CHOICES, default=ENTROPY_FROM_FIRST,
        help="all: gate and score entropy over every member's bytes (rank does not "
             "depend on dump order); default first")


def add_consensus_build_arguments(parser: argparse.ArgumentParser) -> None:
    """Register the three consensus BUILD options: ``--align-by``, ``--frames``,
    ``--propagate`` (``consensus`` takes these; ``--entropy-from`` is a
    reduction option of ``analyze-candidates`` only)."""
    parser.add_argument(
        "--align-by", choices=ALIGN_BY_CHOICES, default=ALIGN_BY_AUTO,
        help="Consensus alignment regime (default auto: the strongest the dumps "
             "supply). Not --alignment, which is the integer byte alignment.")
    parser.add_argument(
        "--frames", choices=FRAMES_CHOICES, default=FRAMES_ALL,
        help="private: compare only frames private to one member (process views "
             "of one image); default all")
    parser.add_argument(
        "--propagate", action="store_true",
        help="Append pointer-propagated heap objects (virtual_address / "
             "module_relative builds); regions overlapping one carry 'propagation'")


def consensus_regime_kwargs(args: argparse.Namespace) -> Dict[str, Any]:
    """The four producer keyword arguments from parsed flags (defaults if absent)."""
    return {"align_by": getattr(args, "align_by", ALIGN_BY_AUTO),
            "frames": getattr(args, "frames", FRAMES_ALL),
            "propagate": bool(getattr(args, "propagate", False)),
            "entropy_from": getattr(args, "entropy_from", ENTROPY_FROM_FIRST)}


def consensus_build_options(args: argparse.Namespace) -> Dict[str, Any]:
    """The NON-DEFAULT ``align_by`` / ``frames`` / ``propagate`` from parsed flags.

    Empty when every flag is at its default, so a caller can forward it (and
    echo it) without changing a default call or its output.
    """
    given = {key: value for key, value in consensus_regime_kwargs(args).items()
             if key != "entropy_from"}
    defaults = {"align_by": ALIGN_BY_AUTO, "frames": FRAMES_ALL, "propagate": False}
    return {key: value for key, value in given.items() if value != defaults[key]}
