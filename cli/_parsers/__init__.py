"""Top-level CLI subcommand parsers, one module per command family.

Each module exposes one ``add_<family>_parsers(sub)``; ``cli.main._build_parser``
calls them in the historical subcommand order (argparse lists subcommands in
the order they are added, so that order is part of the ``--help`` surface).
"""

from .consensus import add_consensus_parsers
from .dataset import add_dataset_parsers
from .detectors import add_detector_parsers
from .dump_inspect import add_inspect_parsers
from .import_verify import add_import_verify_parsers
from .key_export import add_key_export_parsers
from .locate import add_locate_parsers
from .pipeline_stages import add_pipeline_stage_parsers
from .semantic import add_semantic_parsers
