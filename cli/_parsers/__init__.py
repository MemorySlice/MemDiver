"""Register command groups in the order displayed by CLI help."""

from .consensus import add_consensus_parsers
from .dataset import add_dataset_parsers
from .detectors import add_detector_parsers
from .dump_inspect import add_inspect_parsers
from .import_verify import add_import_verify_parsers
from .key_export import add_key_export_parsers
from .locate import add_locate_parsers
from .pipeline_stages import add_pipeline_stage_parsers
from .semantic import add_semantic_parsers
