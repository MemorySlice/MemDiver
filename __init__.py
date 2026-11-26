"""Analyze memory captures, compare byte ranges, and record evidence.

The exports in this module are the supported Python interface.
Use ``memdiver.services`` for the shared service functions.

Open a capture with a context manager::

    from pathlib import Path
    import memdiver

    with memdiver.open_dump(Path("capture.msl")) as source:
        data = source.read_range(0x1000, 256)

For encrypted Memory Slice inputs, supply the key, passphrase, or
KEM private key as bytes. Use ``import_dump`` to convert a supported
capture to Memory Slice. Use ``MslReader`` to inspect container records.

See ``docs/quickstart/library.md`` for the Python guide.
"""

from importlib.metadata import PackageNotFoundError, version as _version

try:
    __version__ = _version("memdiver")
except PackageNotFoundError:  # pragma: no cover - source checkout without install
    __version__ = "0.0.0+unknown"

# --- High-level dump access -------------------------------------------------
from memdiver.core.dump_source import (
    MslDumpSource,
    RawDumpSource,
    open_dump,
)
from memdiver.core.format_detect import detect_format

# --- MSL container read / write / import ------------------------------------
from memdiver.core.binary_formats.minidump_reader import MinidumpReader
from memdiver.msl.importer import (
    ImportResult,
    import_dump,
    import_elf_core,
    import_minidump,
    import_run_directory,
)
from memdiver.msl.import_preview import ImportPreview, preview_import
from memdiver.msl.reader import MslReader
from memdiver.msl.region_select import (
    RegionCategory,
    RegionSelection,
    parse_selection,
)
from memdiver.msl.writer import MslWriter

# --- Analysis engine --------------------------------------------------------
from memdiver.engine.auto_floor import AutoFloorResult, run_auto_floor
from memdiver.engine.consensus import ConsensusVector
from memdiver.engine.consensus_service import build_consensus

# --- Extension registration hooks -------------------------------------------
from memdiver.core.dump_source import register_dump_source
from memdiver.core.binary_formats.format_descriptor import register_format
from memdiver.app.pipeline.pipeline_runner import register_stage
from memdiver.core.structure_library import get_structure_library

# --- Heap allocator layer (register_allocator is its extension hook) --------
from memdiver.heap import (
    HeapLayout,
    HeapRole,
    analyze_heap,
    detect_allocator,
    register_allocator,
)

# --- Structured error model -------------------------------------------------
from memdiver.core.service_errors import CapabilityError, ErrorCategory

# --- Structured service results ---------------------------------------------
from memdiver.core.service_result import (
    Diagnostic,
    KeyStatus,
    Resolution,
    ServiceResult,
    StatusBlock,
)

# --- Structured services (full feature parity) ------------------------------
# The surface-agnostic ``app`` producers shared by every MemDiver surface (CLI,
# web, MCP). They return ``ServiceResult`` / raise ``CapabilityError``. The
# whole set lives on ``memdiver.services``; the most-used producers are lifted
# to the top level below. See ``docs/quickstart/library.md`` and
# ``docs/architecture/app.md``.
from memdiver import services
from memdiver.services import (
    ToolSession,
    # inspect
    analyze_region_result,
    blocks_result,
    connections_result,
    detect_format_result,
    entropy_result,
    handles_result,
    modules_result,
    module_index_result,
    import_provenance_result,
    page_states_result,
    processes_result,
    read_hex_raw_result,
    read_hex_result,
    resolve_va_result,
    search_bytes_result,
    session_info_result,
    strings_result,
    # xref / structure
    apply_structure_result,
    get_cross_references_result,
    identify_structure_result,
    # pipeline
    analyze_candidates,
    auto_floor,
    brute_force,
    consensus,
    emit_plugin,
    export_key_pattern,
    export_pattern,
    locate_field_across_pairs,
    locate_key,
    manual_export_pattern,
    n_sweep,
    scan_yara_rule,
    score_detector_matches,
    search_reduce,
    verify_vol3_plugin,
    # verify / experiment / capture
    capture_result,
    experiment_result,
    verify_key_result,
    # dataset / analysis
    analyze_library,
    list_phases,
    list_protocols,
    scan_dataset,
    # heap
    heap_chunk_at_result,
    heap_chunks_result,
    heap_detect_result,
    heap_free_lists_result,
    heap_roles_result,
    heap_summary_result,
)

def open_case(path):
    """Open an existing analysis case.

    Use ``case.table(name)`` to access a table through Ibis and
    ``case.query(sql)`` to run a read-only SQL query.
    """
    from memdiver.analysis.case import Case

    return Case.open(path)


__all__ = [
    "__version__",
    "open_case",
    # dump access
    "open_dump",
    "RawDumpSource",
    "MslDumpSource",
    "detect_format",
    # container read/write/import
    "MslReader",
    "MslWriter",
    "MinidumpReader",
    "import_dump",
    "import_elf_core",
    "import_minidump",
    "import_run_directory",
    "ImportResult",
    # import-time region selection
    "preview_import",
    "ImportPreview",
    "RegionSelection",
    "RegionCategory",
    "parse_selection",
    # analysis
    "run_auto_floor",
    "AutoFloorResult",
    "ConsensusVector",
    "build_consensus",
    # extension registration hooks
    "register_dump_source",
    "register_format",
    "register_stage",
    "get_structure_library",
    "register_allocator",
    # heap allocator layer
    "analyze_heap",
    "detect_allocator",
    "HeapLayout",
    "HeapRole",
    # structured error model
    "CapabilityError",
    "ErrorCategory",
    # structured service results
    "ServiceResult",
    "StatusBlock",
    "KeyStatus",
    "Diagnostic",
    "Resolution",
    # structured services (full feature parity) — see memdiver.services
    "services",
    "ToolSession",
    # inspect producers
    "read_hex_result",
    "read_hex_raw_result",
    "resolve_va_result",
    "analyze_region_result",
    "search_bytes_result",
    "entropy_result",
    "strings_result",
    "detect_format_result",
    "session_info_result",
    "page_states_result",
    "processes_result",
    "modules_result",
    "handles_result",
    "connections_result",
    "module_index_result",
    "import_provenance_result",
    "blocks_result",
    # xref / structure producers
    "get_cross_references_result",
    "identify_structure_result",
    "apply_structure_result",
    # pipeline producers
    "consensus",
    "analyze_candidates",
    "search_reduce",
    "brute_force",
    "n_sweep",
    "auto_floor",
    "emit_plugin",
    "export_pattern",
    "manual_export_pattern",
    "locate_key",
    "export_key_pattern",
    "locate_field_across_pairs",
    # D1 — run an emitted YARA rule over N dumps.
    "scan_yara_rule",
    # D2 — score those firings against known-true key intervals.
    "score_detector_matches",
    # D3 — RUN an emitted Volatility3 plugin, in-process and/or through the
    # operator's own ``vol`` launcher; every row names the framework that
    # answered it.
    "verify_vol3_plugin",
    # verify / experiment producers
    "verify_key_result",
    "experiment_result",
    "capture_result",
    # dataset / analysis producers
    "scan_dataset",
    "list_protocols",
    "list_phases",
    "analyze_library",
    # heap producers
    "heap_detect_result",
    "heap_summary_result",
    "heap_chunks_result",
    "heap_chunk_at_result",
    "heap_free_lists_result",
    "heap_roles_result",
]
