"""Pure MCP-tool wrappers for the Phase 25 pipeline stages.

Lets an AI agent drive the individual stages (``search_reduce``,
``brute_force``, ``n_sweep``, ``emit_plugin``) without going through
the web-ui orchestrator. Each wrapper:

* Takes a plain dict of params (JSON-friendly, no numpy / dataclass
  types in or out).
* Calls the engine function directly; does not start a worker pool.
* Writes its output artifact(s) to a caller-supplied ``output_dir``
  so the AI can chain the stages by reference.
* Returns a dict summarizing what it did.

Security: ``brute_force`` and ``n_sweep`` still load arbitrary user
Python via ``engine.oracle.load_oracle``, which runs its own safe-path
+ sha256 audit. Do not expose these tools to untrusted prompts —
they're intended for local operator use.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import time
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

import numpy as np

from memdiver.core.needle import parse_needle
from memdiver.core.service_errors import (
    CapabilityError,
    EncryptedDumpLockedError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.core.service_result import Diagnostic, KeyStatus, Severity
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD
# One more of the same kind, for ``score_detector_matches``'s
# ``tolerance_bytes`` keyword default. The scoring COMPUTE (score_intervals /
# aggregate_detector_report) stays function-local inside that producer; only
# this number has to resolve at import time, so the CLI flag and the Pydantic
# model advertise the SAME alignment slack the library applies.
from memdiver.engine.detector_metrics import DEFAULT_TOLERANCE_BYTES
# Two DEFAULT VALUES, imported (never re-literalled) exactly as
# DEFAULT_NEIGHBORHOOD_PAD above is: they are keyword defaults in this module's
# signatures, so they must resolve at import time. The key-location COMPUTE is
# still imported function-locally inside the producers, so ``app`` does not pull
# ``engine.key_location`` at module scope.
from memdiver.engine.key_location import (
    DEFAULT_KEY_CONTEXT,
    DEFAULT_MAX_KEY_OFFSETS,
)
# Two more of the same kind, for ``scan_yara_rule``'s keyword defaults. The
# scanning COMPUTE (compile_rules / scan_source) stays function-local inside
# that producer; only these two numbers have to resolve at import time so the
# CLI parser and the Pydantic model can advertise the SAME cap and budget the
# library applies.
from memdiver.engine.yara_scan import (
    DEFAULT_MAX_MATCHES,
    DEFAULT_TIMEOUT_S,
)
# And two more for ``verify_vol3_plugin``'s keyword defaults, from the two
# runtimes it drives. ``vol3_subproc`` deliberately imports no ``volatility3``
# at all, and ``vol3_verify``'s import of it is soft-probed, so pulling these
# names costs the optional ``vol`` extra nothing and cannot break an install
# that lacks it. The COMPUTE in both modules stays function-local inside the
# producer, as everywhere else in this file.
from memdiver.engine.vol3_subproc import (
    DEFAULT_TIMEOUT_SECONDS as _VOL3_DEFAULT_TIMEOUT_SECONDS,
)
from memdiver.engine.vol3_verify import (
    DEFAULT_MAX_HITS as _VOL3_DEFAULT_MAX_HITS,
)

from .composition import open_dump_source, raise_if_locked

from ._pipeline_heap import (
    allocator_for_policy,
    checked_heap_policy,
    heap_inputs_from_consensus,
    load_heap_beside,
    write_consensus_heap,
)

from ._progress import (
    _cancel_bridge,
    _emit,
    _experiment_check_cancelled,
    _progress_bridge,
    _raise_cancelled,
)
from .artifact_cache import cache_reference_bytes, mmapped_variance
from .key_material import (
    has_key_material,
    key_material_kwargs,
)

# ---------------------------------------------------------------------------
# H12 move-only split: the producers below were moved verbatim into one
# ``app/tools_<family>.py`` module per section banner, plus the shared helpers
# and diagnostic codes in ``app/_pipeline_common.py``. Every name is re-exported
# here, so ``from memdiver.app.tools_pipeline import X`` and the capability
# registry's ``memdiver.app.tools_pipeline.<producer>`` paths keep resolving to
# the SAME objects. A test that patches a name a producer looks up must patch
# the module that producer now lives in, not this facade.
# ---------------------------------------------------------------------------
from ._pipeline_common import (  # noqa: F401 - re-exported
    CANDIDATES_EMPTY_CODE as CANDIDATES_EMPTY_CODE,
    CANDIDATES_NOT_PERSISTED_CODE as CANDIDATES_NOT_PERSISTED_CODE,
    CANDIDATES_UNCLASSIFIED_CODE as CANDIDATES_UNCLASSIFIED_CODE,
    KEY_PATTERN_DEGENERATE_ANCHORS_CODE as KEY_PATTERN_DEGENERATE_ANCHORS_CODE,
    KEY_PATTERN_MIN_ANCHOR_BITS as KEY_PATTERN_MIN_ANCHOR_BITS,
    KEY_PATTERN_MIN_ANCHOR_BYTES as KEY_PATTERN_MIN_ANCHOR_BYTES,
    KEY_PATTERN_NO_ANCHORS_CODE as KEY_PATTERN_NO_ANCHORS_CODE,
    KEY_PATTERN_STATIC_KEY_CODE as KEY_PATTERN_STATIC_KEY_CODE,
    KEY_PATTERN_SUBSET_CODE as KEY_PATTERN_SUBSET_CODE,
    LOCATE_KEY_ABSENT_CODE as LOCATE_KEY_ABSENT_CODE,
    LOCATE_KEY_MULTI_HIT_CODE as LOCATE_KEY_MULTI_HIT_CODE,
    LOCATE_KEY_NOT_SEARCHED_CODE as LOCATE_KEY_NOT_SEARCHED_CODE,
    LOCATE_KEY_OFFSET_DRIFT_CODE as LOCATE_KEY_OFFSET_DRIFT_CODE,
    LOCATE_KEY_PARTIAL_CODE as LOCATE_KEY_PARTIAL_CODE,
    LOCATE_KEY_TRUNCATED_CODE as LOCATE_KEY_TRUNCATED_CODE,
    PATTERN_OVER_SCAN_LIMIT_CODE as PATTERN_OVER_SCAN_LIMIT_CODE,
    _coerce_selection as _coerce_selection,
    _consensus_artifacts as _consensus_artifacts,
    _consensus_region_filter as _consensus_region_filter,
    _crypto_secret_from_dict as _crypto_secret_from_dict,
    _dump_json as _dump_json,
    _ensure_dir as _ensure_dir,
    _is_msl_source as _is_msl_source,
    _note_or_invalid as _note_or_invalid,
    _raise_if_locked as _raise_if_locked,
    _read_reference_bytes as _read_reference_bytes,
    _recorded_region_filter as _recorded_region_filter,
    _resolve_stage_region_filter as _resolve_stage_region_filter,
    _select_hit as _select_hit,
    logger as logger,
)
from .tools_search_reduce import (  # noqa: F401 - re-exported
    DEFAULT_MAX_RETURNED_REGIONS as DEFAULT_MAX_RETURNED_REGIONS,
    _bounded_regions as _bounded_regions,
    search_reduce as search_reduce,
)
from .tools_candidates import (  # noqa: F401 - re-exported
    _candidate_db_row as _candidate_db_row,
    _dominant_byte_class as _dominant_byte_class,
    _empty_result_diagnostic as _empty_result_diagnostic,
    _persist_candidate_run as _persist_candidate_run,
    analyze_candidates as analyze_candidates,
)
from .tools_brute_force import (  # noqa: F401 - re-exported
    DEFAULT_RESOURCE_TYPE as DEFAULT_RESOURCE_TYPE,
    PARTIAL_COVERAGE_CODE as PARTIAL_COVERAGE_CODE,
    _corpus_axes_kwargs as _corpus_axes_kwargs,
    _partial_coverage_diagnostic as _partial_coverage_diagnostic,
    _pcap_oracle_config as _pcap_oracle_config,
    _pcap_oracle_trusted as _pcap_oracle_trusted,
    _pcap_protocol_refusal as _pcap_protocol_refusal,
    _persist_ground_truth_hits as _persist_ground_truth_hits,
    _smaller_stride_hint as _smaller_stride_hint,
    _validate_neighborhood_pad as _validate_neighborhood_pad,
    _validate_pcap_caps as _validate_pcap_caps,
    _validate_resource_type as _validate_resource_type,
    _window_label as _window_label,
    brute_force as brute_force,
)
from .tools_n_sweep import (  # noqa: F401 - re-exported
    n_sweep as n_sweep,
)
from .tools_emit_plugin import (  # noqa: F401 - re-exported
    emit_plugin as emit_plugin,
)
from .tools_consensus_stage import (  # noqa: F401 - re-exported
    CONSENSUS_OPTIONS_NEED_BATCH as CONSENSUS_OPTIONS_NEED_BATCH,
    NO_COHORT_DIRNAME as NO_COHORT_DIRNAME,
    _REGIME_DEFAULTS as _REGIME_DEFAULTS,
    _consensus_by_cohort as _consensus_by_cohort,
    _consensus_incremental as _consensus_incremental,
    _non_default_regime_options as _non_default_regime_options,
    _regime_build_kwargs as _regime_build_kwargs,
    _regime_meta as _regime_meta,
    consensus as consensus,
)
from .tools_auto_floor import (  # noqa: F401 - re-exported
    auto_floor as auto_floor,
)
from .tools_export_pattern import (  # noqa: F401 - re-exported
    _attach_scan_limit_diagnostic as _attach_scan_limit_diagnostic,
    _export_payload as _export_payload,
    _require_bare_name as _require_bare_name,
    _resolve_key_material as _resolve_key_material,
    _scan_limit_diagnostic as _scan_limit_diagnostic,
    export_pattern as export_pattern,
    manual_export_pattern as manual_export_pattern,
)
from .tools_locate_key import (  # noqa: F401 - re-exported
    KEY_INPUT_FORMS as KEY_INPUT_FORMS,
    LOCATE_KEY_INPUT_FORMS as LOCATE_KEY_INPUT_FORMS,
    PCAP_FIELD_KEYS as PCAP_FIELD_KEYS,
    _KeyNeedle as _KeyNeedle,
    _locate_key_diagnostics as _locate_key_diagnostics,
    _locate_key_payload as _locate_key_payload,
    _needle_from_key_hex as _needle_from_key_hex,
    _needle_from_pcap_field as _needle_from_pcap_field,
    _resolve_key_needle as _resolve_key_needle,
    _searchable_field_ids as _searchable_field_ids,
    _secret_from_keylog_line as _secret_from_keylog_line,
    _select_pcap_field as _select_pcap_field,
    _select_pcap_field_session as _select_pcap_field_session,
    locate_key as locate_key,
)
from .tools_locate_field_pairs import (  # noqa: F401 - re-exported
    DEFAULT_PAIR_FIELD_ID as DEFAULT_PAIR_FIELD_ID,
    LOCATE_PAIRS_ABSENT_CODE as LOCATE_PAIRS_ABSENT_CODE,
    LOCATE_PAIRS_FIELD_UNRESOLVED_CODE as LOCATE_PAIRS_FIELD_UNRESOLVED_CODE,
    LOCATE_PAIRS_NOT_SEARCHED_CODE as LOCATE_PAIRS_NOT_SEARCHED_CODE,
    LOCATE_PAIRS_OFFSET_DRIFT_CODE as LOCATE_PAIRS_OFFSET_DRIFT_CODE,
    LOCATE_PAIRS_PARTIAL_CODE as LOCATE_PAIRS_PARTIAL_CODE,
    LOCATE_PAIRS_SHARED_CAPTURE_CODE as LOCATE_PAIRS_SHARED_CAPTURE_CODE,
    LOCATE_PAIRS_UNPAIRED_CODE as LOCATE_PAIRS_UNPAIRED_CODE,
    PAIRINGS as PAIRINGS,
    PAIRING_DISCOVERED as PAIRING_DISCOVERED,
    PAIRING_EXPLICIT as PAIRING_EXPLICIT,
    PAIRING_UNPAIRED as PAIRING_UNPAIRED,
    PAIR_FIELD_UNRESOLVED as PAIR_FIELD_UNRESOLVED,
    PAIR_SEARCHED as PAIR_SEARCHED,
    PAIR_STATUSES as PAIR_STATUSES,
    PAIR_UNPAIRED as PAIR_UNPAIRED,
    PCAP_PAIR_KEYS as PCAP_PAIR_KEYS,
    _PcapPair as _PcapPair,
    _discover_pcap_pairs as _discover_pcap_pairs,
    _locate_field_pairs_diagnostics as _locate_field_pairs_diagnostics,
    _normalise_explicit_pairs as _normalise_explicit_pairs,
    _pair_row as _pair_row,
    _resolve_pair_inputs as _resolve_pair_inputs,
    locate_field_across_pairs as locate_field_across_pairs,
)
from .tools_yara_scan import (  # noqa: F401 - re-exported
    DEFAULT_INCLUDE_MATCHES as DEFAULT_INCLUDE_MATCHES,
    YARA_CLEAN as YARA_CLEAN,
    YARA_INCONCLUSIVE as YARA_INCONCLUSIVE,
    YARA_INTAKE_PATHS as YARA_INTAKE_PATHS,
    YARA_INTAKE_SOURCE as YARA_INTAKE_SOURCE,
    YARA_MATCHED as YARA_MATCHED,
    YARA_NOT_SCANNED as YARA_NOT_SCANNED,
    YARA_SCANNED as YARA_SCANNED,
    YARA_SCAN_CLEAN_CODE as YARA_SCAN_CLEAN_CODE,
    YARA_SCAN_COUNT_ONLY_CODE as YARA_SCAN_COUNT_ONLY_CODE,
    YARA_SCAN_ERRORS_CODE as YARA_SCAN_ERRORS_CODE,
    YARA_SCAN_INCONCLUSIVE_CODE as YARA_SCAN_INCONCLUSIVE_CODE,
    YARA_SCAN_NOT_SCANNED_CODE as YARA_SCAN_NOT_SCANNED_CODE,
    YARA_SCAN_OVER_SCAN_LIMIT_CODE as YARA_SCAN_OVER_SCAN_LIMIT_CODE,
    YARA_SCAN_PARTIAL_CODE as YARA_SCAN_PARTIAL_CODE,
    YARA_SCAN_STATUSES as YARA_SCAN_STATUSES,
    YARA_SCAN_TIMED_OUT_CODE as YARA_SCAN_TIMED_OUT_CODE,
    YARA_SCAN_TRUNCATED_CODE as YARA_SCAN_TRUNCATED_CODE,
    YARA_SCAN_UNREADABLE_CODE as YARA_SCAN_UNREADABLE_CODE,
    YARA_SCAN_VERDICTS as YARA_SCAN_VERDICTS,
    YARA_SCAN_WIDTH_UNKNOWN_CODE as YARA_SCAN_WIDTH_UNKNOWN_CODE,
    YARA_SCAN_ZERO_BYTES_CODE as YARA_SCAN_ZERO_BYTES_CODE,
    YARA_UNREADABLE as YARA_UNREADABLE,
    _yara_row_degraded as _yara_row_degraded,
    _yara_scan_diagnostics as _yara_scan_diagnostics,
    _yara_scan_payload as _yara_scan_payload,
    _yara_scan_row as _yara_scan_row,
    scan_yara_rule as scan_yara_rule,
)
from .tools_detector_score import (  # noqa: F401 - re-exported
    SCORE_DETECTOR_FAN_IN_CODE as SCORE_DETECTOR_FAN_IN_CODE,
    SCORE_DETECTOR_FAN_OUT_CODE as SCORE_DETECTOR_FAN_OUT_CODE,
    SCORE_DETECTOR_INTAKES as SCORE_DETECTOR_INTAKES,
    SCORE_DETECTOR_NO_KEY_OFFSET_CODE as SCORE_DETECTOR_NO_KEY_OFFSET_CODE,
    SCORE_DETECTOR_NO_MATCHES_CODE as SCORE_DETECTOR_NO_MATCHES_CODE,
    SCORE_DETECTOR_NO_TRUTHS_CODE as SCORE_DETECTOR_NO_TRUTHS_CODE,
    SCORE_DETECTOR_SCORED_CODE as SCORE_DETECTOR_SCORED_CODE,
    SCORE_DETECTOR_UNSCORABLE_ROWS_CODE as SCORE_DETECTOR_UNSCORABLE_ROWS_CODE,
    SCORE_DETECTOR_VERDICTS as SCORE_DETECTOR_VERDICTS,
    SCORE_INTAKE_PAIR as SCORE_INTAKE_PAIR,
    SCORE_INTAKE_ROWS as SCORE_INTAKE_ROWS,
    SCORE_NO_MATCHES as SCORE_NO_MATCHES,
    SCORE_NO_TRUTHS as SCORE_NO_TRUTHS,
    SCORE_ROW_SCORED as SCORE_ROW_SCORED,
    SCORE_ROW_STATUSES as SCORE_ROW_STATUSES,
    SCORE_ROW_UNSCORABLE as SCORE_ROW_UNSCORABLE,
    SCORE_SCORED as SCORE_SCORED,
    _ScoreRow as _ScoreRow,
    _ScoredMatch as _ScoredMatch,
    _ScoredTruth as _ScoredTruth,
    _as_score_row as _as_score_row,
    _as_scored_match as _as_scored_match,
    _as_scored_truth as _as_scored_truth,
    _score_coerce_int as _score_coerce_int,
    _score_detector_diagnostics as _score_detector_diagnostics,
    _score_detector_row as _score_detector_row,
    _score_field as _score_field,
    _score_offset as _score_offset,
    _score_optional_int as _score_optional_int,
    score_detector_matches as score_detector_matches,
)
from .tools_key_pattern import (  # noqa: F401 - re-exported
    _key_pattern_anchors as _key_pattern_anchors,
    export_key_pattern as export_key_pattern,
)
from .tools_verify_key import (  # noqa: F401 - re-exported
    verify_key_result as verify_key_result,
)
from .tools_export_keylog import (  # noqa: F401 - re-exported
    keylog_result as keylog_result,
)
from .tools_inspect_pcap import (  # noqa: F401 - re-exported
    _pcap_field_index as _pcap_field_index,
    _sessions_with_fields as _sessions_with_fields,
    inspect_pcap as inspect_pcap,
)
from .tools_vol3_verify import (  # noqa: F401 - re-exported
    DEFAULT_INCLUDE_HITS as DEFAULT_INCLUDE_HITS,
    VERIFY_HIT as VERIFY_HIT,
    VERIFY_INCONCLUSIVE as VERIFY_INCONCLUSIVE,
    VERIFY_INTAKE_PATH as VERIFY_INTAKE_PATH,
    VERIFY_INTAKE_SOURCE as VERIFY_INTAKE_SOURCE,
    VERIFY_NOT_RUN as VERIFY_NOT_RUN,
    VERIFY_NO_HIT as VERIFY_NO_HIT,
    VERIFY_PLUGIN_COUNT_ONLY_CODE as VERIFY_PLUGIN_COUNT_ONLY_CODE,
    VERIFY_PLUGIN_HITS_CAPPED_CODE as VERIFY_PLUGIN_HITS_CAPPED_CODE,
    VERIFY_PLUGIN_INCONCLUSIVE_CODE as VERIFY_PLUGIN_INCONCLUSIVE_CODE,
    VERIFY_PLUGIN_KEY_MISSING_CODE as VERIFY_PLUGIN_KEY_MISSING_CODE,
    VERIFY_PLUGIN_NOT_RUN_CODE as VERIFY_PLUGIN_NOT_RUN_CODE,
    VERIFY_PLUGIN_NO_HIT_CODE as VERIFY_PLUGIN_NO_HIT_CODE,
    VERIFY_PLUGIN_PARTIAL_CODE as VERIFY_PLUGIN_PARTIAL_CODE,
    VERIFY_PLUGIN_PID_UNPROVEN_CODE as VERIFY_PLUGIN_PID_UNPROVEN_CODE,
    VERIFY_PLUGIN_STATUSES as VERIFY_PLUGIN_STATUSES,
    VERIFY_PLUGIN_UNREADABLE_CODE as VERIFY_PLUGIN_UNREADABLE_CODE,
    VERIFY_PLUGIN_UNSUPPORTED_CODE as VERIFY_PLUGIN_UNSUPPORTED_CODE,
    VERIFY_PLUGIN_VERDICTS as VERIFY_PLUGIN_VERDICTS,
    VERIFY_PLUGIN_VERSION_SKEW_CODE as VERIFY_PLUGIN_VERSION_SKEW_CODE,
    VERIFY_PLUGIN_ZERO_BYTES_CODE as VERIFY_PLUGIN_ZERO_BYTES_CODE,
    VERIFY_UNREADABLE as VERIFY_UNREADABLE,
    VERIFY_UNSUPPORTED as VERIFY_UNSUPPORTED,
    VERIFY_VERIFIED as VERIFY_VERIFIED,
    VOL3_MAX_HITS as VOL3_MAX_HITS,
    VOL3_MODES as VOL3_MODES,
    VOL3_MODE_AUTO as VOL3_MODE_AUTO,
    VOL3_MODE_IN_PROCESS as VOL3_MODE_IN_PROCESS,
    VOL3_MODE_SUBPROCESS as VOL3_MODE_SUBPROCESS,
    VOL3_SUBPROC_TIMEOUT_S as VOL3_SUBPROC_TIMEOUT_S,
    _VERIFY_PATTERN_LENGTH as _VERIFY_PATTERN_LENGTH,
    _VERIFY_PATTERN_NAME as _VERIFY_PATTERN_NAME,
    _VerifyShape as _VerifyShape,
    _verify_in_process as _verify_in_process,
    _verify_plugin_class_name as _verify_plugin_class_name,
    _verify_plugin_diagnostics as _verify_plugin_diagnostics,
    _verify_plugin_hits_from_rows as _verify_plugin_hits_from_rows,
    _verify_plugin_module_stem as _verify_plugin_module_stem,
    _verify_plugin_row as _verify_plugin_row,
    _verify_plugin_run as _verify_plugin_run,
    _verify_plugin_runtime as _verify_plugin_runtime,
    _verify_plugin_source as _verify_plugin_source,
    _verify_plugin_window_length as _verify_plugin_window_length,
    _verify_row_degraded as _verify_row_degraded,
    _verify_subprocess as _verify_subprocess,
    verify_vol3_plugin as verify_vol3_plugin,
)


# _emit/_progress_bridge/_experiment_check_cancelled MOVED to memdiver.app._progress (P3.1)
# experiment orchestration MOVED to memdiver.app.experiment_orchestration (P3.1)


# ---------------------------------------------------------------------------
# synthesize_vol3_plugin & co. MOVED to memdiver.app.vol3_synth (move-only).
# Re-exported here LAZILY (PEP 562): vol3_synth imports its shared helpers from
# this module, so importing it here at import time would be a cycle. Callers may
# keep ``from memdiver.app.tools_pipeline import synthesize_vol3_plugin``; a test
# that patches a name the synthesis code itself looks up must patch
# ``memdiver.app.vol3_synth``, not this facade.
# ---------------------------------------------------------------------------

from typing import TYPE_CHECKING  # noqa: E402

_VOL3_SYNTH_NAMES = frozenset((
    "SYNTH_TARGET_MSL",
    "SYNTH_TARGET_FULL_IMAGE",
    "SYNTH_VERIFY_TARGETS",
    "SYNTH_PROVEN",
    "SYNTH_NOT_PROVEN",
    "SYNTH_ERROR",
    "SYNTH_PASSPHRASE_LAYER_CODE",
    "SYNTH_NOT_PROVEN_CODE",
    "SYNTH_NOT_VERIFIED_CODE",
    "SYNTH_STORED_UNPROVEN_CODE",
    "SYNTH_UNSTORED_CODE",
    "SYNTH_DEFAULT_CONTEXT",
    "SYNTH_STORE_DIR",
    "SYNTH_HISTORY_DIR",
    "_SYNTH_RUN_LOCK",
    "vol3_plugin_dir",
    "_SYNTH_SCAN_REPORT_S",
    "_SynthSteps",
    "_SYNTH_EMIT_AT",
    "_SYNTH_VERIFY_FROM",
    "_SYNTH_MSL_SHARE_WITH_IMAGE",
    "_synth_spans",
    "_synth_dump_label",
    "_synth_invalid",
    "_synth_per_dump",
    "_synth_redacted",
    "_synth_parse_key",
    "_synth_error_from_recipe",
    "_synth_oracle_module",
    "_synth_hit_range",
    "_synth_hit_dump",
    "_synth_key_from_hit",
    "_synth_guard_dumps",
    "_synth_probe_dumps",
    "_synth_display_spec",
    "_synth_oracle_summary",
    "_synth_archive",
    "_synth_store",
    "_synth_msl_context",
    "_synth_run_locked",
    "_synth_vol3_isolation",
    "_synth_run_in_process",
    "_synth_proves",
    "_synth_proven_hits",
    "_synth_rows_proven",
    "_synth_verdict",
    "_synth_error_code",
    "_synth_verify_msl",
    "SYNTH_PID_UNHONOURED_MARK",
    "SYNTH_PID_MISMATCH_MARK",
    "SYNTH_PID_UNHONOURED_CODE",
    "SYNTH_PID_MISMATCH_CODE",
    "SYNTH_IMAGE_ARGS_IGNORED_CODE",
    "SYNTH_VOL_STDOUT_CAP",
    "SYNTH_VOL_STDERR_TAIL",
    "_PID_PROCESS",
    "_PID_PHYSICAL",
    "_PID_MSL",
    "_PID_MSL_MISMATCH",
    "_synth_paths",
    "_synth_refuse_semicolon",
    "_synth_image_run",
    "_synth_pid_scope",
    "_synth_scope_honoured",
    "_synth_pid_honoured",
    "_synth_merge_pid_scopes",
    "_synth_verify_full_image",
    "_synth_image_attempts",
    "_synth_build_recipe",
    "_synth_emit",
    "_synth_emit_and_store",
    "_synth_diagnostics",
    "_synth_key_hexes",
    "_synth_keys_per_dump",
    "_synth_samples",
    "_synth_launcher",
    "_synth_image_evidence",
    "_synth_pid_diagnostics",
    "_synth_image_args_diagnostics",
    "_SynthInputs",
    "_synth_inputs",
    "preflight_synthesize_vol3_plugin",
    "synthesize_vol3_plugin",
))

if TYPE_CHECKING:
    from .vol3_synth import (  # noqa: F401 - re-exported
        SYNTH_TARGET_MSL as SYNTH_TARGET_MSL,
        SYNTH_TARGET_FULL_IMAGE as SYNTH_TARGET_FULL_IMAGE,
        SYNTH_VERIFY_TARGETS as SYNTH_VERIFY_TARGETS,
        SYNTH_PROVEN as SYNTH_PROVEN,
        SYNTH_NOT_PROVEN as SYNTH_NOT_PROVEN,
        SYNTH_ERROR as SYNTH_ERROR,
        SYNTH_PASSPHRASE_LAYER_CODE as SYNTH_PASSPHRASE_LAYER_CODE,
        SYNTH_NOT_PROVEN_CODE as SYNTH_NOT_PROVEN_CODE,
        SYNTH_NOT_VERIFIED_CODE as SYNTH_NOT_VERIFIED_CODE,
        SYNTH_STORED_UNPROVEN_CODE as SYNTH_STORED_UNPROVEN_CODE,
        SYNTH_UNSTORED_CODE as SYNTH_UNSTORED_CODE,
        SYNTH_DEFAULT_CONTEXT as SYNTH_DEFAULT_CONTEXT,
        SYNTH_STORE_DIR as SYNTH_STORE_DIR,
        SYNTH_HISTORY_DIR as SYNTH_HISTORY_DIR,
        _SYNTH_RUN_LOCK as _SYNTH_RUN_LOCK,
        vol3_plugin_dir as vol3_plugin_dir,
        _SYNTH_SCAN_REPORT_S as _SYNTH_SCAN_REPORT_S,
        _SynthSteps as _SynthSteps,
        _SYNTH_EMIT_AT as _SYNTH_EMIT_AT,
        _SYNTH_VERIFY_FROM as _SYNTH_VERIFY_FROM,
        _SYNTH_MSL_SHARE_WITH_IMAGE as _SYNTH_MSL_SHARE_WITH_IMAGE,
        _synth_spans as _synth_spans,
        _synth_dump_label as _synth_dump_label,
        _synth_invalid as _synth_invalid,
        _synth_per_dump as _synth_per_dump,
        _synth_redacted as _synth_redacted,
        _synth_parse_key as _synth_parse_key,
        _synth_error_from_recipe as _synth_error_from_recipe,
        _synth_oracle_module as _synth_oracle_module,
        _synth_hit_range as _synth_hit_range,
        _synth_hit_dump as _synth_hit_dump,
        _synth_key_from_hit as _synth_key_from_hit,
        _synth_guard_dumps as _synth_guard_dumps,
        _synth_probe_dumps as _synth_probe_dumps,
        _synth_display_spec as _synth_display_spec,
        _synth_oracle_summary as _synth_oracle_summary,
        _synth_archive as _synth_archive,
        _synth_store as _synth_store,
        _synth_msl_context as _synth_msl_context,
        _synth_run_locked as _synth_run_locked,
        _synth_vol3_isolation as _synth_vol3_isolation,
        _synth_run_in_process as _synth_run_in_process,
        _synth_proves as _synth_proves,
        _synth_proven_hits as _synth_proven_hits,
        _synth_rows_proven as _synth_rows_proven,
        _synth_verdict as _synth_verdict,
        _synth_error_code as _synth_error_code,
        _synth_verify_msl as _synth_verify_msl,
        SYNTH_PID_UNHONOURED_MARK as SYNTH_PID_UNHONOURED_MARK,
        SYNTH_PID_MISMATCH_MARK as SYNTH_PID_MISMATCH_MARK,
        SYNTH_PID_UNHONOURED_CODE as SYNTH_PID_UNHONOURED_CODE,
        SYNTH_PID_MISMATCH_CODE as SYNTH_PID_MISMATCH_CODE,
        SYNTH_IMAGE_ARGS_IGNORED_CODE as SYNTH_IMAGE_ARGS_IGNORED_CODE,
        SYNTH_VOL_STDOUT_CAP as SYNTH_VOL_STDOUT_CAP,
        SYNTH_VOL_STDERR_TAIL as SYNTH_VOL_STDERR_TAIL,
        _PID_PROCESS as _PID_PROCESS,
        _PID_PHYSICAL as _PID_PHYSICAL,
        _PID_MSL as _PID_MSL,
        _PID_MSL_MISMATCH as _PID_MSL_MISMATCH,
        _synth_paths as _synth_paths,
        _synth_refuse_semicolon as _synth_refuse_semicolon,
        _synth_image_run as _synth_image_run,
        _synth_pid_scope as _synth_pid_scope,
        _synth_scope_honoured as _synth_scope_honoured,
        _synth_pid_honoured as _synth_pid_honoured,
        _synth_merge_pid_scopes as _synth_merge_pid_scopes,
        _synth_verify_full_image as _synth_verify_full_image,
        _synth_image_attempts as _synth_image_attempts,
        _synth_build_recipe as _synth_build_recipe,
        _synth_emit as _synth_emit,
        _synth_emit_and_store as _synth_emit_and_store,
        _synth_diagnostics as _synth_diagnostics,
        _synth_key_hexes as _synth_key_hexes,
        _synth_keys_per_dump as _synth_keys_per_dump,
        _synth_samples as _synth_samples,
        _synth_launcher as _synth_launcher,
        _synth_image_evidence as _synth_image_evidence,
        _synth_pid_diagnostics as _synth_pid_diagnostics,
        _synth_image_args_diagnostics as _synth_image_args_diagnostics,
        _SynthInputs as _SynthInputs,
        _synth_inputs as _synth_inputs,
        preflight_synthesize_vol3_plugin as preflight_synthesize_vol3_plugin,
        synthesize_vol3_plugin as synthesize_vol3_plugin,
    )
else:
    def __getattr__(name: str) -> Any:
        if name in _VOL3_SYNTH_NAMES:
            from . import vol3_synth

            return getattr(vol3_synth, name)
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    def __dir__() -> List[str]:
        return sorted(set(globals()) | _VOL3_SYNTH_NAMES)
