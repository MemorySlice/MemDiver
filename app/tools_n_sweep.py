"""Measure how candidate verification changes as the capture count increases."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)

from .vocabulary import DEFAULT_ESCALATE
from ._progress import _emit, _experiment_check_cancelled, _progress_bridge
from .key_material import key_material_kwargs
from ._pipeline_common import _ensure_dir, _note_or_invalid, _raise_if_locked
from .tools_brute_force import (
    DEFAULT_RESOURCE_TYPE,
    _pcap_oracle_config,
    _pcap_oracle_trusted,
    _pcap_protocol_refusal,
    _validate_resource_type,
)


# ----------------------------------------------------------------------
# n-sweep
# ----------------------------------------------------------------------


def n_sweep(
    *,
    source_paths: List[str],
    output_dir: str,
    n_values: List[int],
    oracle_path: Optional[str] = None,
    pcap_path: Optional[str] = None,
    tls_client_random: Optional[str] = None,
    pcap_max_records: Optional[int] = None,
    pcap_max_challenges: Optional[int] = None,
    resource_type: str = DEFAULT_RESOURCE_TYPE,
    reduce_kwargs: Optional[Dict[str, Any]] = None,
    key_sizes: Sequence[int] = (32,),
    stride: int = 1,
    exhaustive: bool = True,
    oracle_config_path: Optional[str] = None,
    oracle_config: Optional[Dict[str, Any]] = None,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    escalate: bool = DEFAULT_ESCALATE,
    escalate_oracle_budget: Optional[int] = None,
    on_source: Optional[Callable[[Any], None]] = None,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    region_filter: Optional[str] = None,
    mixed_ok: bool = False,
) -> Dict[str, Any]:
    """Run an N-sweep and write JSON, Markdown, and HTML reports.

    Use exactly one oracle source. A local oracle accepts inline
    configuration or a TOML file. A packet capture uses the selected
    verification resource, with optional session and work limits.

    The sweep checks candidates at each requested capture count. An
    active region filter changes the first-hit offset to the filtered
    view. Multiple cohorts require *mixed_ok*. Escalation is on by
    default (``escalate=False`` turns it off): if no checkpoint verifies
    a hit, run a floor-free check at the last checkpoint.
    """
    from memdiver.app.reports import write_nsweep_artifacts
    from memdiver.app.composition import open_dump
    from memdiver.engine.cohorts import require_single_cohort
    from memdiver.engine.nsweep import run_nsweep
    from memdiver.engine.oracle import load_oracle, load_oracle_config
    from memdiver.engine.resources.tls_pcap import PcapParseError
    from memdiver.presentation.reports import nsweep_headline

    if bool(oracle_path) == bool(pcap_path):
        raise CapabilityError(
            "Provide exactly one of oracle_path or pcap_path",
            category=ErrorCategory.INVALID_INPUT,
        )
    # Built (and both the caps and the resource type validated) BEFORE any dump
    # is opened, so bad input fails fast instead of after an expensive fold.
    if pcap_path:
        _validate_resource_type(resource_type)
    pcap_config = (
        _pcap_oracle_config(
            pcap_path, tls_client_random, pcap_max_records, pcap_max_challenges,
            resource_type,
        )
        if pcap_path
        else None
    )

    cohort = require_single_cohort(
        [str(p) for p in source_paths], mixed_ok=mixed_ok)
    region_filter = _note_or_invalid(region_filter)
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    sources = []
    try:
        for path in source_paths:
            src = open_dump(Path(path), region_filter=region_filter, **km)
            src.open()
            sources.append(src)
            if on_source is not None:
                on_source(src)
            _raise_if_locked(src)
        if pcap_config is not None:
            from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH

            # Same trusted-load contract ``run_brute_force`` applies to the
            # builtin oracle: for a FIRST-PARTY resource type it is our own
            # module and the pcap it reads is data, not executable, so the
            # untrusted-code load sandbox is skipped. Sandboxing it would also
            # misclassify a slow parse of a large capture as a hang. An
            # out-of-tree resource type keeps the sandbox -- one predicate,
            # shared with ``brute_force`` (see :func:`_pcap_oracle_trusted`).
            oracle = load_oracle(Path(BUILTIN_ORACLE_PATH), config=pcap_config,
                                 sandbox=not _pcap_oracle_trusted(pcap_config))
        else:
            # An already-parsed config wins over the TOML path, mirroring
            # ``brute_force`` exactly so a sweep and a brute force can never be
            # configured differently. ``load_oracle`` keeps its default sandbox:
            # a configured BYO oracle is still untrusted code.
            config = (
                dict(oracle_config)
                if oracle_config is not None
                else load_oracle_config(
                    Path(oracle_config_path) if oracle_config_path else None
                )
            )
            oracle = load_oracle(Path(oracle_path), config=config)
        _emit(on_progress, "stage_start", stage="nsweep", pct=0.0,
              msg=f"N values: {n_values}")
        _experiment_check_cancelled(is_cancelled, on_progress)
        ns_extra: Dict[str, Any] = {}
        pcb = _progress_bridge(on_progress, "nsweep")
        if pcb is not None:
            ns_extra["progress_callback"] = pcb
        result = run_nsweep(
            sources,
            n_values=list(n_values),
            reduce_kwargs=dict(reduce_kwargs or {}),
            oracle=oracle,
            key_sizes=tuple(key_sizes),
            stride=stride,
            exhaustive=exhaustive,
            escalate=escalate,
            escalate_oracle_budget=escalate_oracle_budget,
            **ns_extra,
        )
    except FileNotFoundError as exc:
        raise FileNotFoundServiceError(f"File not found: {exc.filename or exc}") from exc
    except PcapParseError as exc:
        # PcapParseError (a bare ``Exception`` subclass) surfaces eagerly from the
        # pcap oracle's ``ResourceOracle.__init__`` — e.g. a ``tls_client_random``
        # matching no captured session, or a capture holding no TLS handshake at
        # all. Routed through the SAME refusal ``brute_force`` uses, so a sweep
        # and a brute force describe the same capture identically instead of one
        # naming the QUIC in it and the other not.
        if not pcap_path:  # pragma: no cover - only a BYO oracle raising ours
            raise CapabilityError(
                f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
            ) from exc
        raise _pcap_protocol_refusal(str(pcap_path), resource_type, exc) from exc
    except (OSError, ValueError) as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc
    finally:
        for src in sources:
            try:
                src.close()
            except Exception:  # pragma: no cover
                pass

    out = _ensure_dir(Path(output_dir))
    headline = nsweep_headline(result)
    paths = write_nsweep_artifacts(result, out, headline=headline)
    _emit(on_progress, "stage_end", stage="nsweep", pct=1.0,
          msg=headline,
          extra={"first_hit_n": result.first_hit_n,
                 "first_hit_offset": result.first_hit_offset,
                 "total_dumps": result.total_dumps})
    payload = {
        "report_json": str(paths["json"]),
        "report_md": str(paths["md"]),
        "report_html": str(paths["html"]),
        "first_hit_n": result.first_hit_n,
        "first_hit_offset": result.first_hit_offset,
        "total_dumps": result.total_dumps,
        "headline": headline,
        "cohort": cohort,
    }
    if result.escalation is not None:
        payload["escalation"] = result.escalation
    if region_filter is not None:
        payload["region_filter"] = region_filter
    return payload
