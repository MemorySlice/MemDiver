"""Run the shared differential pipeline inline.

Use one oracle source: a local script, a built-in format oracle,
or a packet capture. Only the built-in format oracle supports
the proven emit template. Escalation requires an oracle file.

Report verified hits, stage artifacts, and the source of the
final verdict (``app.pipeline.run_verdict`` holds the rule). Escalation
is on by default; it runs when brute force verifies no key, or fewer
distinct keys than ``expected_keys`` (a minimum: at least that many), and
every additional key it verifies joins the hit set.

``method`` picks the reduction: ``positional`` (a positional consensus, then
search-reduce), ``windows_heap`` (Windows heap blocks paired by signature across
separately started processes,
:func:`~memdiver.app.tools_pipeline_windows.search_reduce_windows_heap`) or
``go_heap`` (Go heap slots paired by span,
:func:`~memdiver.app.goheap_reduce.search_reduce_go_heap`) or ``scudo``
(Android Scudo chunks paired by signature,
:func:`~memdiver.app.tools_pipeline_android.search_reduce_android`), the first
dump as the reference; ``auto`` (the default) picks one from the dumps
(:mod:`memdiver.app.pipeline_method`) and the result says which and why
(``method_effective`` / ``method_source`` / ``method_reason``). A heap method
has no positional consensus, so an explicit one refuses the options built on
one (``winheap.`` / ``goheap.`` / ``scudo.unsupported_option`` and
``plugin_unsupported``,
explicit ``escalate=True`` / ``emit=True`` included), and left unset it runs
without escalation and emits no plugin; ``auto`` resolves to ``positional``
whenever such an option is given.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory

from ._progress import _emit
from .pipeline.run_summary import HEAP_POLICY_FIELDS, METHOD_FIELDS
from .pipeline.run_verdict import VERDICT_LABELS, load_hits, run_verdict
from .heap_block_options import plugin_requested
from .heap_methods import heap_method_spec
from .pipeline.run_setup import (
    checked_oracle_samples, positional_only_options, prepare_pipeline_run,
)
from .vocabulary import PIPELINE_METHOD_CHOICES

__all__ = ["PIPELINE_METHODS", "VERDICT_LABELS", "pipeline_run"]

#: The reductions a one-call run can use (the async pipeline's method radio).
PIPELINE_METHODS = PIPELINE_METHOD_CHOICES

#: Plugin knobs at their defaults: anything else is an explicit plugin request.
_PLUGIN_DEFAULTS = {"emit_template": "auto", "plugin_name": "memdiver_plugin",
                    "hit_index": 0, "variance_threshold": None}


class _InlineContext:
    """Adapt inline callbacks to the shared pipeline worker interface."""

    task_id = "inline"

    def __init__(self, on_progress: Optional[Callable[..., None]],
                 is_cancelled: Optional[Callable[[], bool]]) -> None:
        self._on_progress = on_progress
        self._is_cancelled = is_cancelled

    def emit(self, event: str, **fields: Any) -> None:
        _emit(self._on_progress, event, **fields)

    def is_cancelled(self) -> bool:
        return bool(self._is_cancelled is not None and self._is_cancelled())


def pipeline_run(
    *,
    dump_paths: Sequence[str],
    output_dir: str,
    oracle_path: Optional[str] = None,
    oracle_config: Optional[Dict[str, Any]] = None,
    oracle_config_path: Optional[str] = None,
    oracle_kind: Optional[str] = None,
    oracle_sample_path: Optional[str] = None,
    oracle_params: Optional[Dict[str, Any]] = None,
    oracle_samples: Optional[Sequence[Optional[str]]] = None,
    pcap_path: Optional[str] = None,
    tls_client_random: Optional[str] = None,
    pcap_max_records: Optional[int] = None,
    pcap_max_challenges: Optional[int] = None,
    reduce_kwargs: Optional[Dict[str, Any]] = None,
    key_sizes: Sequence[int] = (32,),
    stride: int = 1,
    jobs: int = 0,
    exhaustive: bool = True,
    top_k: int = 10,
    escalate: Optional[bool] = None,
    escalate_oracle_budget: Optional[int] = None,
    expected_keys: Optional[int] = None,
    nsweep_n_values: Optional[Sequence[int]] = None,
    emit: Optional[bool] = None,
    emit_template: str = "auto",
    plugin_name: str = "memdiver_plugin",
    hit_index: int = 0,
    variance_threshold: Optional[float] = None,
    min_static_ratio: float = 0.3,
    emit_test_pcaps: Optional[Sequence[Optional[str]]] = None,
    region_filter: Optional[str] = None,
    force_memory: bool = False,
    mixed_ok: bool = False,
    method: Optional[str] = None,
    heap_allocator: str = "auto",
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Run the stages inline and return the summary, verdict, and artifact paths.

    Require at least two captures and exactly one oracle source.
    The inline hits omit per-byte neighborhood variance, which stays in
    the saved hits file. Progress callbacks receive the stage events.
    Cancellation raises a capability error with code ``cancelled``.
    ``expected_keys`` (>= 1) is a minimum ("at least N keys"): escalation
    also runs when brute force verified fewer distinct keys, and then keeps
    every additional distinct key it verifies, not just the missing count.
    ``escalate=False`` turns escalation off; unset (``None``) is
    ``DEFAULT_ESCALATE`` for a positional run. ``emit`` unset is on for a
    positional run.

    ``reduce_kwargs["heap_policy"]`` unset lets the run choose
    (``app.pipeline.heap_policy_auto``): ``user_data`` when the floor resolves
    to 0 on a user-data-ready reference heap, backed by a fallback over the
    removed candidates when keys are missing; else ``annotate``. The result
    carries ``heap_policy_effective``, ``heap_policy_source`` and
    ``heap_fallback``.

    ``method="windows_heap"`` reduces by Windows heap block instead (parser hint
    ``heap_allocator``: ``auto`` / ``segment_heap`` / ``nt_heap``),
    ``method="go_heap"`` by Go heap slot and ``method="scudo"`` by Android Scudo
    chunk (the reference's heap must be detected as Scudo). Each refuses
    ``nsweep_n_values``,
    ``region_filter``, ``reduce_kwargs`` and an explicit ``escalate=True`` with
    the REST surface's code and message (``app.heap_block_options``). The Windows
    and Go heap methods refuse an explicit plugin request too (``emit=True`` or
    any plugin option). The Scudo method has its own plugin (``scudo_block``,
    ``emit_template="auto"`` only): it is learned from the reference hits, proves
    keys from memory alone, and is tested on every dump with that dump's oracle
    (``emit_test_pcaps``: one capture or ``None`` per dump for a pcap run; unset,
    each dump's capture with the same stem). Left unset, escalation and the
    plugin are off for a heap method. ``method`` unset (or ``"auto"``) picks the
    method from the dumps (``app.pipeline_method``) unless one of those options is
    given (a plugin request alone keeps a detected Scudo cohort), and the result
    carries ``method_effective``, ``method_source`` and ``method_reason``.

    ``emit_template``: ``auto`` (default) emits the proven plugin (the run's
    first-party format oracle inside, one key per capture) when it can and else
    the anchor plugin, the reason in ``emit["fallback"]`` and ``warnings``;
    ``anchor`` / ``proven`` force one. ``oracle_samples`` (one path or ``None``
    per dump, format oracles only) gives each dump its own sample: a dump with
    one has its key proven by the format oracle, a dump without one by its
    memory alone; ``oracle_samples[0]`` is the reference's sample when
    ``oracle_sample_path`` is not given.

    ``key_file`` / ``passphrase`` / ``kem_key_file`` decrypt an encrypted
    ``.msl`` cohort (the same inputs as ``consensus`` / ``search_reduce``): the
    ``auto`` method probe, every reduction, brute force, the N-sweep and the
    proven plugin open the dumps with them. A key file that is not a file is
    refused (``pipeline.key_file_not_found``); without key material an encrypted
    cohort is refused as locked (``encrypted_dump_locked``). Neither the
    passphrase nor a key byte appears in the result or an artifact.
    """
    from memdiver.app.pipeline.emit_proven import EMIT_TEMPLATES

    if emit_template not in EMIT_TEMPLATES:
        raise _invalid(f"emit_template must be one of {list(EMIT_TEMPLATES)}, "
                       f"not {emit_template!r}")
    if expected_keys is not None and int(expected_keys) < 1:
        raise _invalid(f"expected_keys must be >= 1, got {expected_keys}")
    sources = _checked_dumps(dump_paths)
    brute_force = {"key_sizes": [int(k) for k in key_sizes], "stride": int(stride),
                   "jobs": int(jobs), "exhaustive": bool(exhaustive), "top_k": int(top_k)}
    _check_method_inputs(method, heap_allocator)
    prepared = prepare_pipeline_run(
        sources=sources, method=method,
        positional_options=_positional_options(
            nsweep=bool(nsweep_n_values), escalate=escalate is True,
            emit=plugin_requested(emit), region_filter=region_filter,
            reduce_kwargs=reduce_kwargs,
            plugin={"emit_template": emit_template, "plugin_name": plugin_name,
                    "hit_index": hit_index, "variance_threshold": variance_threshold}),
        escalate=escalate, emit=emit, brute_force=brute_force,
        reduce_kwargs=dict(reduce_kwargs or {}),
        nsweep={"n_values": [int(n) for n in nsweep_n_values]} if nsweep_n_values else None,
        mixed_ok=mixed_ok,
        key_inputs={"key_file": key_file, "passphrase": passphrase,
                    "kem_key_file": kem_key_file},
        emit_template=emit_template)
    samples = checked_oracle_samples(oracle_samples, sources, oracle_kind, oracle_sample_path)
    oracle = _resolve_oracle(oracle_path, oracle_config, oracle_config_path, oracle_kind,
                             oracle_sample_path or (samples[0] if samples else None),
                             oracle_params, pcap_path)
    params: Dict[str, Any] = {
        "artifact_dir": str(Path(output_dir).expanduser()),
        "source_paths": sources, "region_filter": region_filter,
        **oracle, "tls_client_random": tls_client_random,
        "pcap_max_records": pcap_max_records, "pcap_max_challenges": pcap_max_challenges,
        "reduce_kwargs": dict(reduce_kwargs or {}),
        "brute_force": brute_force,
        "escalate_oracle_budget": escalate_oracle_budget,
        "expected_keys": int(expected_keys) if expected_keys is not None else None,
        "force_memory": bool(force_memory), "mixed_ok": bool(mixed_ok),
    }
    if samples:
        params["oracle_samples"] = samples
    if prepared.heap_method is not None:
        # ``heap_allocator`` is ``auto`` unless the Windows heap method was named
        # explicitly (``_check_method_inputs``), so it is every method's parser hint.
        params[prepared.heap_method] = {"allocator": heap_allocator}
    params.update(prepared.worker_fields())
    if prepared.emit:
        params["emit"] = {"name": plugin_name, "hit_index": int(hit_index),
                          "min_static_ratio": float(min_static_ratio),
                          "variance_threshold": variance_threshold,
                          "template": emit_template}
        if emit_test_pcaps is not None:
            params["emit"]["test_pcaps"] = [str(Path(p).expanduser()) if p else None
                                            for p in emit_test_pcaps]
    result = _run(params, _InlineContext(on_progress, is_cancelled))
    return _payload(params["artifact_dir"], result, escalate=prepared.escalate,
                    pcap=bool(pcap_path), expected_keys=params["expected_keys"])


def _invalid(message: str) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT)


def _positional_options(*, nsweep: bool, escalate: bool, emit: bool,
                        region_filter: Optional[str],
                        reduce_kwargs: Optional[Dict[str, Any]],
                        plugin: Dict[str, Any]) -> List[str]:
    """The options the caller EXPLICITLY set that only a positional run honours.

    ``"plugin"`` first (an explicit ``emit=True`` or any plugin knob off its
    default), then :data:`~memdiver.app.heap_block_options.POSITIONAL_ONLY_OPTIONS`
    in order.
    """
    plugin_requested = emit or any(
        plugin[name] != default for name, default in _PLUGIN_DEFAULTS.items())
    return positional_only_options(
        plugin=plugin_requested, nsweep=nsweep, escalate=escalate,
        region_filter=region_filter is not None, reduce=bool(reduce_kwargs))


def _check_method_inputs(method: Optional[str], heap_allocator: str) -> None:
    """Refuse an unknown ``method`` and a ``heap_allocator`` its method cannot take."""
    windows = heap_method_spec("windows_heap")
    if method is not None and method not in PIPELINE_METHODS:
        raise _invalid(f"method must be one of {list(PIPELINE_METHODS)}, not {method!r}")
    if heap_allocator not in windows.allocators:
        raise CapabilityError(
            f"heap_allocator must be one of {list(windows.allocators)}, "
            f"not {heap_allocator!r}",
            category=ErrorCategory.INVALID_INPUT, code=windows.wrong_allocator_code)
    if heap_allocator != "auto" and method != windows.name:
        raise _invalid("heap_allocator only applies to method='windows_heap'")


def _checked_dumps(dump_paths: Sequence[str]) -> List[str]:
    paths = [str(Path(p).expanduser()) for p in dump_paths or ()]
    if len(paths) < 2:
        raise _invalid("pipeline.run needs at least 2 dumps")
    missing = [p for p in paths if not Path(p).is_file()]
    if missing:
        raise CapabilityError(f"Dump(s) not found: {', '.join(missing)}",
                              category=ErrorCategory.NOT_FOUND)
    return paths


def _resolve_oracle(oracle_path: Optional[str], oracle_config: Optional[Dict[str, Any]],
                    oracle_config_path: Optional[str], oracle_kind: Optional[str],
                    oracle_sample_path: Optional[str],
                    oracle_params: Optional[Dict[str, Any]],
                    pcap_path: Optional[str]) -> Dict[str, Any]:
    """Resolve the supplied oracle to the shared runner's configuration."""
    given = [name for name, value in (("oracle_path", oracle_path),
                                      ("oracle_kind", oracle_kind),
                                      ("pcap_path", pcap_path)) if value]
    if len(given) != 1:
        raise _invalid("give exactly one oracle: oracle_path, oracle_kind or pcap_path "
                       f"(got {given or 'none'})")
    if pcap_path:
        if not Path(pcap_path).expanduser().is_file():
            raise CapabilityError(f"pcap not found: {pcap_path}",
                                  category=ErrorCategory.NOT_FOUND)
        return {"oracle_path": None, "oracle_config": None, "pcap_path": str(pcap_path)}
    if oracle_kind:
        return _format_oracle(oracle_kind, oracle_sample_path, oracle_params)
    return {"oracle_path": str(oracle_path), "pcap_path": None,
            "oracle_config": _byo_config(oracle_config, oracle_config_path)}


def _byo_config(oracle_config: Optional[Dict[str, Any]],
                oracle_config_path: Optional[str]) -> Optional[Dict[str, Any]]:
    """Use the inline configuration or load the supplied TOML file."""
    if oracle_config is not None:
        return dict(oracle_config)
    if not oracle_config_path:
        return None
    from memdiver.engine.oracle import OracleLoadError, load_oracle_config

    try:
        return load_oracle_config(Path(oracle_config_path).expanduser()) or None
    except (OracleLoadError, OSError, ValueError) as exc:
        raise _invalid(f"oracle config {oracle_config_path!r}: {exc}") from exc


def _format_oracle(kind: str, sample_path: Optional[str],
                   params: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH
    from memdiver.engine.resources.format_oracle import format_oracle_config

    try:
        config, adapter = format_oracle_config(kind, params=params, sample_path=sample_path)
    except (OSError, ValueError) as exc:
        raise _invalid(f"format oracle {kind!r} could not be built: {exc}") from exc
    adapter.close()
    return {"oracle_path": BUILTIN_ORACLE_PATH, "oracle_config": config, "pcap_path": None}


def _run(params: Dict[str, Any], ctx: _InlineContext) -> Dict[str, Any]:
    from memdiver.app.pipeline.pipeline_runner import run_pipeline

    try:
        return run_pipeline(params, ctx)
    except RuntimeError as exc:
        if ctx.is_cancelled():
            raise CapabilityError("pipeline cancelled", category=ErrorCategory.PRECONDITION,
                                  code="cancelled") from exc
        raise


def _payload(output_dir: str, result: Mapping[str, Any], *, escalate: bool,
             pcap: bool, expected_keys: Optional[int] = None) -> Dict[str, Any]:
    summary = dict(result.get("summary") or {})
    hits_doc = load_hits(summary)
    verified = int(hits_doc.get("verified_count", 0))
    hits = [{k: v for k, v in hit.items() if k != "neighborhood_variance"}
            for hit in hits_doc.get("hits", [])]
    verdict = summary.get("run_verdict") or run_verdict(
        summary, escalate=escalate, pcap=pcap, expected_keys=expected_keys)
    return {
        "output_dir": output_dir,
        "artifacts": [dict(a) for a in result.get("artifacts") or []],
        "summary": summary, "verified_count": verified, "hits": hits,
        "plugin_path": summary.get("plugin_path"), "emit": summary.get("emit"),
        # The reduce stage's heap policy and its user_data fallback
        # (app.pipeline.heap_policy_auto); None for a heap-block method run.
        **{k: summary.get(k) for k in HEAP_POLICY_FIELDS},
        # The reduction method and how it was chosen (app.pipeline_method).
        **{k: summary.get(k) for k in METHOD_FIELDS},
        **verdict,
    }
