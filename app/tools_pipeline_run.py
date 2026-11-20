"""``pipeline.run``: the whole differential pipeline in ONE call.

N dumps + one oracle -> consensus -> search-reduce -> brute-force ->
[escalate] -> [n-sweep] -> [emit-plugin], inline. A thin producer over the
SAME stage composition the web runs as a job
(:func:`memdiver.app.pipeline.pipeline_runner.run_pipeline`), so the CLI
(``memdiver pipeline run``), the MCP tool ``pipeline_run`` and the library get
the web pipeline's exact stages, artifacts and summary -- plus one verdict.

The oracle is exactly one of:

* ``oracle_path`` (+ ``oracle_config`` / ``oracle_config_path``): a BYO oracle;
* ``oracle_kind`` (+ ``oracle_sample_path`` / ``oracle_params``): a first-party
  format oracle (``memdiver.oracles``), built here as the builtin
  ``format:<KIND>`` resource -- the only oracle ``emit_template="proven"`` can
  inline into a self-proving plugin;
* ``pcap_path``: the first-party pcap oracle (no ``escalate``: it needs an
  oracle file).

The verdict (``verdict`` / ``verdict_label`` / ``verdict_source``) is the
escalation verdict of ``engine.auto_floor`` -- Recovered / Floor too high /
Absent / Inconclusive. A brute-force hit at the run's floor is ``RECOVERED``
(source ``brute_force``); a miss falls through to the floor-free escalation
when ``escalate`` is on (the default here). ``exit_code`` follows
``memdiver auto-floor``: 0 recovered, 2 absent, 3 inconclusive / no verdict.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory

from ._progress import _emit

#: ``engine.auto_floor`` verdicts -> the label every surface shows.
VERDICT_LABELS = {
    "RECOVERED": "Recovered",
    "FLOOR_WAS_TOO_HIGH": "Floor too high",
    "ABSENT": "Absent",
    "INCONCLUSIVE": "Inconclusive",
}
#: Exit codes of ``memdiver auto-floor`` (``engine.auto_floor``), by verdict.
_EXIT_HIT, _EXIT_ABSENT, _EXIT_INCONCLUSIVE = 0, 2, 3
_HIT_VERDICTS = ("RECOVERED", "FLOOR_WAS_TOO_HIGH")


class _InlineContext:
    """The worker context ``run_pipeline`` expects, over the producer's hooks."""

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
    escalate: bool = True,
    escalate_oracle_budget: Optional[int] = None,
    nsweep_n_values: Optional[Sequence[int]] = None,
    emit: bool = True,
    emit_template: str = "anchor",
    plugin_name: str = "memdiver_plugin",
    hit_index: int = 0,
    variance_threshold: Optional[float] = None,
    min_static_ratio: float = 0.3,
    region_filter: Optional[str] = None,
    force_memory: bool = False,
    mixed_ok: bool = False,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Run the pipeline inline into *output_dir*; the run summary plus its verdict.

    Returns ``{output_dir, artifacts, summary, verified_count, hits, plugin_path,
    emit, verdict, verdict_label, verdict_source, verdict_reason, exit_code}``.
    ``hits`` drop the per-byte neighbourhood variance (it stays in
    ``brute_force/hits.json``). ``on_progress(event, **fields)`` receives the
    web job's event stream; ``is_cancelled()`` true raises ``CapabilityError``
    ``code="cancelled"``. Bad input (fewer than 2 dumps, not exactly one oracle,
    an unknown template) is ``INVALID_INPUT``; a missing file ``NOT_FOUND``.
    """
    from memdiver.app.pipeline.emit_proven import EMIT_TEMPLATES

    if emit_template not in EMIT_TEMPLATES:
        raise _invalid(f"emit_template must be one of {list(EMIT_TEMPLATES)}, "
                       f"not {emit_template!r}")
    sources = _checked_dumps(dump_paths)
    oracle = _resolve_oracle(oracle_path, oracle_config, oracle_config_path, oracle_kind,
                             oracle_sample_path, oracle_params, pcap_path)
    params: Dict[str, Any] = {
        "artifact_dir": str(Path(output_dir).expanduser()),
        "source_paths": sources, "region_filter": region_filter,
        **oracle, "tls_client_random": tls_client_random,
        "pcap_max_records": pcap_max_records, "pcap_max_challenges": pcap_max_challenges,
        "reduce_kwargs": dict(reduce_kwargs or {}),
        "brute_force": {"key_sizes": [int(k) for k in key_sizes], "stride": int(stride),
                        "jobs": int(jobs), "exhaustive": bool(exhaustive),
                        "top_k": int(top_k)},
        "escalate": bool(escalate), "escalate_oracle_budget": escalate_oracle_budget,
        "force_memory": bool(force_memory), "mixed_ok": bool(mixed_ok),
    }
    if nsweep_n_values:
        params["nsweep"] = {"n_values": [int(n) for n in nsweep_n_values],
                            "key_sizes": list(params["brute_force"]["key_sizes"]),
                            "stride": int(stride), "exhaustive": bool(exhaustive)}
    if emit:
        params["emit"] = {"name": plugin_name, "hit_index": int(hit_index),
                          "min_static_ratio": float(min_static_ratio),
                          "variance_threshold": variance_threshold,
                          "template": emit_template}
    result = _run(params, _InlineContext(on_progress, is_cancelled))
    return _payload(params["artifact_dir"], result, escalate=bool(escalate),
                    pcap=bool(pcap_path))


def _invalid(message: str) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT)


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
    """Exactly one oracle source -> the runner's ``oracle_path`` / ``oracle_config`` / ``pcap_path``."""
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
    """The inline mapping wins over the TOML file, as on ``brute_force``."""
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
             pcap: bool) -> Dict[str, Any]:
    import json

    summary = dict(result.get("summary") or {})
    hits_path = summary.get("hits_path")
    hits_doc = json.loads(Path(hits_path).read_text()) if hits_path else {}
    verified = int(hits_doc.get("verified_count", 0))
    hits = [{k: v for k, v in hit.items() if k != "neighborhood_variance"}
            for hit in hits_doc.get("hits", [])]
    verdict = _run_verdict(verified, summary.get("escalation"), escalate=escalate, pcap=pcap)
    return {
        "output_dir": output_dir,
        "artifacts": [dict(a) for a in result.get("artifacts") or []],
        "summary": summary, "verified_count": verified, "hits": hits,
        "plugin_path": summary.get("plugin_path"), "emit": summary.get("emit"),
        **verdict,
    }


def _run_verdict(verified_count: int, escalation: Optional[Mapping[str, Any]], *,
                escalate: bool, pcap: bool) -> Dict[str, Any]:
    """The run's one verdict: a brute-force hit, else the escalation's, else none."""
    if verified_count > 0:
        return _verdict("RECOVERED", "brute_force",
                        f"brute force verified {verified_count} hit(s) at the run's floor")
    if escalation:
        reason = escalation.get("inconclusive_reason") or "floor-free escalation"
        return _verdict(str(escalation.get("verdict")), "escalate", str(reason))
    if pcap:
        why = "no verified hit; escalation needs an oracle file, not a pcap"
    elif not escalate:
        why = "no verified hit; pass escalate for a floor-free verdict"
    else:
        why = "no verified hit and the escalation did not run"
    return {"verdict": None, "verdict_label": None, "verdict_source": None,
            "verdict_reason": why, "exit_code": _EXIT_INCONCLUSIVE}


def _verdict(verdict: str, source: str, reason: str) -> Dict[str, Any]:
    if verdict in _HIT_VERDICTS:
        code = _EXIT_HIT
    elif verdict == "ABSENT":
        code = _EXIT_ABSENT
    else:
        code = _EXIT_INCONCLUSIVE
    return {"verdict": verdict, "verdict_label": VERDICT_LABELS.get(verdict, verdict),
            "verdict_source": source, "verdict_reason": reason, "exit_code": code}
