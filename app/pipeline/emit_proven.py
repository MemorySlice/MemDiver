"""Generate a plugin that can verify a finding with a first-party format oracle.

The proven template requires a built-in format oracle. It hands the
synthesizer ``vol3 synthesize`` uses one key per capture: the reference
dump's verified key, and each other dump's own key, located by the
reference key's anchor and proven by the run's format oracle with that
dump's sample, else from its memory alone (``app.pipeline.emit_peers``).
The record names the proof each dump's key got. If the oracle is
unsupported, fewer than two captures have a key, or the synthesis
refuses, record the named refusal. The ``auto`` template (the default)
then falls back to the anchor plugin with ``pipeline.emit.anchor_fallback``.
Keep the generated source as its own artifact. The proof report
summarizes the plugin's own self-test on the source captures; the plugin
is ``proven`` only when that self-test proves it on every one.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

TEMPLATE_AUTO = "auto"
TEMPLATE_ANCHOR = "anchor"
TEMPLATE_PROVEN = "proven"
#: ``auto`` (the default): proven when the run's oracle and keys allow it, else the
#: anchor plugin with a coded fallback; ``anchor``: always the oracle-less anchor plugin;
#: ``proven``: the proven plugin or a named refusal, never an anchor.
EMIT_TEMPLATES = (TEMPLATE_AUTO, TEMPLATE_ANCHOR, TEMPLATE_PROVEN)
DEFAULT_TEMPLATE = TEMPLATE_AUTO

#: Refusal code when ``template="proven"`` meets an oracle that is not a
#: first-party format oracle.
REFUSAL_NOT_FORMAT_ORACLE = "pipeline.emit.proven_needs_format_oracle"
#: Refusal code when the synthesis itself refused (its own code rides in ``cause``).
REFUSAL_SYNTHESIS = "pipeline.emit.proven_synthesis_refused"
#: Refusal code when fewer than two captures have a key of their own.
REFUSAL_SINGLE_CAPTURE = "pipeline.emit.proven_single_capture"
#: ``auto``: the proven path raised an unexpected error (its type in ``error_type``);
#: ``template="proven"`` lets that error propagate instead.
REFUSAL_PROVEN_FAILED = "pipeline.emit.proven_failed"
#: ``auto``: the proven plugin was refused and the anchor plugin was emitted instead.
FALLBACK_ANCHOR = "pipeline.emit.anchor_fallback"
#: A proven-template plugin whose own self-test did not prove it on every capture.
SELF_TEST_UNPROVEN = "pipeline.emit.self_test_unproven"

_STAGE = "emit_plugin"
_SAMPLE_FILE = "oracle_sample.bin"
_UNSTORED_DIAGNOSTIC = "synth.vol3_plugin.plugin_dir_is_temporary"
_FAILURE_DETAIL_MAX = 400

logger = logging.getLogger(__name__)


@dataclass
class ProvenEmitInputs:
    """Hold the input captures, oracle configuration, and run summary."""

    source_paths: Sequence[str]
    oracle_path: Optional[Path]
    oracle_config: Optional[Dict[str, Any]]
    summary: Dict[str, Any] = field(default_factory=dict)
    #: One oracle sample per source (``None``: that dump has none); empty = only the
    #: reference's, from ``oracle_config``.
    oracle_samples: Sequence[Optional[str]] = ()
    #: ``open_dump`` key material for an encrypted run's captures (``None``: plaintext).
    key_material: Optional[Dict[str, Any]] = None


def first_party_format_kind(oracle_path: Optional[Path],
                            oracle_config: Optional[Mapping[str, Any]]) -> Optional[str]:
    """Return the built-in format kind for a first-party oracle configuration."""
    if oracle_path is None:
        return None
    from memdiver.engine.resources.builtin_oracle import (
        BUILTIN_ORACLE_PATH,
        is_first_party_resource_type,
    )
    from memdiver.engine.resources.format_oracle import kind_of

    if Path(oracle_path).expanduser().resolve() != Path(BUILTIN_ORACLE_PATH).resolve():
        return None
    resource_type = (oracle_config or {}).get("resource_type")
    kind = kind_of(resource_type) if isinstance(resource_type, str) else None
    if kind is None or not is_first_party_resource_type(resource_type):
        return None
    return kind


def refusal(code: str, message: str, **details: Any) -> Dict[str, Any]:
    """A named refusal as it appears in the stage result and the run summary."""
    return {"code": code, "message": message, **details}


def not_format_oracle_refusal() -> Dict[str, Any]:
    """The named refusal for ``template="proven"`` with a non-format oracle."""
    return refusal(
        REFUSAL_NOT_FORMAT_ORACLE,
        "template='proven' needs a first-party format oracle (memdiver.oracles, "
        "armed as format:<KIND>); this run's oracle cannot prove a key inside a "
        "plugin. Use template='anchor' or arm a format oracle.")


def proven_template_precheck(emit_params: Optional[Mapping[str, Any]],
                             oracle_path: Optional[Path],
                             oracle_config: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """Return an emit refusal for an unsupported proven-template oracle.

    This check can record the refusal before the run searches for a hit.
    Return ``None`` for other templates or a supported format oracle.
    """
    if not emit_params or emit_params.get("template", DEFAULT_TEMPLATE) != TEMPLATE_PROVEN:
        return None
    if first_party_format_kind(oracle_path, oracle_config) is not None:
        return None
    return {"template": TEMPLATE_PROVEN, "plugin_path": None,
            "refusal": not_format_oracle_refusal()}


def emit_proven_plugin(
    hit: Mapping[str, Any],
    emit_params: Mapping[str, Any],
    inputs: ProvenEmitInputs,
    *,
    emit: Callable[..., None],
    is_cancelled: Callable[[], bool],
    output_dir: Path,
    final: bool = True,
) -> Dict[str, Any]:
    """Run the proven template and return the emit-stage record.

    Send progress through *emit*. On success, return the written files
    for artifact registration. On refusal, include a reason and an empty
    file list. Let cancellation propagate to the caller.

    *final* (``template="proven"``): a refusal ends the stage and an
    unexpected error propagates. Not final (``auto``, an anchor plugin
    follows): a refusal is a progress event, and an unexpected error is
    the named refusal :data:`REFUSAL_PROVEN_FAILED`.
    """
    emit("stage_start", stage=_STAGE, pct=0.0, msg=f"template={TEMPLATE_PROVEN}")
    try:
        return _emit_proven(hit, emit_params, inputs, emit=emit, is_cancelled=is_cancelled,
                            output_dir=output_dir, final=final)
    except Exception as exc:  # noqa: BLE001 - auto falls back on any non-cancel failure
        if final or _is_cancellation(exc, is_cancelled):
            raise
        logger.warning("the proven plugin failed (%s); falling back to the anchor plugin",
                       type(exc).__name__, exc_info=True)
        return _refused(emit, proven_failed_refusal(exc, str(hit.get("key_hex") or "")),
                        final=False)


def _emit_proven(hit: Mapping[str, Any], emit_params: Mapping[str, Any],
                 inputs: ProvenEmitInputs, *, emit: Callable[..., None],
                 is_cancelled: Callable[[], bool], output_dir: Path,
                 final: bool) -> Dict[str, Any]:
    kind = first_party_format_kind(inputs.oracle_path, inputs.oracle_config)
    if kind is None:
        return _refused(emit, not_format_oracle_refusal(), final=final)
    output_dir.mkdir(parents=True, exist_ok=True)
    name = str(emit_params.get("name", "memdiver_plugin"))
    config = dict(inputs.oracle_config or {})
    keys = _dump_keys(hit, kind, config, inputs, output_dir, is_cancelled)
    usable = [k for k in keys if k.key is not None]
    if len(usable) < 2:
        return _refused(emit, single_capture_refusal(keys), keys, final=final)
    result = _synthesize(usable, name, kind, config, emit, is_cancelled, inputs.key_material)
    if "refusal" in result:
        return _refused(emit, result["refusal"], keys, final=final)
    return _finish(result["synth"], name, kind, emit, output_dir, keys)


def _is_cancellation(exc: BaseException, is_cancelled: Callable[[], bool]) -> bool:
    """Whether *exc* is (or happened under) a cooperative cancel, never a fallback."""
    from memdiver.engine.progress import Cancelled
    if isinstance(exc, Cancelled) or getattr(exc, "code", None) == "cancelled":
        return True
    try:
        return bool(is_cancelled())
    except Exception:  # noqa: BLE001 - a broken probe must not mask the original error
        return False


def proven_failed_refusal(exc: BaseException, key_hex: str = "") -> Dict[str, Any]:
    """The named refusal for an unexpected error in the proven path (``auto`` only).

    The message names the error type and text, with the run's key hex redacted.
    """
    detail = f"{type(exc).__name__}: {exc}"
    if key_hex:
        detail = re.sub(re.escape(key_hex), "<key>", detail, flags=re.IGNORECASE)
    return refusal(REFUSAL_PROVEN_FAILED,
                   f"the proven plugin failed: {detail[:_FAILURE_DETAIL_MAX]}",
                   error_type=type(exc).__name__)


def single_capture_refusal(keys: Sequence[Any]) -> Dict[str, Any]:
    """The named refusal for a run where fewer than two captures have a key."""
    why = "; ".join(f"{Path(k.dump_path).name}: {k.detail}" for k in keys if k.key is None)
    return refusal(
        REFUSAL_SINGLE_CAPTURE,
        "the proven plugin needs a proven key in >= 2 captures (a constant beside the key "
        "survives, a secret of one session is wildcarded); only "
        f"{sum(1 for k in keys if k.key is not None)} has one" + (f" ({why})" if why else "")
        + ". Give the other dumps their own oracle sample, or add captures.")


def _dump_keys(hit: Mapping[str, Any], kind: str, config: Mapping[str, Any],
               inputs: ProvenEmitInputs, output_dir: Path,
               is_cancelled: Callable[[], bool]) -> List[Any]:
    """Every source's key and its proof (``app.pipeline.emit_peers``)."""
    from memdiver.app.pipeline import emit_peers

    samples = list(inputs.oracle_samples or ())
    reference = _sample_path(config, output_dir) or (samples[0] if samples else None)
    samples = [reference] + [samples[i] if i < len(samples) else None
                             for i in range(1, len(inputs.source_paths))]
    return emit_peers.dump_keys(bytes.fromhex(str(hit["key_hex"])), list(inputs.source_paths),
                                kind=kind, params=config.get("params") or None,
                                samples=samples, is_cancelled=is_cancelled,
                                key_material=inputs.key_material)


def _synth_arguments(keys: Sequence[Any], kind: str,
                     params: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """``synthesize_vol3_plugin``'s key + oracle arguments for *keys* (one per capture).

    Every key proven by the format oracle (each capture has its sample): one key per
    dump with one sample per dump, exactly the ``vol3 synthesize`` call. A key proven
    from memory alone: one labelled key whose oracles are the format oracle (the
    reference's sample) and that memory-only chain, so the plugin can prove a session
    that has no sample, as the pipeline did.
    """
    from memdiver.app.pipeline.emit_peers import PROOF_DERIVED
    hexes = [k.key.hex() for k in keys]
    chains = list(dict.fromkeys(k.chain for k in keys if k.proof == PROOF_DERIVED and k.chain))
    if not chains:
        return {"key_hex": hexes, "oracle_kind": kind, "oracle_params": params or None,
                "oracle_sample_path": [k.sample_path for k in keys]}
    oracles = [{"kind": kind, "params": dict(params or {}), "sample_path": keys[0].sample_path}]
    oracles += [{"kind": "derived-state", "params": {"chain": c}} for c in chains]
    return {"keys": [{"label": "key", "key_hex": hexes, "oracles": oracles}]}


def _synthesize(keys: Sequence[Any], name: str, kind: str, config: Mapping[str, Any],
                emit: Callable[..., None], is_cancelled: Callable[[], bool],
                key_material: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    from memdiver.app.vol3_synth import synthesize_vol3_plugin
    from memdiver.core.service_errors import CapabilityError

    def progress(fraction: float, message: str) -> None:
        emit("progress", stage=_STAGE, pct=fraction, msg=message)

    try:
        synth = synthesize_vol3_plugin(
            dump_paths=[k.dump_path for k in keys], name=name,
            is_cancelled=is_cancelled, on_progress=progress,
            key_material=dict(key_material) if key_material else None,
            **_synth_arguments(keys, kind, config.get("params") or None))
    except CapabilityError as exc:
        return {"refusal": refusal(
            REFUSAL_SYNTHESIS, f"the proven plugin could not be synthesized: {exc}",
            cause=getattr(exc, "code", None))}
    return {"synth": synth}


def _sample_path(config: Mapping[str, Any], output_dir: Path) -> Optional[str]:
    """Use the configured inline sample or its file path.

    Write an inline sample to the output directory for synthesis.
    """
    from memdiver.engine.resources.format_oracle import decode_sample_b64

    if config.get("sample_b64"):
        path = output_dir / _SAMPLE_FILE
        path.write_bytes(decode_sample_b64(config["sample_b64"]))
        return str(path)
    sample_path = config.get("sample_path")
    return str(sample_path) if sample_path else None


def _finish(synth: Dict[str, Any], name: str, kind: str, emit: Callable[..., None],
            output_dir: Path, keys: Sequence[Any] = ()) -> Dict[str, Any]:
    """Copy the synthesis outputs to the artifact directory and write the proof report."""
    temp_dir = str(synth["plugin_dir"])
    files = _adopt_files(synth.get("export_files") or [], output_dir)
    shutil.rmtree(temp_dir, ignore_errors=True)
    proof = _proof_record(synth, temp_dir, str(output_dir))
    proof_path = output_dir / f"{name}_proof.json"
    proof_path.write_text(json.dumps(proof, indent=2, sort_keys=True))
    files["proof"] = proof_path
    plugin_path = files.get("plugin")
    record = {
        "template": TEMPLATE_PROVEN, "oracle_kind": kind,
        "plugin_path": str(plugin_path) if plugin_path else None,
        "proven": bool(proof["proven"]), "proven_hits": int(proof["proven_hits"]),
        # ``proven`` is the synthesis' all-targets verdict: in a differential run
        # each dump holds its own session key and the oracle evidence belongs to
        # one capture, so the dumps it proved on are named separately.
        "targets": [v.get("name") for v in proof["verdicts"]],
        "proven_targets": [v.get("name") for v in proof["verdicts"] if v.get("proven")],
        "vol_command": proof["vol_command"], "diagnostics": proof["diagnostics"],
        "keys": [k.to_live_dict() for k in keys],
    }
    emit("stage_end", stage=_STAGE, pct=1.0,
         msg=(f"proven on {len(record['proven_targets'])}/{len(record['targets'])} "
              f"target(s), {record['proven_hits']} proven hit(s)"),
         extra={k: v for k, v in record.items() if k != "diagnostics"})
    return {**record, "files": files}


def _adopt_files(export_files: List[str], output_dir: Path) -> Dict[str, Path]:
    roles = {".py": "plugin", ".json": "recipe", ".yar": "yara"}
    files: Dict[str, Path] = {}
    for source in map(Path, export_files):
        if not source.is_file():
            continue
        target = output_dir / source.name
        shutil.copyfile(source, target)
        files[roles.get(source.suffix, source.suffix)] = target
    return files


def _proof_record(synth: Dict[str, Any], temp_dir: str, new_dir: str) -> Dict[str, Any]:
    """Build the proof record with updated paths and without inline plugin source."""
    kept = {k: v for k, v in synth.items() if k not in ("source", "export_files")}
    kept["diagnostics"] = [d for d in kept.get("diagnostics", [])
                           if d.get("code") != _UNSTORED_DIAGNOSTIC]
    return json.loads(json.dumps(kept, default=str).replace(temp_dir, new_dir))


def _refused(emit: Callable[..., None], reason: Dict[str, Any],
             keys: Sequence[Any] = (), *, final: bool = True) -> Dict[str, Any]:
    """Record *reason*. Final: a terminal skipped ``stage_end``. Not final (``auto``): a
    progress event, since the anchor plugin's own stage events follow."""
    if final:
        emit("stage_end", stage=_STAGE, pct=1.0, msg=reason["message"],
             extra={"skipped": True, "template": TEMPLATE_PROVEN, "refusal": reason})
    else:
        emit("progress", stage=_STAGE, pct=0.5,
             msg=f"proven plugin refused ({reason['message']}); falling back to the anchor plugin",
             extra={"template": TEMPLATE_PROVEN, "refusal": reason})
    record = {"template": TEMPLATE_PROVEN, "plugin_path": None, "refusal": reason, "files": {}}
    if keys:
        record["keys"] = [k.to_live_dict() for k in keys]
    return record


def anchor_fallback(proven_record: Mapping[str, Any]) -> Dict[str, Any]:
    """``auto``: the fallback the anchor plugin was emitted under (the proven refusal as
    its cause). Severity ``info`` when the run's oracle cannot be embedded at all."""
    reason = proven_record["refusal"]
    return {"code": FALLBACK_ANCHOR,
            "severity": "info" if reason["code"] == REFUSAL_NOT_FORMAT_ORACLE else "warning",
            "cause": reason["code"], "cause_detail": reason.get("cause"),
            "message": "emitted the anchor plugin (no oracle inside) instead of a proven "
                       "one: " + reason["message"]}


def emit_warnings(record: Optional[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """The run warnings of a ``summary["emit"]`` record: a ``warning``-severity fallback,
    a refusal, or a proven-template plugin its own self-test did not prove everywhere.

    An ``info`` fallback (the run's oracle cannot be embedded: every BYO / pcap run) stays
    in the record only, and an unusable oracle's refusal is the verdict's own reason.
    """
    from memdiver.app.pipeline.oracle_gate import REFUSAL_ORACLE_UNHEALTHY
    if not record:
        return []
    if record.get("fallback"):
        fallback = record["fallback"]
        return [dict(fallback)] if fallback.get("severity") == "warning" else []
    if record.get("refusal"):
        reason = record["refusal"]
        if reason["code"] == REFUSAL_ORACLE_UNHEALTHY:
            return []
        return [{"code": reason["code"], "severity": "warning", "message": reason["message"],
                 "cause": reason.get("cause")}]
    if record.get("template") == TEMPLATE_PROVEN and record.get("proven") is False:
        targets = record.get("targets") or []
        done = record.get("proven_targets") or []
        return [{"code": SELF_TEST_UNPROVEN, "severity": "warning",
                 "message": f"the plugin's own self-test proved it on {len(done)} of "
                            f"{len(targets)} capture(s) ({', '.join(map(str, done)) or 'none'})"}]
    return []
