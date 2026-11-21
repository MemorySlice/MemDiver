"""The ``template="proven"`` branch of the pipeline's ``emit_plugin`` stage.

The default emit (``template="anchor"``) turns a brute-force hit's variance
neighbourhood into an anchor plugin (``tools_pipeline.emit_plugin``). When the
run's oracle is a FIRST-PARTY format oracle (``memdiver.oracles``, armed as the
builtin ``format:<KIND>`` resource), the same verified key can instead go
through :func:`memdiver.app.vol3_synth.synthesize_vol3_plugin`: a plugin that
carries the oracle and proves the key on every dump (its ``Proven`` column).

Any other oracle (a BYO script, a pcap, an entry-point resource) is a NAMED
refusal in the stage result, never a silent fall back to the anchor template:
the caller asked for a proof the oracle cannot supply. A synthesis that refuses
the key (e.g. a high-entropy context) is reported the same way, so a run that
already verified its key is not failed by the optional emit.

The key never reaches disk: the synthesis result keeps its sha256 only, and the
proof file written here drops the plugin source (it is the ``.py`` artifact).
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

TEMPLATE_ANCHOR = "anchor"
TEMPLATE_PROVEN = "proven"
EMIT_TEMPLATES = (TEMPLATE_ANCHOR, TEMPLATE_PROVEN)

#: Refusal code when ``template="proven"`` meets an oracle that is not a
#: first-party format oracle.
REFUSAL_NOT_FORMAT_ORACLE = "pipeline.emit.proven_needs_format_oracle"
#: Refusal code when the synthesis itself refused (its own code rides in ``cause``).
REFUSAL_SYNTHESIS = "pipeline.emit.proven_synthesis_refused"

_STAGE = "emit_plugin"
_SAMPLE_FILE = "oracle_sample.bin"
_UNSTORED_DIAGNOSTIC = "synth.vol3_plugin.plugin_dir_is_temporary"


@dataclass
class ProvenEmitInputs:
    """What the proven branch needs from the run besides the hit."""

    source_paths: Sequence[str]
    oracle_path: Optional[Path]
    oracle_config: Optional[Dict[str, Any]]
    summary: Dict[str, Any] = field(default_factory=dict)


def first_party_format_kind(oracle_path: Optional[Path],
                            oracle_config: Optional[Mapping[str, Any]]) -> Optional[str]:
    """The format KIND when the run's oracle is a first-party format oracle, else ``None``."""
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
    """The ``summary["emit"]`` refusal record a run can know at start, else ``None``.

    ``None`` unless the run asked for ``template="proven"`` with an oracle that is
    not a first-party format oracle. The pipeline records it up front so the
    refusal is reported even when brute-force finds no hit and the emit stage
    never reaches the template; a run that does hit re-derives the same record.
    """
    if not emit_params or emit_params.get("template", TEMPLATE_ANCHOR) != TEMPLATE_PROVEN:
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
) -> Dict[str, Any]:
    """Run the proven branch; returns the ``summary["emit"]`` record.

    ``emit(event, **fields)`` receives the ``stage_start`` / ``progress`` /
    ``stage_end`` bracketing of the ``emit_plugin`` stage. The record carries
    ``files`` (the written ``{role: Path}``) for the caller to register, and is
    ``{"template": "proven", "plugin_path": None, "refusal": {...}}`` on a refusal.
    ``engine.progress.Cancelled`` propagates for the caller to translate.
    """
    emit("stage_start", stage=_STAGE, pct=0.0, msg=f"template={TEMPLATE_PROVEN}")
    kind = first_party_format_kind(inputs.oracle_path, inputs.oracle_config)
    if kind is None:
        return _refused(emit, not_format_oracle_refusal())
    output_dir.mkdir(parents=True, exist_ok=True)
    name = str(emit_params.get("name", "memdiver_plugin"))
    result = _synthesize(hit, name, kind, inputs, emit, is_cancelled, output_dir)
    if "refusal" in result:
        return _refused(emit, result["refusal"])
    return _finish(result["synth"], name, kind, emit, output_dir)


def _synthesize(hit: Mapping[str, Any], name: str, kind: str, inputs: ProvenEmitInputs,
                emit: Callable[..., None], is_cancelled: Callable[[], bool],
                output_dir: Path) -> Dict[str, Any]:
    from memdiver.app.vol3_synth import synthesize_vol3_plugin
    from memdiver.core.service_errors import CapabilityError

    config = dict(inputs.oracle_config or {})

    def progress(fraction: float, message: str) -> None:
        emit("progress", stage=_STAGE, pct=fraction, msg=message)

    try:
        synth = synthesize_vol3_plugin(
            dump_paths=list(inputs.source_paths), name=name,
            hit={"key_hex": str(hit["key_hex"])}, oracle_kind=kind,
            oracle_sample_path=_sample_path(config, output_dir),
            oracle_params=config.get("params") or None,
            is_cancelled=is_cancelled, on_progress=progress)
    except CapabilityError as exc:
        return {"refusal": refusal(
            REFUSAL_SYNTHESIS, f"the proven plugin could not be synthesized: {exc}",
            cause=getattr(exc, "code", None))}
    return {"synth": synth}


def _sample_path(config: Mapping[str, Any], output_dir: Path) -> Optional[str]:
    """The oracle evidence as a file the synthesis can read (the armed bytes win)."""
    from memdiver.engine.resources.format_oracle import decode_sample_b64

    if config.get("sample_b64"):
        path = output_dir / _SAMPLE_FILE
        path.write_bytes(decode_sample_b64(config["sample_b64"]))
        return str(path)
    sample_path = config.get("sample_path")
    return str(sample_path) if sample_path else None


def _finish(synth: Dict[str, Any], name: str, kind: str, emit: Callable[..., None],
            output_dir: Path) -> Dict[str, Any]:
    """Move the plugin out of the synthesis' temporary dir into the run's artifacts."""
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
    """The synthesis result minus the plugin source, re-pointed at the run's artifact dir."""
    kept = {k: v for k, v in synth.items() if k not in ("source", "export_files")}
    kept["diagnostics"] = [d for d in kept.get("diagnostics", [])
                           if d.get("code") != _UNSTORED_DIAGNOSTIC]
    return json.loads(json.dumps(kept, default=str).replace(temp_dir, new_dir))


def _refused(emit: Callable[..., None], reason: Dict[str, Any]) -> Dict[str, Any]:
    emit("stage_end", stage=_STAGE, pct=1.0, msg=reason["message"],
         extra={"skipped": True, "template": TEMPLATE_PROVEN, "refusal": reason})
    return {"template": TEMPLATE_PROVEN, "plugin_path": None, "refusal": reason, "files": {}}
