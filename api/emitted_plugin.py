"""The Volatility 3 plugin a pipeline run emitted, resolved from its task id.

The emit stage writes ``emit_plugin/<name>.py`` and, for the proven template,
``<name>_proof.json`` into the run's task directory and registers the plugin as
the ``vol3_plugin`` artifact. This module finds that file through the artifact
store's validated resolver (traversal and symlink guarded, inside the store
root), so a client names a RUN, never a directory: ``GET
/api/pipeline/runs/{id}/emitted-plugin`` describes it and ``POST /api/vol3/exec``
with ``task_id`` runs it under stock ``vol``.
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from fastapi import HTTPException

from memdiver.api.services.artifact_store import ArtifactStoreError

PLUGIN_ARTIFACT = "vol3_plugin"
#: The one plugin argument a proof's per-dump command carries over.
ORACLE_SAMPLE_FLAG = "--oracle-sample"


def _plugin_relpath(manager: Any, task_id: str) -> str:
    """The registered relpath of the run's plugin, or HTTP 404."""
    record = manager.get(task_id)
    if record is None or record.kind != "pipeline":
        raise HTTPException(status_code=404, detail=f"unknown pipeline run: {task_id}")
    spec = next((a for a in record.artifacts if a.name == PLUGIN_ARTIFACT), None)
    if spec is None:
        raise HTTPException(status_code=404, detail="this run emitted no Volatility 3 plugin")
    return spec.relpath


def emitted_plugin_file(manager: Any, task_id: str) -> Path:
    """The run's emitted plugin source, or HTTP 404 when the run has none."""
    relpath = _plugin_relpath(manager, task_id)
    try:
        return manager.artifact_store._resolve(task_id, relpath, require_file=True)
    except ArtifactStoreError as exc:
        raise HTTPException(status_code=404, detail="emitted plugin file missing") from exc


def read_proof(manager: Any, task_id: str) -> Dict[str, Any]:
    """The plugin's ``<name>_proof.json`` through the same guarded resolver, else ``{}``.

    A proof that is missing, unreadable, symlinked or resolves outside the task
    store is treated as absent: the plugin is then described without a proof.
    """
    relpath = PurePosixPath(_plugin_relpath(manager, task_id))
    proof_rel = str(relpath.with_name(f"{relpath.stem}_proof.json"))
    try:
        proof = manager.artifact_store._resolve(task_id, proof_rel, require_file=True)
        return json.loads(proof.read_text())
    except (ArtifactStoreError, OSError, ValueError):
        return {}


def _oracle_sample_args(args: Sequence[Any]) -> List[str]:
    """Only the ``--oracle-sample <path>`` pair of a proof's per-dump command."""
    items = [str(a) for a in args]
    for i, item in enumerate(items[:-1]):
        if item == ORACLE_SAMPLE_FLAG:
            return [ORACLE_SAMPLE_FLAG, items[i + 1]]
    return []


def _dump_rows(source_paths: Sequence[str], verdicts: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    by_path = {str(v.get("dump_path")): v for v in verdicts if isinstance(v, Mapping)}
    rows = []
    for index, path in enumerate(source_paths):
        verdict = by_path.get(str(path), {})
        hits = verdict.get("proven_hits")
        rows.append({
            "index": index,
            "path": str(path),
            "name": Path(str(path)).name,
            "proven": verdict.get("proven"),
            "proven_hits": len(hits) if isinstance(hits, list) else None,
            "args": _oracle_sample_args((verdict.get("exec") or {}).get("args") or []),
        })
    return rows


def describe_emitted_plugin(task_id: str, plugin_file: Path, source_paths: Sequence[str],
                            proof: Mapping[str, Any]) -> Dict[str, Any]:
    """The plugin's folder, vol name, proof and one runnable entry per run dump."""
    class_name = (proof.get("recipe") or {}).get("class_name")
    self_test = proof.get("self_test") or {}
    return {
        "task_id": task_id,
        "plugin_dir": str(plugin_file.parent),
        "plugin_file": str(plugin_file),
        "plugin_name": f"{plugin_file.stem}.{class_name}" if class_name else plugin_file.stem,
        "proven": proof.get("proven"),
        "proven_hits": proof.get("proven_hits"),
        "oracle_kind": (proof.get("oracle") or {}).get("kind"),
        "self_test": {key: self_test.get(key) for key in ("rows", "proven", "error")} if self_test else None,
        "dumps": _dump_rows(source_paths, proof.get("verdicts") or []),
    }


def emitted_plugin_for_run(manager: Any, task_id: str) -> Dict[str, Any]:
    """Resolve and describe a run's emitted plugin (HTTP 404 when there is none)."""
    plugin_file = emitted_plugin_file(manager, task_id)
    source_paths = list(manager.get(task_id).params.get("source_paths") or [])
    return describe_emitted_plugin(task_id, plugin_file, source_paths, read_proof(manager, task_id))


def _refuse(code: str, message: str) -> HTTPException:
    return HTTPException(status_code=400, detail={"error": message, "code": code})


def run_dump_or_400(info: Mapping[str, Any], image_path: str) -> Path:
    """The run's own dump that *image_path* names, resolved once; 400 for any other image."""
    wanted = Path(image_path).expanduser().resolve()
    for dump in info["dumps"]:
        resolved = Path(dump["path"]).expanduser().resolve()
        if resolved == wanted:
            return resolved
    raise _refuse("vol3.exec.task_image", "image_path is not a dump of this run")


def run_plan_for_task(manager: Any, task_id: str, plugin: str, image_path: str,
                      client_plugin_dirs: Sequence[str]) -> Tuple[List[str], Path]:
    """``task_id`` means "run THIS run's plugin": its folder on ``-p``, one of its dumps.

    Refuse a different plugin name, client ``plugin_dirs`` and a foreign image.
    Returns the ``-p`` list and the dump path, resolved once.
    """
    info = emitted_plugin_for_run(manager, task_id)
    if plugin != info["plugin_name"]:
        raise _refuse("vol3.exec.task_plugin", f"task {task_id} emitted {info['plugin_name']}, not {plugin}")
    if client_plugin_dirs:
        raise _refuse("vol3.exec.task_plugin_dirs",
                      "plugin_dirs cannot be combined with task_id: the run's plugin folder is used")
    return [str(info["plugin_dir"])], run_dump_or_400(info, image_path)
