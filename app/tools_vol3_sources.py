"""Manage case sources for Volatility 3 plugins.

Pass a stored source name and case directory to describe, check, or run a
plugin. These services also accept source text directly. The runner logs the
source hash in either case. Running a plugin executes its Python source.
"""

from __future__ import annotations

from datetime import datetime, timezone
from threading import RLock
from pathlib import Path
from typing import Any, Dict, List, Optional

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import ServiceResult


def _store(case_dir: str) -> Any:
    from memdiver.analysis.plugin_store import PluginStore
    from memdiver.app.tools_case import _open
    return PluginStore(_open(case_dir).dir)


def _resolve_source(source: Optional[str], source_name: Optional[str],
                   case_dir: Optional[str], expected_sha256: Optional[str] = None) -> Optional[str]:
    """Return explicit plugin source or read source from the named case entry."""
    if not source_name:
        if expected_sha256:
            raise CapabilityError("expected source hash requires a stored source",
                                  category=ErrorCategory.INVALID_INPUT, code="vol3.source_name_required")
        return source
    if source:
        raise CapabilityError("give source or source_name, not both",
                              category=ErrorCategory.INVALID_INPUT, code="vol3.source_ambiguous")
    if not case_dir:
        raise CapabilityError("source_name needs case_dir (the case that stores it)",
                              category=ErrorCategory.INVALID_INPUT,
                              code="vol3.source_case_required")
    # Same lookup as the listing / get: a user source first, else a synthesized plugin.
    resolved = str(vol3_source_get_result(case_dir, source_name).payload["source"])
    if expected_sha256:
        from memdiver.analysis.plugin_store import sha256_text
        if sha256_text(resolved) != expected_sha256:
            raise CapabilityError("Stored plugin changed. Refresh the catalog and select it again.",
                                  category=ErrorCategory.INVALID_INPUT, code="vol3.source_changed")
    return resolved


#: The case layout of synthesized plugins, defined ONCE here (this module is light, so
#: ``app.tools_pipeline`` re-exports them as ``SYNTH_STORE_DIR`` / ``SYNTH_HISTORY_DIR``
#: and ``app.tools_vol3_dev`` refuses the history directory as ``vol -p``). Replaced
#: versions live in the sibling history directory and are never listed or passed to
#: ``vol -p``: vol imports every ``.py`` beneath a ``-p`` directory.
SYNTHESIZED_DIR = "vol3/plugins"
SYNTHESIZED_HISTORY_DIR = "vol3/history"
ORIGIN_USER = "user"
ORIGIN_SYNTHESIZED = "synthesized"
RECIPE_SUFFIX = ".recipe.json"
_SOURCE_MUTATION_LOCK = RLock()


def _iso_mtime(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat()


def _synthesized_entry(path: Path) -> Dict[str, Any]:
    """Return metadata for a synthesized plugin, including recipe details when present."""
    from memdiver.analysis.plugin_store import read_json_dict, sha256_text
    source = path.read_text(encoding="utf-8")
    recipe_path = path.with_name(path.stem + RECIPE_SUFFIX)
    recipe = read_json_dict(recipe_path) or {}
    oracle = recipe.get("oracle") if isinstance(recipe.get("oracle"), dict) else {}
    source_hash = sha256_text(source)
    proof_path = path.with_name(path.stem + ".proof.json")
    proof = {} if proof_path.is_symlink() else (read_json_dict(proof_path) or {})
    artifacts = proof.get("artifacts")
    if not isinstance(artifacts, dict) or artifacts.get("source") != source_hash:
        proof = {}
    stamp = _iso_mtime(path)
    return {"name": path.stem, "sha256": source_hash, "size": len(source.encode("utf-8")),
            "created": stamp, "updated": stamp, "version": proof.get("version"), "path": str(path),
            "proof": proof or None,
            "origin": ORIGIN_SYNTHESIZED, "kind": ORIGIN_SYNTHESIZED,
            "description": recipe.get("description") or None,
            "oracle_kind": oracle.get("kind") or None,
            "recipe_path": str(recipe_path) if recipe else None}


def _synthesized_dir(case_dir: str) -> Optional[Path]:
    from memdiver.analysis.plugin_store import safe_directory
    from memdiver.app.tools_case import _open
    directory = safe_directory(_open(case_dir).dir, SYNTHESIZED_DIR, create=False)
    return directory if directory.is_dir() else None


def _synthesized_paths(case_dir: str) -> List[Path]:
    """List synthesized Python files with valid names in path order. Skip symlinks."""
    from memdiver.analysis.plugin_store import NAME_PATTERN
    directory = _synthesized_dir(case_dir)
    if directory is None:
        return []
    return [p for p in sorted(directory.glob("*.py"))
            if NAME_PATTERN.match(p.stem) and not p.is_symlink()]


def _synthesized_plugin_dir(case_dir: str) -> Optional[str]:
    """The ``vol -p`` directory of synthesized plugins, or ``None`` when there is none.

    Only ``<case>/vol3/plugins``: never ``<case>/vol3/history``, whose archived
    versions vol would import as extra plugins.
    """
    directory = _synthesized_dir(case_dir)
    return str(directory) if directory is not None else None


def vol3_source_list_result(case_dir: str) -> "ServiceResult":
    """List metadata for user sources and synthesized plugins in the case.

    Synthesized entries can include a description, oracle kind, and recipe
    path. If the names match, the list includes both origins.
    """
    sources = [{**s, "origin": ORIGIN_USER} for s in _store(case_dir).list()]
    sources += [_synthesized_entry(p) for p in _synthesized_paths(case_dir)]
    return ServiceResult.ok({"case_dir": str(case_dir), "sources": sources,
                             "count": len(sources)})


def vol3_source_get_result(case_dir: str, name: str,
                           origin: Optional[str] = None) -> "ServiceResult":
    """Return the source text and metadata of a named case plugin.

    Set *origin* to ``"user"`` or ``"synthesized"`` to select the source.
    If omitted, prefer a user source and fall back to a synthesized plugin.
    """
    if origin not in (None, ORIGIN_USER, ORIGIN_SYNTHESIZED):
        raise CapabilityError(f"origin must be {ORIGIN_USER!r} or {ORIGIN_SYNTHESIZED!r}",
                              category=ErrorCategory.INVALID_INPUT, code="vol3.source_origin")
    if origin != ORIGIN_SYNTHESIZED:
        try:
            return ServiceResult.ok({**_store(case_dir).get(name), "origin": ORIGIN_USER})
        except CapabilityError as exc:
            if exc.code != "plugin.not_found" or origin == ORIGIN_USER:
                raise
            not_found = exc
    match = [p for p in _synthesized_paths(case_dir) if p.stem == name]
    if not match:
        if origin is None:
            raise not_found
        raise CapabilityError(f"no synthesized plugin {name!r}", category=ErrorCategory.NOT_FOUND,
                              code="plugin.not_found")
    return ServiceResult.ok({**_synthesized_entry(match[0]),
                             "source": match[0].read_text(encoding="utf-8")})


def vol3_source_put_result(case_dir: str, name: str, source: str,
                           view_path: Optional[str] = None) -> "ServiceResult":
    """Store a user plugin source and return its check result.

    Save the source before checking it. If the plugin cannot load, the
    response reports the failure under ``check`` and keeps the saved source.
    """
    from memdiver.app.tools_vol3_dev import vol3_check_result
    stored = _store(case_dir).put(name, source)
    check: Dict[str, Any] = vol3_check_result(source, view_path).payload
    return ServiceResult.ok({"stored": stored, "check": check})


def register_reviewed_source(case_dir: str, task_id: str, payload: dict, expected_sha256: str | None,
                             expected_version: int | None = None) -> dict:
    """Register a synthesized plugin with oracle-confirmed proof.

    A replacement requires the current source hash and version. The
    catalog preserves the previous version in its history.
    """
    import json

    from memdiver.analysis.plugin_store import (
        FILE_MODE, read_json_dict, safe_directory, safe_file, sha256_text, validate_name,
    )
    from memdiver.app.tools_case import _open
    from memdiver.app.vol3_synth import _synth_store
    from memdiver.architect.vol3_recipe import PluginRecipe
    from memdiver.core.artifact_util import atomic_write_text
    from memdiver.core.service_errors import invalid_input

    verdicts = payload.get("verdicts") or []
    if not payload.get("proven") or not verdicts or not all(
        verdict.get("proven") and verdict.get("proven_hits") for verdict in verdicts
    ):
        raise invalid_input("Registration requires oracle-confirmed proof", "plugin.proof_required")
    recipe = PluginRecipe.from_dict(payload["recipe"])
    case = _open(case_dir).dir
    with _SOURCE_MUTATION_LOCK:
        directory = safe_directory(case, SYNTHESIZED_DIR, create=True)
        name = validate_name(recipe.name)
        path = safe_file(directory, f"{name}.py")
        previous = _synthesized_entry(path) if path.is_file() else None
        if previous and (previous["sha256"], previous["version"]) != (expected_sha256, expected_version):
            raise invalid_input("Confirm replacement of the current catalog version", "plugin.replacement_required")
        if expected_sha256 and not previous:
            raise invalid_input("The catalog version has changed", "plugin.version_changed")
        history = safe_directory(case, SYNTHESIZED_HISTORY_DIR, create=True)
        versions = [previous.get("version") or 0] if previous else [0]
        for entry in history.glob(f"{name}-*.proof.json"):
            if entry.is_symlink():
                continue
            archived = read_json_dict(entry) or {}
            if isinstance(archived.get("version"), int):
                versions.append(archived["version"])
        stored = _synth_store(str(case), recipe, payload["source"], payload.get("review_yara"))
        receipt = {
            "source_run": task_id,
            "source_hunt": payload.get("source_hunt_id"),
            "version": max(versions) + 1,
            "artifacts": {"source": stored["sha256"],
                          "recipe": sha256_text(Path(stored["recipe_path"]).read_text(encoding="utf-8"))},
            "negative_control": ({"name": payload["negative_control"]["name"], "passed": True}
                                 if payload.get("negative_control") else None),
            "proof": [{"name": verdict["name"], "confirmed_count": len(verdict["proven_hits"]),
                       "held_out": bool(verdict.get("held_out"))} for verdict in verdicts],
        }
        if stored["yara_path"]:
            receipt["artifacts"]["yara"] = sha256_text(Path(stored["yara_path"]).read_text(encoding="utf-8"))
        atomic_write_text(safe_file(directory, f"{name}.proof.json"), json.dumps(receipt) + "\n",
                          mode=FILE_MODE)
        return _synthesized_entry(path)


def remove_registered_source(case_dir: str, name: str, expected_sha256: str, expected_version: int) -> dict:
    """Archive and remove the confirmed catalog version."""
    from memdiver.analysis.plugin_store import safe_directory, safe_file, validate_name
    from memdiver.app.tools_case import _open
    from memdiver.app.vol3_synth import _synth_archive
    from memdiver.core.service_errors import invalid_input

    case = _open(case_dir).dir
    name = validate_name(name)
    with _SOURCE_MUTATION_LOCK:
        directory = safe_directory(case, SYNTHESIZED_DIR, create=False)
        current = safe_file(directory, f"{name}.py")
        entry = _synthesized_entry(current) if current.is_file() else None
        if (not entry or not entry["proof"]
                or (entry["sha256"], entry["version"]) != (expected_sha256, expected_version)):
            raise invalid_input("The registered catalog version has changed", "plugin.version_changed")
        history = safe_directory(case, SYNTHESIZED_HISTORY_DIR, create=True)
        _synth_archive(directory, history, name)
        for suffix in (".py", RECIPE_SUFFIX, ".yar", ".proof.json"):
            safe_file(directory, f"{name}{suffix}").unlink(missing_ok=True)
        return {"name": name, "removed": True}


def registered_source_versions(case_dir: str, name: str) -> dict:
    """Return metadata for the active and archived proven versions of a plugin."""
    import re

    from memdiver.analysis.plugin_store import read_json_dict, safe_directory, safe_file, sha256_text, validate_name
    from memdiver.app.tools_case import _open

    case = _open(case_dir).dir
    name = validate_name(name)
    pattern = re.compile(rf"{re.escape(name)}-([0-9a-f]{{12}})-v([1-9][0-9]*)")
    versions = {}
    with _SOURCE_MUTATION_LOCK:
        directory = safe_directory(case, SYNTHESIZED_DIR, create=False)
        history = safe_directory(case, SYNTHESIZED_HISTORY_DIR, create=False)
        paths = [(path, False) for path in history.glob(f"{name}-*.py")
                 if path.is_file() and not path.is_symlink() and pattern.fullmatch(path.stem)]
        current = safe_file(directory, f"{name}.py")
        if current.is_file():
            paths.append((current, True))
        for path, active in paths:
            proof_path = path.with_suffix(".proof.json")
            proof = {} if proof_path.is_symlink() else (read_json_dict(proof_path) or {})
            version = proof.get("version")
            artifacts = proof.get("artifacts")
            if type(version) is not int or version < 1 or not isinstance(artifacts, dict):
                continue
            try:
                digest = sha256_text(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError):
                continue
            tag = pattern.fullmatch(path.stem)
            if artifacts.get("source") != digest:
                continue
            if not active and (tag is None or tag[1] != digest[:12] or tag[2] != str(version)):
                continue
            source_run = proof.get("source_run")
            versions[version] = {
                "version": version, "active": active, "updated": _iso_mtime(path),
                "sha256": digest, "source_run": source_run if isinstance(source_run, str) else None,
            }
    return {"versions": [versions[v] for v in sorted(versions, reverse=True)]}
