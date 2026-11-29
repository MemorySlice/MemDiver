"""Which reduction a pipeline run uses: the automatic method choice.

A run names its method (``positional``, ``windows_heap``, ``go_heap``; the
async runner also knows ``scudo``) or leaves it to this module (``auto``, the
default on every surface). An explicit method always wins. Left to ``auto``:

* a cohort of Windows ``.msl`` dumps whose segment / NT heap parses with at
  least one allocated block -> ``windows_heap`` (heaps of separately started
  processes do not co-locate);
* a cohort whose reference dump has a validated Go heap AND readable Go
  runtime metadata (module data), every other dump being a native ``.msl`` of
  the same OS with a Go arena mapping -> ``go_heap``;
* anything else -> ``positional``.

An auto choice never overrides an option the caller set: when any option that
only a positional consensus honours (N-sweep, an explicit escalation, a region
filter, reduce knobs -- ``heap_policy`` included --, or a plugin request) is
given, ``auto`` resolves to ``positional``. A heap-block method has no
``heap_policy``: L1's automatic ``user_data`` policy
(:mod:`memdiver.app.pipeline.heap_policy_auto`) applies to positional runs only.

Every surface records the outcome as ``method_effective`` / ``method_source``
(``explicit`` | ``auto``) / ``method_reason`` in the run summary
(:data:`METHOD_FIELDS`).

Probe cost: every Windows dump is probed (its heap walk is cheap). A Go heap
parse is not (about 2 s per gocryptfs dump), so only the reference is parsed;
the others are checked for a Go arena mapping, and the ``go_heap`` producer
refuses (``goheap.wrong_allocator``) if one of them then has no Go heap.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory

from .pipeline.run_summary import METHOD_FIELDS

__all__ = [
    "METHOD_AUTO", "METHOD_POSITIONAL", "METHOD_WINDOWS_HEAP", "METHOD_GO_HEAP",
    "SOURCE_EXPLICIT", "SOURCE_AUTO", "METHOD_FIELDS", "AUTO_METHODS",
    "detect_pipeline_method", "resolve_pipeline_method",
]

METHOD_AUTO = "auto"
METHOD_POSITIONAL = "positional"
METHOD_WINDOWS_HEAP = "windows_heap"
METHOD_GO_HEAP = "go_heap"
#: The methods ``auto`` may resolve to.
AUTO_METHODS = (METHOD_POSITIONAL, METHOD_WINDOWS_HEAP, METHOD_GO_HEAP)

SOURCE_EXPLICIT = "explicit"
SOURCE_AUTO = "auto"



def _go_probe(path: str, *, full: bool) -> Dict[str, Any]:
    """One dump's Go facts; *full* parses the heap and its runtime metadata."""
    from memdiver.core.dump_source import open_dump
    from memdiver.heap.allocators.golang import (go_heap_in_context,
                                                 go_semantics_in_context,
                                                 has_go_arena_hint)
    from memdiver.heap.platform import platform_of
    from memdiver.heap.registry import DetectContext

    row: Dict[str, Any] = {"path": path, "format": None, "os": None,
                           "allocator": None, "probe": "full" if full else "quick"}
    try:
        with open_dump(Path(path)) as source:
            row["format"] = getattr(source, "format_name", "") or None
            if row["format"] != "msl":
                return row
            row["os"] = platform_of(source).os
            ctx = DetectContext(source)
            row["go_arena"] = has_go_arena_hint(ctx)
            if not full or not row["go_arena"]:
                return row
            heap = go_heap_in_context(ctx)
            row.update(spans=len(heap.spans), go_version=heap.go_version)
            if heap.spans:
                row["allocator"] = "golang"
                row["runtime_metadata"] = go_semantics_in_context(ctx).module is not None
    except Exception as exc:  # noqa: BLE001 -- a probe must never break a run
        row["error"] = f"{type(exc).__name__}: {exc}"
    return row


def _windows(paths: Sequence[str]) -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_windows import _probe_dump

    dumps = [_probe_dump(p) for p in paths]
    ready = [d for d in dumps if d["format"] == "msl" and d["os"] == "windows"
             and d["blocks"] > 0]
    if len(ready) == len(dumps):
        kinds = sorted({k for d in dumps for k in d["heap_kinds"]})
        return {"method": METHOD_WINDOWS_HEAP,
                "reason": (f"every dump is a Windows process slice with a parsed "
                           f"{' + '.join(kinds)} heap; heaps of separate processes "
                           "do not co-locate, so blocks are paired by signature"),
                "dumps": dumps}
    not_ready = [Path(d["path"]).name for d in dumps if d not in ready]
    return {"method": METHOD_POSITIONAL,
            "reason": ("not every dump is a Windows .msl with a parsed segment / NT "
                       "heap: " + ", ".join(not_ready)),
            "dumps": dumps}


def _go(paths: Sequence[str], reference: Dict[str, Any]) -> Dict[str, Any]:
    dumps = [reference] + [_go_probe(p, full=False) for p in paths[1:]]
    if reference.get("allocator") != "golang":
        reason = (f"{Path(paths[0]).name} is neither a Windows .msl with a parsed heap "
                  "nor a Go process with a validated heap")
    elif not reference.get("runtime_metadata"):
        reason = (f"{Path(paths[0]).name} has a Go heap but its runtime metadata "
                  "(module data) could not be read")
    else:
        others = [Path(d["path"]).name for d in dumps[1:]
                  if not (d["format"] == "msl" and d["os"] == reference["os"]
                          and d.get("go_arena"))]
        if not others:
            return {"method": METHOD_GO_HEAP,
                    "reason": (f"every dump is a Go process slice ({reference['go_version']}, "
                               "runtime metadata read); Go heaps of separate processes "
                               "do not co-locate, so slots are paired by span"),
                    "dumps": dumps}
        reason = "not every dump is a Go process .msl: " + ", ".join(others)
    return {"method": METHOD_POSITIONAL, "reason": reason, "dumps": dumps}


def detect_pipeline_method(dump_paths: Sequence[str]) -> Dict[str, Any]:
    """``{"method", "reason", "dumps"}``: the method ``auto`` picks for these dumps.

    Read-only. ``dumps`` holds one probe row per dump (no bytes). Encrypted
    dumps are probed without key material and so never pick a heap method.
    """
    paths = [str(p) for p in dump_paths]
    if len(paths) < 2:
        return {"method": METHOD_POSITIONAL,
                "reason": "a heap method needs at least two dumps",
                "dumps": [{"path": p} for p in paths]}
    reference = _go_probe(paths[0], full=True)
    if reference["format"] == "msl" and reference["os"] == "windows":
        return _windows(paths)
    if reference["format"] != "msl":
        return {"method": METHOD_POSITIONAL,
                "reason": (f"{Path(paths[0]).name} is not a native .msl; the heap "
                           "methods read .msl dumps only"),
                "dumps": [reference] + [{"path": p} for p in paths[1:]]}
    return _go(paths, reference)


def resolve_pipeline_method(
    requested: Optional[str], dump_paths: Sequence[str], *,
    positional_options: Sequence[str] = (), allowed: Sequence[str] = (),
) -> Dict[str, Any]:
    """The method a run uses, as the :data:`METHOD_FIELDS` record.

    *requested* ``None`` or ``"auto"`` lets :func:`detect_pipeline_method`
    pick, unless *positional_options* names an option the caller explicitly set
    that only a positional run honours: then ``positional``. Anything else is
    explicit and returned as is (*allowed*, when given, bounds it).
    """
    method = (requested or METHOD_AUTO).strip().lower()
    if method != METHOD_AUTO:
        if allowed and method not in allowed:
            raise CapabilityError(
                f"method must be one of {[METHOD_AUTO, *allowed]}, not {requested!r}",
                category=ErrorCategory.INVALID_INPUT, code="pipeline.invalid_method")
        return {"method_effective": method, "method_source": SOURCE_EXPLICIT,
                "method_reason": "requested"}
    if positional_options:
        return {"method_effective": METHOD_POSITIONAL, "method_source": SOURCE_AUTO,
                "method_reason": ("positional-only option(s) given: "
                                  + ", ".join(positional_options))}
    found = detect_pipeline_method(dump_paths)
    return {"method_effective": found["method"], "method_source": SOURCE_AUTO,
            "method_reason": found["reason"]}

